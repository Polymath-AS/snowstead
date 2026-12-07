//! Independent, verified publication per digest. Retention is a soft target:
//! background approximate LRU never makes uploads wait for quota accounting.
use std::{
    cell::RefCell,
    collections::HashMap,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::body::{Body, Bytes};
use chrono::Utc;
use futures_util::{StreamExt, TryStreamExt, stream};
use object_store::{ObjectStore, ObjectStoreExt, PutMode, PutOptions, UpdateVersion, path::Path};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::storage::{Storage, StoredObject, StoredStream, UploadMemoryGuard};

const SESSION_LIMIT: usize = 1024 * 1024;
const SESSION_SECONDS: i64 = 3600;
const CANDIDATES: usize = 32768;
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MAX_ACCESS_WRITES: usize = 32;
const MAX_CAS_INDEX_CACHE: usize = 4096;
static READ_SAMPLE: AtomicU64 = AtomicU64::new(0);
static ACCESS_WRITES: AtomicUsize = AtomicUsize::new(0);

/// Key for the lock-free per-thread immutable CAS index cache.
/// Includes the `metadata` store pointer (isolating distinct test stores) and
/// `prefix` (`bazel/{generation}`), so cache resets / generation bumps
/// auto-invalidate without any shared lock.
#[derive(Hash, PartialEq, Eq)]
struct CasIndexKey {
    store_ptr: usize,
    prefix: String,
    digest: String,
}

thread_local! {
    static CAS_INDEX_CACHE: RefCell<HashMap<CasIndexKey, Entry>> =
        RefCell::new(HashMap::new());
}

/// Lock-free bounded concurrency guard for best-effort access marker writes.
struct AccessWriteGuard;

impl AccessWriteGuard {
    fn try_acquire() -> Option<Self> {
        ACCESS_WRITES
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < MAX_ACCESS_WRITES).then_some(current + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for AccessWriteGuard {
    fn drop(&mut self) {
        ACCESS_WRITES.fetch_sub(1, Ordering::Release);
    }
}

/// The two Bazel remote-cache namespaces: content-addressed blobs and action
/// results.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Cas,
    Ac,
}

impl Kind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cas => "cas",
            Self::Ac => "ac",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "cas" => Some(Self::Cas),
            "ac" => Some(Self::Ac),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct Store {
    storage: Storage,
    metadata: Arc<dyn ObjectStore>,
    prefix: String,
    capacity: u64,
    sweeps: Option<Arc<super::Sweeps>>,
}

/// Marks its generation for the collector when dropped: after the writing
/// operation that holds it has ended, whether it published, failed, or was
/// abandoned by its caller.
struct Changed<'a>(&'a Store);

impl Drop for Changed<'_> {
    fn drop(&mut self) {
        if let Some(sweeps) = &self.0.sweeps {
            sweeps.mark(&self.0.prefix["bazel/".len()..]);
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    key: String,
    size: u64,
    accessed: i64,
}

/// Explicit state of an index object in storage, separating absent entries
/// from interrupted retirement tombstones (`null`).
enum IndexRecord {
    Missing,
    Tombstone,
    Live {
        entry: Entry,
        version: UpdateVersion,
    },
}

/// Where a resumable ByteStream upload's chunk lives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "key", rename_all = "snake_case")]
enum ChunkRef {
    Staged(String),
    VerifiedCandidate(String),
}

impl ChunkRef {
    fn key(&self) -> &str {
        match self {
            Self::Staged(key) | Self::VerifiedCandidate(key) => key,
        }
    }
}

/// Explicit lifecycle of a resumable ByteStream upload session.
///
/// ```text
/// Open ──finish_upload──▶ Sealed ──publish──▶ Complete
///   │
///   └──single verified candidate──▶ (published directly via CAS index)
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
enum SessionStage {
    Open { chunks: Vec<ChunkRef> },
    Sealed { chunks: Vec<ChunkRef> },
    Complete,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Session {
    expires: i64,
    committed: u64,
    stage: SessionStage,
}

/// Previously loaded resumable upload session passed from `ByteStream::write`
/// into `write_stream` to avoid re-reading session state from object storage.
pub(crate) struct LoadedSession {
    session: Session,
    version: UpdateVersion,
}

/// Legacy session JSON layout written before `SessionStage` became explicit.
#[derive(Deserialize)]
struct LegacySession {
    expires: i64,
    chunks: Vec<String>,
    committed: u64,
    sealed: bool,
    complete: bool,
}

enum FinishPlan {
    AlreadyComplete,
    PublishVerifiedCandidate(String),
    Assemble {
        chunks: Vec<String>,
        needs_seal_write: bool,
    },
}

impl Session {
    fn new(now: i64) -> Self {
        Self {
            expires: now + SESSION_SECONDS,
            committed: 0,
            stage: SessionStage::Open { chunks: Vec::new() },
        }
    }

    fn from_bytes(bytes: &[u8], prefix: &str) -> io::Result<Self> {
        if let Ok(session) = serde_json::from_slice::<Self>(bytes) {
            return Ok(session);
        }
        let legacy: LegacySession = serde_json::from_slice(bytes).map_err(io::Error::other)?;
        let candidate_prefix = format!("{prefix}/objects/cas/");
        let chunks = legacy
            .chunks
            .into_iter()
            .map(|key| {
                if key.starts_with(&candidate_prefix) {
                    ChunkRef::VerifiedCandidate(key)
                } else {
                    ChunkRef::Staged(key)
                }
            })
            .collect();
        let stage = if legacy.complete {
            SessionStage::Complete
        } else if legacy.sealed {
            SessionStage::Sealed { chunks }
        } else {
            SessionStage::Open { chunks }
        };
        Ok(Self {
            expires: legacy.expires,
            committed: legacy.committed,
            stage,
        })
    }

    fn is_expired(&self, now: i64) -> bool {
        self.expires < now
    }

    fn is_complete(&self) -> bool {
        matches!(self.stage, SessionStage::Complete)
    }

    fn open_chunks(&self, offset: u64, now: i64) -> io::Result<&[ChunkRef]> {
        if self.is_expired(now) {
            return Err(invalid("Upload session expired; use a new upload ID"));
        }
        match &self.stage {
            SessionStage::Open { chunks } if self.committed == offset => Ok(chunks),
            _ => Err(invalid("Upload offset does not match committed size")),
        }
    }

    fn push_open_chunk(&mut self, chunk: Option<ChunkRef>, committed: u64) {
        if let SessionStage::Open { chunks } = &mut self.stage {
            if let Some(chunk) = chunk {
                chunks.push(chunk);
            }
            self.committed = committed;
        }
    }

    fn checkpoint(&mut self, key: String, committed: u64) {
        self.stage = SessionStage::Open {
            chunks: vec![ChunkRef::Staged(key)],
        };
        self.committed = committed;
    }

    fn finish_plan(&mut self, size: u64, now: i64) -> io::Result<FinishPlan> {
        if self.is_expired(now) {
            return Err(invalid("Upload session expired; use a new upload ID"));
        }
        if self.committed != size {
            return Err(invalid("Upload is incomplete"));
        }
        match &mut self.stage {
            SessionStage::Complete => Ok(FinishPlan::AlreadyComplete),
            SessionStage::Open { chunks } => {
                if let [ChunkRef::VerifiedCandidate(key)] = chunks.as_slice() {
                    return Ok(FinishPlan::PublishVerifiedCandidate(key.clone()));
                }
                let keys = chunks.iter().map(|c| c.key().to_owned()).collect();
                let owned = std::mem::take(chunks);
                self.stage = SessionStage::Sealed { chunks: owned };
                Ok(FinishPlan::Assemble {
                    chunks: keys,
                    needs_seal_write: true,
                })
            }
            SessionStage::Sealed { chunks } => Ok(FinishPlan::Assemble {
                chunks: chunks.iter().map(|c| c.key().to_owned()).collect(),
                needs_seal_write: false,
            }),
        }
    }

    fn mark_complete(&mut self) -> Vec<String> {
        let old = std::mem::replace(&mut self.stage, SessionStage::Complete);
        match old {
            SessionStage::Open { chunks } | SessionStage::Sealed { chunks } => {
                chunks.into_iter().map(|c| c.key().to_owned()).collect()
            }
            SessionStage::Complete => Vec::new(),
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn storage_error(error: object_store::Error) -> io::Error {
    io::Error::other(error)
}

impl Store {
    pub fn new(storage: Storage, generation: &str, capacity: u64) -> Self {
        Self {
            metadata: storage.private_store(),
            storage,
            prefix: format!("bazel/{generation}"),
            capacity,
            sweeps: None,
        }
    }

    /// Tell the collector of every write through this store. Its own stores,
    /// and those of tests that collect by hand, announce nothing.
    pub(crate) fn announcing(mut self, sweeps: Arc<super::Sweeps>) -> Self {
        self.sweeps = Some(sweeps);
        self
    }

    pub fn max_blob_size(&self) -> u64 {
        // The negotiated limit keeps resumable-session metadata bounded too.
        // It is independent of the cache's retained-storage target.
        8 * 1024_u64.pow(3)
    }

    fn entry_key(&self, kind: Kind, digest: &str) -> io::Result<Path> {
        if !crate::cache::sha256_hex(digest) {
            return Err(invalid("Invalid Bazel digest"));
        }
        Ok(Path::from(format!(
            "{}/index/{}/{digest}",
            self.prefix,
            kind.as_str()
        )))
    }

    fn marker(&self, key: &str) -> String {
        format!("{}/access/{}", self.prefix, key.rsplit('/').next().unwrap())
    }

    async fn entry(&self, key: &Path) -> io::Result<IndexRecord> {
        match self.metadata.get(key).await {
            Ok(object) => {
                if object.meta.size > 4096 {
                    return Err(invalid("Invalid Bazel entry"));
                }
                let version = UpdateVersion {
                    e_tag: object.meta.e_tag.clone(),
                    version: object.meta.version.clone(),
                };
                let bytes = object.bytes().await.map_err(storage_error)?;
                match serde_json::from_slice::<Option<Entry>>(&bytes).map_err(io::Error::other)? {
                    Some(entry) => Ok(IndexRecord::Live { entry, version }),
                    None => Ok(IndexRecord::Tombstone),
                }
            }
            Err(object_store::Error::NotFound { .. }) => Ok(IndexRecord::Missing),
            Err(error) => Err(storage_error(error)),
        }
    }

    fn store_ptr(&self) -> usize {
        Arc::as_ptr(&self.metadata) as *const () as usize
    }

    fn cached_cas_entry(&self, digest: &str) -> Option<Entry> {
        let key = CasIndexKey {
            store_ptr: self.store_ptr(),
            prefix: self.prefix.clone(),
            digest: digest.to_owned(),
        };
        CAS_INDEX_CACHE.with(|cache| cache.borrow().get(&key).cloned())
    }

    fn cache_cas_entry(&self, digest: &str, entry: &Entry) {
        let key = CasIndexKey {
            store_ptr: self.store_ptr(),
            prefix: self.prefix.clone(),
            digest: digest.to_owned(),
        };
        CAS_INDEX_CACHE.with(|cache| {
            let mut map = cache.borrow_mut();
            if map.len() >= MAX_CAS_INDEX_CACHE && !map.contains_key(&key) {
                map.clear();
            }
            map.insert(key, entry.clone());
        });
    }

    fn invalidate_cas_entry(&self, digest: &str) {
        let key = CasIndexKey {
            store_ptr: self.store_ptr(),
            prefix: self.prefix.clone(),
            digest: digest.to_owned(),
        };
        CAS_INDEX_CACHE.with(|cache| {
            cache.borrow_mut().remove(&key);
        });
    }

    pub async fn read(&self, kind: &str, digest: &str) -> io::Result<Option<StoredObject>> {
        let kind = Kind::parse(kind).ok_or_else(|| invalid("Invalid Bazel digest"))?;
        self.read_kind(kind, digest).await
    }

    pub(crate) async fn read_kind(
        &self,
        kind: Kind,
        digest: &str,
    ) -> io::Result<Option<StoredObject>> {
        let key = self.entry_key(kind, digest)?;
        if kind == Kind::Cas && digest == EMPTY_SHA256 {
            return Ok(Some(StoredObject {
                metadata: object_store::ObjectMeta {
                    location: Path::from("empty"),
                    last_modified: Utc::now(),
                    size: 0,
                    e_tag: None,
                    version: None,
                },
                reader: Box::new(tokio::io::empty()),
            }));
        }
        if kind == Kind::Cas
            && let Some(entry) = self.cached_cas_entry(digest)
        {
            match self.storage.open(true, &entry.key).await {
                Ok(object) => {
                    if object.metadata.size != entry.size {
                        self.invalidate_cas_entry(digest);
                        return Err(invalid("Bazel object size mismatch"));
                    }
                    self.touch(&entry);
                    return Ok(Some(object));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    self.invalidate_cas_entry(digest);
                }
                Err(error) => return Err(error),
            }
        }
        let IndexRecord::Live { entry, .. } = self.entry(&key).await? else {
            return Ok(None);
        };
        let object = match self.storage.open(true, &entry.key).await {
            Ok(object) => object,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if object.metadata.size != entry.size {
            return Err(invalid("Bazel object size mismatch"));
        }
        if kind == Kind::Cas {
            self.cache_cas_entry(digest, &entry);
        }
        self.touch(&entry);
        Ok(Some(object))
    }

    pub(crate) async fn read_kind_stream(
        &self,
        kind: Kind,
        digest: &str,
    ) -> io::Result<Option<StoredStream>> {
        let key = self.entry_key(kind, digest)?;
        if kind == Kind::Cas && digest == EMPTY_SHA256 {
            return Ok(Some(StoredStream {
                metadata: object_store::ObjectMeta {
                    location: Path::from("empty"),
                    last_modified: Utc::now(),
                    size: 0,
                    e_tag: None,
                    version: None,
                },
                stream: Box::pin(stream::empty()),
            }));
        }
        if kind == Kind::Cas
            && let Some(entry) = self.cached_cas_entry(digest)
        {
            match self.storage.open_stream(true, &entry.key).await {
                Ok(object) => {
                    if object.metadata.size != entry.size {
                        self.invalidate_cas_entry(digest);
                        return Err(invalid("Bazel object size mismatch"));
                    }
                    self.touch(&entry);
                    return Ok(Some(object));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    self.invalidate_cas_entry(digest);
                }
                Err(error) => return Err(error),
            }
        }
        let IndexRecord::Live { entry, .. } = self.entry(&key).await? else {
            return Ok(None);
        };
        let object = match self.storage.open_stream(true, &entry.key).await {
            Ok(object) => object,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if object.metadata.size != entry.size {
            return Err(invalid("Bazel object size mismatch"));
        }
        if kind == Kind::Cas {
            self.cache_cas_entry(digest, &entry);
        }
        self.touch(&entry);
        Ok(Some(object))
    }

    pub(crate) async fn read_kind_stream_range(
        &self,
        kind: Kind,
        digest: &str,
        expected_size: u64,
        start: u64,
        limit: u64,
    ) -> io::Result<Option<StoredStream>> {
        let key = self.entry_key(kind, digest)?;
        if kind == Kind::Cas && digest == EMPTY_SHA256 {
            if expected_size != 0 {
                return Ok(None);
            }
            return Ok(Some(StoredStream {
                metadata: object_store::ObjectMeta {
                    location: Path::from("empty"),
                    last_modified: Utc::now(),
                    size: 0,
                    e_tag: None,
                    version: None,
                },
                stream: Box::pin(stream::empty()),
            }));
        }
        let mut from_cache = false;
        let mut entry = if kind == Kind::Cas
            && let Some(cached) = self.cached_cas_entry(digest)
        {
            from_cache = true;
            cached
        } else {
            let IndexRecord::Live { entry, .. } = self.entry(&key).await? else {
                return Ok(None);
            };
            if kind == Kind::Cas {
                self.cache_cas_entry(digest, &entry);
            }
            entry
        };
        loop {
            if entry.size != expected_size {
                if from_cache {
                    self.invalidate_cas_entry(digest);
                    from_cache = false;
                    let IndexRecord::Live { entry: fresh, .. } = self.entry(&key).await? else {
                        return Ok(None);
                    };
                    self.cache_cas_entry(digest, &fresh);
                    entry = fresh;
                    continue;
                }
                return Ok(None);
            }
            let end = if limit == 0 {
                entry.size
            } else {
                start.saturating_add(limit).min(entry.size)
            };
            if start == end {
                self.touch(&entry);
                return Ok(Some(StoredStream {
                    metadata: object_store::ObjectMeta {
                        location: Path::from(entry.key.as_str()),
                        last_modified: chrono::DateTime::from_timestamp_millis(entry.accessed)
                            .unwrap_or_else(Utc::now),
                        size: entry.size,
                        e_tag: None,
                        version: None,
                    },
                    stream: Box::pin(stream::empty()),
                }));
            }
            let opened = if start == 0 && end == entry.size {
                self.storage.open_stream(true, &entry.key).await.and_then(|object| {
                    if object.metadata.size != entry.size {
                        Err(invalid("Bazel object size mismatch"))
                    } else {
                        Ok(object)
                    }
                })
            } else {
                self.storage
                    .open_stream_range(true, &entry.key, start..end)
                    .await
            };
            match opened {
                Ok(object) => {
                    self.touch(&entry);
                    return Ok(Some(object));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    if from_cache {
                        self.invalidate_cas_entry(digest);
                        from_cache = false;
                        let IndexRecord::Live { entry: fresh, .. } = self.entry(&key).await? else {
                            return Ok(None);
                        };
                        self.cache_cas_entry(digest, &fresh);
                        entry = fresh;
                        continue;
                    }
                    return Ok(None);
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub async fn stat(
        &self,
        kind: &str,
        digest: &str,
    ) -> io::Result<Option<object_store::ObjectMeta>> {
        let kind = Kind::parse(kind).ok_or_else(|| invalid("Invalid Bazel digest"))?;
        self.stat_kind(kind, digest).await
    }

    pub(crate) async fn stat_kind(
        &self,
        kind: Kind,
        digest: &str,
    ) -> io::Result<Option<object_store::ObjectMeta>> {
        let key = self.entry_key(kind, digest)?;
        if kind == Kind::Cas && digest == EMPTY_SHA256 {
            return Ok(Some(object_store::ObjectMeta {
                location: Path::from("empty"),
                last_modified: Utc::now(),
                size: 0,
                e_tag: None,
                version: None,
            }));
        }
        let IndexRecord::Live { entry, .. } = self.entry(&key).await? else {
            return Ok(None);
        };
        self.touch(&entry);
        Ok(Some(object_store::ObjectMeta {
            location: Path::from(entry.key.as_str()),
            last_modified: chrono::DateTime::from_timestamp_millis(entry.accessed)
                .unwrap_or_else(Utc::now),
            size: entry.size,
            e_tag: None,
            version: None,
        }))
    }

    fn touch(&self, entry: &Entry) {
        // Dropped access telemetry changes eviction quality, never correctness.
        if READ_SAMPLE
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(64)
            && let Some(guard) = AccessWriteGuard::try_acquire()
        {
            let marker = self.marker(&entry.key);
            let storage = self.storage.clone();
            tokio::spawn(async move {
                let _guard = guard;
                let _ = storage.put(true, &marker, &[]).await;
            });
        }
    }

    pub async fn write(&self, kind: &str, digest: &str, size: u64, body: Body) -> io::Result<()> {
        let kind = Kind::parse(kind).ok_or_else(|| invalid("Invalid Bazel digest"))?;
        self.write_kind(kind, digest, size, body).await
    }

    pub(crate) async fn write_kind(
        &self,
        kind: Kind,
        digest: &str,
        size: u64,
        body: Body,
    ) -> io::Result<()> {
        let _changed = Changed(self);
        let index = self.entry_key(kind, digest)?;
        if size > self.max_blob_size() {
            return Err(invalid("Blob exceeds object-store limit"));
        }
        // Physical keys are unique even for competing writes of one digest.
        // CAS bytes are verified; AC replacement is last completed publication.
        let key = format!(
            "{}/objects/{}/{digest}/{}",
            self.prefix,
            kind.as_str(),
            uuid::Uuid::now_v7()
        );
        let map_upload_error = |error: crate::error::ApiError| {
            io::Error::new(
                if error.status.is_client_error() {
                    io::ErrorKind::InvalidData
                } else if error.status == axum::http::StatusCode::SERVICE_UNAVAILABLE {
                    io::ErrorKind::WouldBlock
                } else {
                    io::ErrorKind::Other
                },
                error.message,
            )
        };
        if kind == Kind::Cas {
            let hash = tokio::time::timeout(
                Duration::from_secs(SESSION_SECONDS as u64),
                self.storage.write_body(true, &key, body, size),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Upload expired"))?
            .map_err(map_upload_error)?;
            if hash != digest {
                // No pointer can refer to a failed verification. An ambiguous object
                // completion is still found by the independent orphan sweep.
                self.storage.delete(true, &key).await?;
                return Err(invalid("Bazel digest mismatch"));
            }
        } else {
            // Action results are keyed by action digest, not content SHA-256.
            tokio::time::timeout(
                Duration::from_secs(SESSION_SECONDS as u64),
                self.storage.write_body_unhashed(true, &key, body, size),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Upload expired"))?
            .map_err(map_upload_error)?;
        }
        self.publish(kind, digest, index, key, size).await
    }

    // The receive buffer already owns its memory reservation. Move both into
    // the provider task instead of allocating another buffer or multipart upload.
    pub(crate) async fn write_buffered(
        &self,
        digest: &str,
        bytes: Vec<u8>,
        memory: UploadMemoryGuard,
    ) -> io::Result<()> {
        let _changed = Changed(self);
        let index = self.entry_key(Kind::Cas, digest)?;
        let size = bytes.len() as u64;
        let key = self.verified_candidate(digest, &bytes)?;
        let metadata = self.metadata.clone();
        let path = Path::from(key.clone());
        tokio::spawn(async move {
            let _memory = memory;
            metadata
                .put(&path, bytes.into())
                .await
                .map_err(storage_error)
        })
        .await
        .map_err(io::Error::other)??;
        self.publish(Kind::Cas, digest, index, key, size).await
    }

    fn verified_candidate(&self, digest: &str, bytes: &[u8]) -> io::Result<String> {
        if bytes.len() > 8 * 1024 * 1024 || hex::encode(Sha256::digest(bytes)) != digest {
            return Err(invalid("Bazel digest mismatch or receive buffer exceeded"));
        }
        Ok(format!(
            "{}/objects/cas/{digest}/{}",
            self.prefix,
            uuid::Uuid::now_v7()
        ))
    }

    async fn publish(
        &self,
        kind: Kind,
        digest: &str,
        index: Path,
        key: String,
        size: u64,
    ) -> io::Result<()> {
        let receipt = Path::from(key.replace("/objects/", "/published/"));
        let entry = Entry {
            key,
            size,
            accessed: Utc::now().timestamp_millis(),
        };
        let payload = serde_json::to_vec(&entry).map_err(io::Error::other)?;
        // Issue the index pointer and publication receipt concurrently to save
        // a full S3 round-trip on every write.
        let put_index = async {
            self.metadata
                .put(&index, payload.into())
                .await
                .map_err(storage_error)
        };
        let put_receipt = async {
            self.metadata
                .put(&receipt, Bytes::new().into())
                .await
                .map_err(storage_error)
        };
        tokio::try_join!(put_index, put_receipt)?;
        if kind == Kind::Cas {
            self.cache_cas_entry(digest, &entry);
        }
        Ok(())
    }

    /// Return observed retained bytes and entries. Publication never waits on
    /// this scan, and concurrent writes can change the observation immediately.
    pub async fn usage(&self) -> io::Result<(u64, u64)> {
        let prefix = Path::from(format!("{}/index/", self.prefix));
        let mut entries = self
            .metadata
            .list(Some(&prefix))
            .map_err(storage_error)
            .map_ok(|object| async move { self.entry(&object.location).await })
            .try_buffer_unordered(32);
        let (mut count, mut size) = (0, 0u64);
        while let Some(record) = entries.try_next().await? {
            if let IndexRecord::Live { entry, .. } = record {
                count += 1;
                size = size.saturating_add(entry.size);
            }
        }
        Ok((count, size))
    }

    /// Physical blob and resumable-chunk bytes, independent of live pointers.
    pub async fn physical_usage(&self) -> io::Result<(u64, u64)> {
        let mut totals = [0u64; 2];
        for (i, kind) in ["objects", "sessions"].into_iter().enumerate() {
            let prefix = Path::from(format!("{}/{kind}/", self.prefix));
            let mut objects = self.metadata.list(Some(&prefix));
            while let Some(object) = objects.try_next().await.map_err(storage_error)? {
                if i == 0 || object.location.as_ref().contains("/chunks/") {
                    totals[i] = totals[i].saturating_add(object.size);
                }
            }
        }
        Ok((totals[0], totals[1]))
    }

    /// Concurrent collectors use conditional retirement, not a cache-wide lock.
    /// Candidate memory is bounded; large excesses drain over successive sweeps.
    pub async fn collect(&self) -> io::Result<u64> {
        let prefix = Path::from(format!("{}/index/", self.prefix));
        let mut entries = self
            .metadata
            .list(Some(&prefix))
            .map_err(storage_error)
            .map_ok(|object| async move {
                let (mut entry, version) = match self.entry(&object.location).await? {
                    IndexRecord::Live { entry, version } => (entry, version),
                    IndexRecord::Tombstone => {
                        // Finish a retirement interrupted after its tombstone PUT.
                        // A replacement racing this DELETE may become a cache miss.
                        self.storage.delete(true, object.location.as_ref()).await?;
                        return Ok(None);
                    }
                    IndexRecord::Missing => return Ok(None),
                };
                match self.storage.head(true, &self.marker(&entry.key)).await {
                    Ok(marker) => {
                        entry.accessed = entry.accessed.max(marker.last_modified.timestamp_millis())
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
                Ok(Some((entry, object.location, PutMode::Update(version))))
            })
            .try_buffer_unordered(32);
        let mut candidates = Vec::new();
        let mut used = 0u64;
        while let Some(candidate) = entries.try_next().await? {
            let Some(candidate) = candidate else { continue };
            used = used.saturating_add(candidate.0.size);
            candidates.push(candidate);
            if candidates.len() == 2 * CANDIDATES {
                candidates.sort_unstable_by_key(|(entry, _, _)| entry.accessed);
                candidates.truncate(CANDIDATES);
            }
        }
        candidates.sort_unstable_by_key(|(entry, _, _)| entry.accessed);
        let candidates = candidates.into_iter().take_while(|(entry, _, _)| {
            if used <= self.capacity {
                return false;
            }
            used = used.saturating_sub(entry.size);
            true
        });
        let mut deleted = stream::iter(candidates.map(|(entry, path, mode)| async move {
            // Coordinate collectors with a conditional tombstone, then remove
            // it. R2 has no conditional DELETE. A same-digest replacement can
            // race deletion and become a miss; cache retention is not durable.
            // Its unique physical object becomes an orphan, never wrong bytes.
            match self
                .metadata
                .put_opts(
                    &path,
                    b"null".to_vec().into(),
                    PutOptions {
                        mode,
                        ..Default::default()
                    },
                )
                .await
            {
                Ok(_) => {
                    if let Some(digest) = path
                        .as_ref()
                        .strip_prefix(&format!("{}/index/cas/", self.prefix))
                    {
                        self.invalidate_cas_entry(digest);
                    }
                    self.storage.delete(true, path.as_ref()).await?;
                    self.storage.delete(true, &entry.key).await?;
                    self.storage
                        .delete(true, &entry.key.replace("/objects/", "/published/"))
                        .await?;
                    self.storage.delete(true, &self.marker(&entry.key)).await?;
                    Ok(1u64)
                }
                Err(
                    object_store::Error::Precondition { .. }
                    | object_store::Error::AlreadyExists { .. }
                    | object_store::Error::NotFound { .. },
                ) => {
                    // This snapshot's entry was retired or replaced. Do not
                    // evict another entry to compensate for a competing sweep;
                    // the next scan accounts for any replacement's bytes.
                    Ok(0)
                }
                Err(error) => Err(storage_error(error)),
            }
        }))
        .buffer_unordered(32)
        .try_fold(0u64, |total, count| async move { Ok(total + count) })
        .await?;
        // Confirmed superseded objects need no upload grace. Only objects
        // without a publication receipt retain the ambiguous-upload grace.
        let prefix = Path::from(format!("{}/objects/", self.prefix));
        let mut objects = self.metadata.list(Some(&prefix));
        while let Some(object) = objects.try_next().await.map_err(storage_error)? {
            let parts: Vec<_> = object.location.as_ref().split('/').collect();
            if parts.len() != 6 {
                continue;
            }
            let Some(kind) = Kind::parse(parts[3]) else {
                continue;
            };
            let index = self.entry_key(kind, parts[4])?;
            let current = match self.entry(&index).await? {
                IndexRecord::Live { entry, .. } => Some(entry),
                IndexRecord::Missing | IndexRecord::Tombstone => None,
            };
            if current.is_none_or(|entry| entry.key != object.location.as_ref()) {
                let receipt = object.location.as_ref().replace("/objects/", "/published/");
                let published = match self.storage.head(true, &receipt).await {
                    Ok(_) => true,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                    Err(error) => return Err(error),
                };
                if !published
                    && object.last_modified.timestamp() + 2 * SESSION_SECONDS
                        >= Utc::now().timestamp()
                {
                    continue;
                }
                self.storage.delete(true, object.location.as_ref()).await?;
                self.storage.delete(true, &receipt).await?;
                self.storage
                    .delete(true, &self.marker(object.location.as_ref()))
                    .await?;
                deleted += 1;
            }
        }
        // A receipt can arrive after a racing retirement removed its object.
        let prefix = Path::from(format!("{}/published/", self.prefix));
        let mut receipts = self.metadata.list(Some(&prefix));
        while let Some(receipt) = receipts.try_next().await.map_err(storage_error)? {
            let key = receipt
                .location
                .as_ref()
                .replace("/published/", "/objects/");
            match self.storage.head(true, &key).await {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    self.storage.delete(true, receipt.location.as_ref()).await?;
                }
                Err(error) => return Err(error),
            }
        }
        // Access samples may arrive after an entry is deleted. Expiring old
        // samples bounds their lifetime too; lost samples only affect LRU quality.
        for kind in ["sessions", "access"] {
            let prefix = Path::from(format!("{}/{kind}/", self.prefix));
            let mut objects = self.metadata.list(Some(&prefix));
            while let Some(object) = objects.try_next().await.map_err(storage_error)? {
                if object.last_modified.timestamp() + 2 * SESSION_SECONDS < Utc::now().timestamp() {
                    self.storage.delete(true, object.location.as_ref()).await?;
                    deleted += 1;
                }
            }
        }
        Ok(deleted)
    }

    fn session_key(&self, resource: &str) -> String {
        format!(
            "{}/sessions/{}",
            self.prefix,
            hex::encode(Sha256::digest(resource))
        )
    }

    async fn load_session(&self, key: &str) -> io::Result<Option<(Session, UpdateVersion)>> {
        match self.metadata.get(&Path::from(format!("{key}/state"))).await {
            Ok(object) => {
                if object.meta.size > SESSION_LIMIT as u64 {
                    return Err(invalid("Upload session exceeds metadata limit"));
                }
                let version = UpdateVersion {
                    e_tag: object.meta.e_tag.clone(),
                    version: object.meta.version.clone(),
                };
                let bytes = object.bytes().await.map_err(storage_error)?;
                Ok(Some((Session::from_bytes(&bytes, &self.prefix)?, version)))
            }
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(error) => Err(storage_error(error)),
        }
    }

    async fn load_or_create_session(&self, key: &str, now: i64) -> io::Result<(Session, PutMode)> {
        match self.load_session(key).await? {
            Some((session, version)) => Ok((session, PutMode::Update(version))),
            None => Ok((Session::new(now), PutMode::Create)),
        }
    }

    async fn save_session(&self, key: &str, session: &Session, mode: PutMode) -> io::Result<()> {
        let bytes = serde_json::to_vec(session).map_err(io::Error::other)?;
        if bytes.len() > SESSION_LIMIT {
            return Err(invalid("Upload session exceeds metadata limit"));
        }
        self.metadata
            .put_opts(
                &Path::from(format!("{key}/state")),
                bytes.into(),
                PutOptions {
                    mode,
                    ..Default::default()
                },
            )
            .await
            .map_err(storage_error)?;
        Ok(())
    }

    pub(crate) async fn upload_status(
        &self,
        resource: &str,
        digest: &str,
        size: u64,
    ) -> io::Result<(u64, bool)> {
        let (committed, complete, _) = self
            .upload_status_with_session(resource, digest, size)
            .await?;
        Ok((committed, complete))
    }

    pub(crate) async fn upload_status_with_session(
        &self,
        resource: &str,
        digest: &str,
        size: u64,
    ) -> io::Result<(u64, bool, Option<LoadedSession>)> {
        if self
            .stat_kind(Kind::Cas, digest)
            .await?
            .is_some_and(|object| object.size == size)
        {
            return Ok((size, true, None));
        }
        let Some((session, version)) = self.load_session(&self.session_key(resource)).await? else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Upload session not found",
            ));
        };
        if session.is_expired(Utc::now().timestamp()) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Upload session not found",
            ));
        }
        let committed = session.committed;
        let complete = session.is_complete();
        Ok((
            committed,
            complete,
            Some(LoadedSession { session, version }),
        ))
    }

    pub(crate) async fn append(
        &self,
        resource: &str,
        digest: &str,
        size: u64,
        offset: u64,
        bytes: Vec<u8>,
    ) -> io::Result<u64> {
        let _changed = Changed(self);
        self.entry_key(Kind::Cas, digest)?;
        let key = self.session_key(resource);
        if size > self.max_blob_size() || bytes.len() > 8 * 1024 * 1024 {
            return Err(invalid("Upload exceeds capacity"));
        }
        let now = Utc::now().timestamp();
        let (mut session, mode) = self.load_or_create_session(&key, now).await?;
        session.open_chunks(offset, now)?;
        let next = offset
            .checked_add(bytes.len() as u64)
            .filter(|n| *n <= size)
            .ok_or_else(|| invalid("Upload exceeds declared size"))?;
        let chunk = if !bytes.is_empty() {
            // A complete receive buffer can be verified before its first PUT.
            // Store it at its immutable final location, but do not publish until
            // finish_write. Unpublished candidates retain the two-hour GC grace.
            let chunk = if offset == 0 && next == size {
                ChunkRef::VerifiedCandidate(self.verified_candidate(digest, &bytes)?)
            } else {
                ChunkRef::Staged(format!("{key}/chunks/{}", uuid::Uuid::now_v7()))
            };
            self.storage.put(true, chunk.key(), &bytes).await?;
            Some(chunk)
        } else {
            None
        };
        session.push_open_chunk(chunk, next);
        self.save_session(&key, &session, mode).await?;
        Ok(next)
    }

    /// Continuous uploads write each byte once. Closing the request stream
    /// checkpoints an immutable prefix; only a resumed RPC reads it back.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn write_stream(
        &self,
        resource: &str,
        digest: &str,
        size: u64,
        offset: u64,
        loaded: Option<LoadedSession>,
        body: Body,
        finished: Arc<AtomicBool>,
    ) -> io::Result<u64> {
        let _changed = Changed(self);
        let index = self.entry_key(Kind::Cas, digest)?;
        if size > self.max_blob_size() {
            return Err(invalid("Upload exceeds capacity"));
        }
        let now = Utc::now().timestamp();
        let session_key = self.session_key(resource);
        let (mut session, mode) = match loaded {
            Some(loaded) => (loaded.session, PutMode::Update(loaded.version)),
            None if offset == 0 => (Session::new(now), PutMode::Create),
            None => self.load_or_create_session(&session_key, now).await?,
        };
        let prior_keys: Vec<String> = session
            .open_chunks(offset, now)?
            .iter()
            .map(|c| c.key().to_owned())
            .collect();
        let key = format!(
            "{}/objects/cas/{digest}/{}",
            self.prefix,
            uuid::Uuid::now_v7()
        );
        let body = if prior_keys.is_empty() {
            body
        } else {
            let storage = self.storage.clone();
            let prefixes = stream::iter(prior_keys.into_iter().map(move |key| {
                let storage = storage.clone();
                async move {
                    let object = storage.open_stream(true, &key).await?;
                    Ok::<_, io::Error>(object.stream)
                }
            }))
            .buffered(1)
            .try_flatten();
            Body::from_stream(prefixes.chain(body.into_data_stream().map_err(io::Error::other)))
        };
        let (hash, received) = self.storage.write_prefix(&key, body, size).await?;
        if received == size && hash != digest {
            self.storage.delete(true, &key).await?;
            return Err(invalid("Bazel digest mismatch"));
        }
        if received == size && finished.load(Ordering::Relaxed) {
            self.publish(Kind::Cas, digest, index, key, size).await?;
        } else {
            // CAS only arbitrates competing updates to this upload ID, never
            // publication or another user's progress. Retain old prefixes for
            // racing readers; the orphan sweep removes them after its grace.
            session.checkpoint(key, received);
            self.save_session(&session_key, &session, mode).await?;
        }
        Ok(received)
    }

    pub(crate) async fn finish_upload(
        &self,
        resource: &str,
        digest: &str,
        size: u64,
    ) -> io::Result<()> {
        let _changed = Changed(self);
        let key = self.session_key(resource);
        let Some((mut session, version)) = self.load_session(&key).await? else {
            return Err(invalid("Upload session expired; use a new upload ID"));
        };
        let plan = session.finish_plan(size, Utc::now().timestamp())?;
        let chunks = match plan {
            FinishPlan::AlreadyComplete => return Ok(()),
            FinishPlan::PublishVerifiedCandidate(candidate_key) => {
                // A single complete candidate was verified before its session was
                // saved. It needs no sealing or payload transfer. upload_status
                // observes completion through the published index.
                return self
                    .publish(
                        Kind::Cas,
                        digest,
                        self.entry_key(Kind::Cas, digest)?,
                        candidate_key,
                        size,
                    )
                    .await;
            }
            FinishPlan::Assemble {
                chunks,
                needs_seal_write,
            } => {
                if needs_seal_write {
                    self.save_session(&key, &session, PutMode::Update(version))
                        .await?;
                }
                chunks
            }
        };
        let storage = self.storage.clone();
        let bodies = stream::iter(chunks.into_iter().map(move |key| {
            let storage = storage.clone();
            async move {
                let object = storage.open_stream(true, &key).await?;
                Ok::<_, io::Error>(object.stream)
            }
        }))
        .buffered(1);
        self.write_kind(
            Kind::Cas,
            digest,
            size,
            Body::from_stream(bodies.try_flatten()),
        )
        .await?;
        let Some((mut session, version)) = self.load_session(&key).await? else {
            return Ok(());
        };
        let to_delete = session.mark_complete();
        self.save_session(&key, &session, PutMode::Update(version))
            .await?;
        for chunk in to_delete {
            self.storage.delete(true, &chunk).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_stage_rejects_writes_after_seal_or_complete() {
        let now = 1_000;
        let mut session = Session::new(now);
        assert!(session.open_chunks(0, now).is_ok());
        session.push_open_chunk(Some(ChunkRef::Staged("c1".into())), 5);
        assert!(session.open_chunks(0, now).is_err());
        assert!(session.open_chunks(5, now).is_ok());
        assert!(matches!(
            session.finish_plan(5, now).unwrap(),
            FinishPlan::Assemble {
                needs_seal_write: true,
                ..
            }
        ));
        // Sealed sessions refuse further open writes (including write_stream).
        assert!(session.open_chunks(5, now).is_err());
        let removed = session.mark_complete();
        assert_eq!(removed, vec!["c1".to_owned()]);
        assert!(session.is_complete());
        assert!(session.open_chunks(5, now).is_err());
    }

    #[test]
    fn session_deserializes_legacy_json() {
        let raw = br#"{"expires":2000,"revision":"r1","chunks":["bazel/g/objects/cas/abc/1"],"committed":4,"sealed":false,"complete":false}"#;
        let session = Session::from_bytes(raw, "bazel/g").unwrap();
        assert_eq!(session.committed, 4);
        assert!(matches!(
            session.stage,
            SessionStage::Open { ref chunks }
                if chunks == &[ChunkRef::VerifiedCandidate("bazel/g/objects/cas/abc/1".into())]
        ));
    }
}
