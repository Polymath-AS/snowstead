//! Bounded streaming SHA-256, NAR magic checking, and optional zstd decompression.
//!
//! Uses `allockit::PageAllocator`-backed pooled output buffers and thread-local
//! pooled `ZSTD_DCtx` contexts to minimize per-upload allocation overhead.

use crate::buf::PageBuf;
use crate::sha256::Sha256;
use crate::zstd_ffi::{self, InBuffer, OutBuffer, PooledDCtx};
use crate::{Digest, VerifyError};

pub const NAR_MAGIC: &[u8; 24] = b"\x0d\x00\x00\x00\x00\x00\x00\x00nix-archive-1\x00\x00\x00";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Compression {
    None,
    Zstd,
}

struct ZstdState {
    dctx: PooledDCtx,
    out_buf: PageBuf,
    nar_hasher: Sha256,
    /// Last `ZSTD_decompressStream` result; 0 means a frame just ended.
    frame_state: usize,
}

pub struct Verifier {
    file_hasher: Sha256,
    file_size: u64,
    nar_size: u64,
    max_nar_size: u64,
    zstd: Option<ZstdState>,
    head: [u8; NAR_MAGIC.len()],
    failed: bool,
}

impl Verifier {
    /// Reject output beyond `max_nar_size` during `update`, not after decompression.
    /// `finish` still permits shorter streams; callers must compare expected sizes.
    #[cfg_attr(feature = "profiling", hotpath::measure)]
    pub fn new_bounded(compression: Compression, max_nar_size: u64) -> Result<Self, VerifyError> {
        Self::new_inner(compression, max_nar_size, false)
    }

    #[doc(hidden)]
    pub fn new_bounded_portable(
        compression: Compression,
        max_nar_size: u64,
    ) -> Result<Self, VerifyError> {
        Self::new_inner(compression, max_nar_size, true)
    }

    fn new_inner(
        compression: Compression,
        max_nar_size: u64,
        portable: bool,
    ) -> Result<Self, VerifyError> {
        let make_hasher = || {
            if portable {
                Sha256::new_portable()
            } else {
                Sha256::new()
            }
        };

        let zstd = match compression {
            Compression::None => None,
            Compression::Zstd => {
                let dctx = PooledDCtx::acquire().ok_or(VerifyError::OutOfMemory)?;
                // Match stock Nix and Sink's largest supported long-distance window (128 MiB).
                if zstd_ffi::is_error(unsafe {
                    zstd_ffi::ZSTD_DCtx_setParameter(
                        dctx.as_ptr(),
                        zstd_ffi::D_WINDOW_LOG_MAX,
                        27,
                    )
                }) {
                    return Err(VerifyError::Zstd);
                }
                let out_len = unsafe { zstd_ffi::ZSTD_DStreamOutSize() } * 4;
                let out_buf = PageBuf::acquire(out_len).ok_or(VerifyError::OutOfMemory)?;
                Some(ZstdState {
                    dctx,
                    out_buf,
                    nar_hasher: make_hasher(),
                    frame_state: 0,
                })
            }
        };

        Ok(Self {
            file_hasher: make_hasher(),
            file_size: 0,
            nar_size: 0,
            max_nar_size,
            zstd,
            head: [0u8; NAR_MAGIC.len()],
            failed: false,
        })
    }

    #[inline]
    fn record_head(&mut self, data: &[u8]) {
        if self.nar_size < self.head.len() as u64 {
            let off = self.nar_size as usize;
            let n = data.len().min(self.head.len() - off);
            self.head[off..off + n].copy_from_slice(&data[..n]);
        }
    }

    fn fail(&mut self) {
        self.failed = true;
        // Immediately release zstd context & output buffer on error.
        self.zstd = None;
    }

    #[cfg_attr(feature = "profiling", hotpath::measure)]
    pub fn update(&mut self, data: &[u8]) -> Result<(), VerifyError> {
        if self.failed {
            return Err(VerifyError::Failed);
        }
        let res = self.update_inner(data);
        if res.is_err() {
            self.fail();
        }
        res
    }

    fn update_inner(&mut self, data: &[u8]) -> Result<(), VerifyError> {
        if data.is_empty() {
            return Ok(());
        }
        if data.len() as u64 > u64::MAX - self.file_size {
            return Err(VerifyError::SizeExceeded);
        }

        if self.zstd.is_none() {
            // Uncompressed fast path: check ceiling first so oversized input isn't hashed,
            // and hash the bytes ONCE (`file_hash == nar_hash`).
            if data.len() as u64 > self.max_nar_size - self.nar_size {
                return Err(VerifyError::SizeExceeded);
            }
            self.record_head(data);
            self.file_hasher.update(data);
            self.file_size += data.len() as u64;
            self.nar_size += data.len() as u64;
            return Ok(());
        }

        self.file_hasher.update(data);
        self.file_size += data.len() as u64;

        let mut input = InBuffer {
            src: data.as_ptr().cast(),
            size: data.len(),
            pos: 0,
        };

        loop {
            let z = self.zstd.as_mut().expect("checked is_some above");
            // Allow one sentinel byte past the ceiling to distinguish exact
            // completion (including frame trailers) from excess output.
            let remaining = (self.max_nar_size - self.nar_size).saturating_add(1);
            let output_size = (z.out_buf.len() as u64).min(remaining) as usize;
            let mut output = OutBuffer {
                dst: z.out_buf.as_mut_ptr().cast(),
                size: output_size,
                pos: 0,
            };
            let rc = unsafe {
                zstd_ffi::ZSTD_decompressStream(z.dctx.as_ptr(), &mut output, &mut input)
            };
            if zstd_ffi::is_error(rc) {
                return Err(VerifyError::Zstd);
            }
            z.frame_state = rc;
            if output.pos > 0 {
                let produced = output.pos;
                if produced as u64 > self.max_nar_size - self.nar_size {
                    return Err(VerifyError::SizeExceeded);
                }
                let out_slice = &z.out_buf.as_slice()[..produced];
                if self.nar_size < self.head.len() as u64 {
                    let off = self.nar_size as usize;
                    let n = produced.min(self.head.len() - off);
                    self.head[off..off + n].copy_from_slice(&out_slice[..n]);
                }
                z.nar_hasher.update(out_slice);
                self.nar_size += produced as u64;
            }
            // Done once the input is consumed and zstd has no more buffered output.
            if input.pos == input.size && output.pos < output.size {
                break;
            }
        }
        Ok(())
    }

    #[cfg_attr(feature = "profiling", hotpath::measure)]
    pub fn finish(self) -> Result<Digest, VerifyError> {
        if self.failed {
            return Err(VerifyError::Failed);
        }
        if let Some(ref z) = self.zstd
            && z.frame_state != 0
        {
            return Err(VerifyError::Truncated);
        }
        if self.nar_size < self.head.len() as u64 || &self.head != NAR_MAGIC {
            return Err(VerifyError::NotNar);
        }
        let file_hash = self.file_hasher.finalize();
        let nar_hash = match self.zstd {
            Some(z) => z.nar_hasher.finalize(),
            None => file_hash,
        };
        Ok(Digest {
            file_hash,
            file_size: self.file_size,
            nar_hash,
            nar_size: self.nar_size,
        })
    }
}
