//! Pure-Rust NAR core (`snowstead-nix-archive`) hashing and compressing in-process
//! into a synchronous writer.
use anyhow::{Context, bail};
use base64::Engine;
use snowstead_nix_archive::{Options, Sink};
use std::{
    io::{Read, Write},
    path::Path,
};

pub use snowstead_nix_archive::Digest;

#[cfg_attr(feature = "profiling", hotpath::measure)]
pub fn dump<W: Write>(
    path: &Path,
    size: u64,
    level: i32,
    threads: i32,
    writer: &mut W,
) -> anyhow::Result<Digest> {
    if !snowstead_nix_archive::SUPPORTED {
        // The native filesystem walker is Linux-only. Other supported systems
        // still use in-process compression and hashing over Nix's NAR stream.
        return dump_nix(path, size, level, threads, writer);
    }
    let opts = Options {
        level,
        threads,
        nar_size: size,
        window_log: 0,
        hash: true,
    };
    let mut sink = Sink::new(opts, writer).with_context(|| {
        format!(
            "NAR encoding failed for {} (the store path may have changed or be unreadable)",
            path.display()
        )
    })?;
    snowstead_nix_archive::dump(&mut sink, path).with_context(|| {
        format!(
            "NAR encoding failed for {} (the store path may have changed or be unreadable)",
            path.display()
        )
    })?;
    sink.finish().with_context(|| {
        format!(
            "NAR encoding failed for {} (the store path may have changed or be unreadable)",
            path.display()
        )
    })
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
pub fn dump_nix<W: Write>(
    path: &Path,
    size: u64,
    level: i32,
    threads: i32,
    writer: &mut W,
) -> anyhow::Result<Digest> {
    let mut child = std::process::Command::new("nix-store")
        .arg("--dump")
        .arg(path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .context("running nix-store --dump")?;
    let result = (|| {
        let opts = Options {
            level,
            threads,
            nar_size: size,
            window_log: 0,
            hash: true,
        };
        let mut sink = Sink::new(opts, writer).context("creating NAR compressor")?;
        let mut buf = vec![0; 1 << 20];
        let mut stdout = child.stdout.take().context("Nix stdout")?;
        loop {
            let n = stdout.read(&mut buf)?;
            if n == 0 {
                break;
            }
            sink.write(&buf[..n]).context("compressing NAR")?;
        }
        if !child.wait()?.success() {
            bail!("nix-store --dump failed")
        }
        sink.finish().context("finishing NAR compression")
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

pub(crate) fn parse_hash(hash: &str) -> Option<[u8; 32]> {
    if let Some(b64) = hash.strip_prefix("sha256-") {
        return base64::engine::general_purpose::STANDARD
            .decode(b64)
            .ok()?
            .try_into()
            .ok();
    }
    let encoded = hash.strip_prefix("sha256:")?;
    if encoded.len() == 64 {
        return hex::decode(encoded).ok()?.try_into().ok();
    }
    if encoded.len() != 52 {
        return None;
    }
    let alphabet = b"0123456789abcdfghijklmnpqrsvwxyz";
    let mut bytes = [0; 32];
    for (i, c) in encoded.bytes().rev().enumerate() {
        let value = alphabet.iter().position(|v| *v == c)? as u16;
        let bit = i * 5;
        if bit == 255 && value > 1 {
            return None;
        }
        bytes[bit / 8] |= (value << (bit % 8)) as u8;
        if bit % 8 > 3 && bit / 8 + 1 < 32 {
            bytes[bit / 8 + 1] |= (value >> (8 - bit % 8)) as u8;
        }
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};

    #[test]
    fn native_frames_match_nix() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("tree");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("small"), b"hello").unwrap();
        std::fs::write(root.join("large"), vec![17; 5 * 1024 * 1024 + 3]).unwrap();
        std::os::unix::fs::symlink("small", root.join("link")).unwrap();
        let reference = std::process::Command::new("nix-store")
            .arg("--dump")
            .arg(&root)
            .output()
            .unwrap();
        assert!(reference.status.success());
        let raw = &reference.stdout;
        let hash = Sha256::digest(raw);
        let expected = format!(
            "sha256-{}",
            base64::engine::general_purpose::STANDARD.encode(hash)
        );
        let mut bytes = Vec::new();
        let digest = dump(&root, raw.len() as u64, 3, 0, &mut bytes).unwrap();
        assert_eq!(Some(digest.nar_hash), parse_hash(&expected));
        assert_eq!(digest.nar_size, raw.len() as u64);
        assert_eq!(zstd::stream::decode_all(&bytes[..]).unwrap(), *raw);
        assert_eq!(digest.file_hash, <[u8; 32]>::from(Sha256::digest(&bytes)));
        for level in [0, 3] {
            let mut fallback = Vec::new();
            let digest = dump_nix(&root, raw.len() as u64, level, 0, &mut fallback).unwrap();
            let decoded = if level == 0 {
                fallback.clone()
            } else {
                zstd::stream::decode_all(&fallback[..]).unwrap()
            };
            assert_eq!(decoded, *raw);
            assert_eq!(digest.nar_hash, <[u8; 32]>::from(hash));
            assert_eq!(
                digest.file_hash,
                <[u8; 32]>::from(Sha256::digest(&fallback))
            );
            assert_eq!(digest.file_size, fallback.len() as u64);
        }
        #[cfg(target_os = "linux")]
        {
            let mut portable_bytes = Vec::new();
            let mut sink = Sink::new_portable(
                Options {
                    level: 3,
                    threads: 0,
                    nar_size: raw.len() as u64,
                    window_log: 0,
                    hash: true,
                },
                &mut portable_bytes,
            )
            .unwrap();
            snowstead_nix_archive::dump(&mut sink, &root).unwrap();
            let portable_digest = sink.finish().unwrap();
            assert_eq!(bytes, portable_bytes);
            assert_eq!(digest, portable_digest);
        }
        let mut threaded_bytes = Vec::new();
        let threaded = dump(&root, raw.len() as u64, 3, 2, &mut threaded_bytes).unwrap();
        assert_eq!(zstd::stream::decode_all(&threaded_bytes[..]).unwrap(), *raw);
        assert_eq!(
            threaded.file_hash,
            <[u8; 32]>::from(Sha256::digest(&threaded_bytes))
        );
        assert_eq!(threaded.nar_hash, digest.nar_hash);
        assert_eq!(threaded.nar_size, digest.nar_size);
    }
}
