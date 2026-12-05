//! Pure-Rust NAR serializer, single-pass zstd+SHA-256 sink, and bounded streaming verifier,
//! using `allockit` allocators (`PageAllocator`, `BufferFirstAllocator`, `ArenaAllocator`).

mod buf;
mod sha256;
mod sink;
mod verify;
mod walk;
mod zstd_ffi;

use std::fmt;
use std::io;

pub use sink::{Options, Sink};
pub use verify::{Compression, NAR_MAGIC, Verifier};
pub use walk::{SUPPORTED, dump};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Digest {
    pub file_hash: [u8; 32],
    pub file_size: u64,
    pub nar_hash: [u8; 32],
    pub nar_size: u64,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Zstd,
    OutOfMemory,
    UnsupportedFileType,
    FileChanged,
    NameTooLong,
    UnsupportedPlatform,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Zstd => f.write_str("zstd compression error"),
            Self::OutOfMemory => f.write_str("out of memory"),
            Self::UnsupportedFileType => f.write_str("unsupported file type in NAR"),
            Self::FileChanged => f.write_str("file changed while reading"),
            Self::NameTooLong => f.write_str("symlink target or name too long"),
            Self::UnsupportedPlatform => f.write_str("native NAR walker is Linux-only"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifyError {
    OutOfMemory,
    Zstd,
    Truncated,
    NotNar,
    SizeExceeded,
    /// An update already failed and released the verifier's resources.
    Failed,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfMemory => f.write_str("allocating NAR verifier"),
            Self::Zstd => f.write_str("invalid zstd stream"),
            Self::Truncated => f.write_str("truncated zstd stream"),
            Self::NotNar => f.write_str("missing NAR magic"),
            Self::SizeExceeded => {
                f.write_str("NAR exceeds the declared size or verifier counter limit")
            }
            Self::Failed => f.write_str("NAR verifier has already failed"),
        }
    }
}

impl std::error::Error for VerifyError {}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};

    fn fake_nar(body_len: usize) -> Vec<u8> {
        let mut nar = Vec::with_capacity(NAR_MAGIC.len() + body_len);
        nar.extend_from_slice(NAR_MAGIC);
        let mut s = 42u64;
        for i in 0..body_len {
            if i % 7 == 0 {
                s = s
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                nar.push((s >> 32) as u8);
            } else {
                nar.push(b'x');
            }
        }
        nar
    }

    fn round_trip(mut opts: Options, body_len: usize, pledge: bool) {
        let nar = fake_nar(body_len);
        if pledge {
            opts.nar_size = nar.len() as u64;
        }
        let mut out = Vec::new();
        let mut sink = Sink::new(opts, &mut out).unwrap();
        let mut off = 0;
        let mut step = 1;
        while off < nar.len() {
            let n = step.min(nar.len() - off);
            sink.write(&nar[off..off + n]).unwrap();
            off += n;
            step = step * 3 + 1;
        }
        let produced = sink.finish().unwrap();

        assert_eq!(produced.nar_hash, <[u8; 32]>::from(Sha256::digest(&nar)));
        assert_eq!(produced.nar_size, nar.len() as u64);
        assert_eq!(produced.file_size, out.len() as u64);

        let comp = if opts.level == 0 {
            Compression::None
        } else {
            Compression::Zstd
        };
        let mut v = Verifier::new_bounded(comp, u64::MAX).unwrap();
        for chunk in out.chunks(4093) {
            v.update(chunk).unwrap();
        }
        let verified = v.finish().unwrap();
        assert_eq!(produced, verified);
    }

    #[test]
    fn compress_then_verify_round_trips() {
        round_trip(
            Options {
                level: 3,
                threads: 0,
                ..Default::default()
            },
            1000,
            false,
        );
        round_trip(
            Options {
                level: 3,
                threads: 0,
                ..Default::default()
            },
            3 << 20,
            false,
        );
        round_trip(
            Options {
                level: 1,
                threads: 4,
                ..Default::default()
            },
            9 << 20,
            false,
        );
        round_trip(
            Options {
                level: 0,
                threads: 0,
                ..Default::default()
            },
            5000,
            false,
        );
    }

    #[test]
    fn long_distance_matching_with_pledged_size() {
        round_trip(
            Options {
                level: 3,
                window_log: 27,
                ..Default::default()
            },
            3 << 20,
            true,
        );
        round_trip(
            Options {
                level: 9,
                threads: 4,
                window_log: 27,
                ..Default::default()
            },
            9 << 20,
            true,
        );
        round_trip(
            Options {
                level: 3,
                ..Default::default()
            },
            1000,
            true,
        );
    }

    #[test]
    fn invalid_options_and_mismatched_pledges_refused() {
        let mut out = Vec::new();
        assert!(matches!(
            Sink::new(
                Options {
                    window_log: 28,
                    ..Default::default()
                },
                &mut out
            ),
            Err(Error::Zstd)
        ));

        let mut sink = Sink::new(
            Options {
                nar_size: 10,
                ..Default::default()
            },
            &mut out,
        )
        .unwrap();
        sink.write(b"only five").unwrap();
        assert!(matches!(sink.finish(), Err(Error::Zstd)));
    }

    #[test]
    fn verifier_rejects_truncated_and_non_nar() {
        let nar = fake_nar(100_000);
        let mut out = Vec::new();
        let mut sink = Sink::new(Options::default(), &mut out).unwrap();
        sink.write(&nar).unwrap();
        sink.finish().unwrap();

        let mut v = Verifier::new_bounded(Compression::Zstd, u64::MAX).unwrap();
        v.update(&out[..out.len() / 2]).unwrap();
        assert_eq!(v.finish(), Err(VerifyError::Truncated));

        let mut raw = Verifier::new_bounded(Compression::None, u64::MAX).unwrap();
        raw.update(b"definitely not a nar archive....").unwrap();
        assert_eq!(raw.finish(), Err(VerifyError::NotNar));
    }

    #[test]
    fn hash_false_writes_same_stream_without_hashing() {
        let nar = fake_nar(100_000);
        let mut out_hashed = Vec::new();
        let mut s1 = Sink::new(
            Options {
                level: 3,
                hash: true,
                ..Default::default()
            },
            &mut out_hashed,
        )
        .unwrap();
        s1.write(&nar).unwrap();
        let d1 = s1.finish().unwrap();

        let mut out_unhashed = Vec::new();
        let mut s2 = Sink::new(
            Options {
                level: 3,
                hash: false,
                ..Default::default()
            },
            &mut out_unhashed,
        )
        .unwrap();
        s2.write(&nar).unwrap();
        let d2 = s2.finish().unwrap();

        assert_eq!(out_hashed, out_unhashed);
        assert_eq!(d1.nar_size, d2.nar_size);
        assert_eq!(d1.file_size, d2.file_size);
        assert_eq!(d2.nar_hash, [0u8; 32]);
        assert_eq!(d2.file_hash, [0u8; 32]);
    }

    #[test]
    fn bounded_zstd_stops_before_hashing_oversized_output() {
        // 128 KiB RLE block encoded in 10 bytes, unknown frame size.
        let frame = b"\x28\xb5\x2f\xfd\x00\x38\x03\x00\x10x";
        let mut v = Verifier::new_bounded(Compression::Zstd, 24).unwrap();
        assert_eq!(v.update(frame), Err(VerifyError::SizeExceeded));
        assert_eq!(v.finish(), Err(VerifyError::Failed));
    }
}
