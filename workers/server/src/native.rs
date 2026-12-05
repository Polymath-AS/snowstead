//! Bounded streaming SHA-256, NAR magic checking, and optional zstd decompression.
//!
//! This does not validate the NAR grammar. In particular, a raw stream with valid
//! magic and a truncated or malformed body can succeed. Callers must compare the
//! returned hashes and sizes with their expected values when those are known.

pub use snowstead_nix_archive::{Compression, Verifier};
#[cfg(test)]
pub use snowstead_nix_archive::{Digest, VerifyError as Error};

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};

    const MAGIC: &[u8] = snowstead_nix_archive::NAR_MAGIC;

    // An independently serialized regular-file NAR.
    fn nar(contents: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for value in [
            b"nix-archive-1".as_slice(),
            b"(",
            b"type",
            b"regular",
            b"contents",
            contents,
            b")",
        ] {
            bytes.extend_from_slice(&(value.len() as u64).to_le_bytes());
            bytes.extend_from_slice(value);
            bytes.resize(bytes.len().next_multiple_of(8), 0);
        }
        bytes
    }

    fn verify(mode: Compression, bytes: &[u8], chunk: usize) -> Result<Digest, Error> {
        let mut v = Verifier::new_bounded(mode, u64::MAX)?;
        v.update(&[])?;
        for part in bytes.chunks(chunk) {
            v.update(part)?;
        }
        v.finish()
    }

    fn expected(file: &[u8], raw: &[u8]) -> Digest {
        Digest {
            file_hash: Sha256::digest(file).into(),
            file_size: file.len() as u64,
            nar_hash: Sha256::digest(raw).into(),
            nar_size: raw.len() as u64,
        }
    }

    #[test]
    fn bounded_raw_and_zstd_exact_and_one_byte_excess() {
        let raw = nar(&vec![b'x'; 1024 * 1024]);
        let compressed = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        for portable in [true, false] {
            for (mode, bytes) in [
                (Compression::None, raw.as_slice()),
                (Compression::Zstd, compressed.as_slice()),
            ] {
                for chunk in [1, 29, bytes.len()] {
                    let mut exact = if portable {
                        Verifier::new_bounded_portable(mode, raw.len() as u64).unwrap()
                    } else {
                        Verifier::new_bounded(mode, raw.len() as u64).unwrap()
                    };
                    for part in bytes.chunks(chunk) {
                        exact.update(part).unwrap();
                    }
                    assert_eq!(exact.finish().unwrap(), expected(bytes, &raw));

                    let mut excess = if portable {
                        Verifier::new_bounded_portable(mode, raw.len() as u64 - 1).unwrap()
                    } else {
                        Verifier::new_bounded(mode, raw.len() as u64 - 1).unwrap()
                    };
                    let error = bytes
                        .chunks(chunk)
                        .find_map(|part| excess.update(part).err());
                    assert_eq!(error, Some(Error::SizeExceeded));
                    assert_eq!(excess.update(&[]), Err(Error::Failed));
                    assert_eq!(excess.finish(), Err(Error::Failed));
                }
            }
        }
    }

    #[test]
    fn rejects_high_expansion_in_one_update_and_releases_native_state() {
        let raw = nar(&vec![0; 16 * 1024 * 1024]);
        let compressed = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        assert!(compressed.len() < 4096);
        for ceiling in [0, MAGIC.len() as u64, 1024 * 1024] {
            let mut v = Verifier::new_bounded(Compression::Zstd, ceiling).unwrap();
            assert_eq!(v.update(&compressed), Err(Error::SizeExceeded));
            assert_eq!(v.finish(), Err(Error::Failed));
        }
        assert_eq!(
            verify(Compression::None, MAGIC, 1).unwrap(),
            expected(MAGIC, MAGIC)
        );
    }

    #[test]
    fn accepts_client_window_limit_and_rejects_larger_history() {
        let mut allowed = Verifier::new_bounded(Compression::Zstd, 1024).unwrap();
        allowed.update(&[0x28, 0xb5, 0x2f, 0xfd, 0, 0x88]).unwrap();
        assert_eq!(allowed.finish(), Err(Error::Truncated));
        let mut rejected = Verifier::new_bounded(Compression::Zstd, 1024).unwrap();
        assert_eq!(
            rejected.update(&[0x28, 0xb5, 0x2f, 0xfd, 0, 0x90]),
            Err(Error::Zstd)
        );
    }

    #[hegel::test]
    fn fragmented_frames_preserve_hashes_sizes_and_bounds(tc: hegel::TestCase) {
        use hegel::generators as gs;

        let contents = tc.draw(gs::vecs(gs::integers::<u8>()).max_size(8192));
        let raw = nar(&contents);
        let split = tc.draw(gs::integers::<usize>().max_value(raw.len()));
        let mut compressed = zstd::stream::encode_all(&raw[..split], 3).unwrap();
        compressed.extend(zstd::stream::encode_all(&raw[split..], 3).unwrap());
        for portable in [true, false] {
            for (mode, bytes) in [
                (Compression::None, raw.as_slice()),
                (Compression::Zstd, compressed.as_slice()),
            ] {
                let boundary = tc.draw(gs::integers::<usize>().max_value(bytes.len()));
                let chunk = tc.draw(gs::integers::<usize>().min_value(1).max_value(bytes.len()));
                let mut exact = if portable {
                    Verifier::new_bounded_portable(mode, raw.len() as u64).unwrap()
                } else {
                    Verifier::new_bounded(mode, raw.len() as u64).unwrap()
                };
                exact.update(&bytes[..boundary]).unwrap();
                exact.update(&[]).unwrap();
                for part in bytes[boundary..].chunks(chunk) {
                    exact.update(part).unwrap();
                }
                assert_eq!(exact.finish().unwrap(), expected(bytes, &raw));

                let mut excess = if portable {
                    Verifier::new_bounded_portable(mode, raw.len() as u64 - 1).unwrap()
                } else {
                    Verifier::new_bounded(mode, raw.len() as u64 - 1).unwrap()
                };
                assert_eq!(excess.update(bytes), Err(Error::SizeExceeded));
                assert_eq!(excess.update(&[]), Err(Error::Failed));
                assert_eq!(excess.finish(), Err(Error::Failed));
            }
        }
    }

    #[test]
    fn drains_multiple_output_buffers_and_concatenated_frames() {
        let raw = nar(&vec![b'x'; 2 * 1024 * 1024]);
        let split = 31;
        let mut compressed = zstd::stream::encode_all(&raw[..split], 3).unwrap();
        compressed.extend(zstd::stream::encode_all(&raw[split..], 3).unwrap());
        for chunk in [1, 29, compressed.len()] {
            assert_eq!(
                verify(Compression::Zstd, &compressed, chunk).unwrap(),
                expected(&compressed, &raw)
            );
        }
    }

    #[test]
    fn rejects_short_magic_and_incomplete_compressed_frames() {
        for len in 0..MAGIC.len() {
            assert_eq!(
                verify(Compression::None, &MAGIC[..len], 1),
                Err(Error::NotNar)
            );
        }
        let raw = nar(b"hello\n");
        let compressed = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        for len in 0..compressed.len() {
            assert!(verify(Compression::Zstd, &compressed[..len], 1).is_err());
        }
    }

    #[test]
    fn rejects_corruption_and_does_not_resume_after_error() {
        let mut raw = nar(b"hello\n");
        raw[8] ^= 1;
        assert_eq!(verify(Compression::None, &raw, 1), Err(Error::NotNar));
        let compressed = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        assert_eq!(
            verify(Compression::Zstd, &compressed, 1),
            Err(Error::NotNar)
        );

        let mut v = Verifier::new_bounded(Compression::Zstd, u64::MAX).unwrap();
        assert_eq!(v.update(b"not a zstd frame"), Err(Error::Zstd));
        assert_eq!(v.update(&[]), Err(Error::Failed));
        assert_eq!(v.finish(), Err(Error::Failed));

        let mut encoder = zstd::stream::Encoder::new(Vec::new(), 3).unwrap();
        encoder.include_checksum(true).unwrap();
        std::io::Write::write_all(&mut encoder, &nar(b"hello\n")).unwrap();
        let mut compressed = encoder.finish().unwrap();
        *compressed.last_mut().unwrap() ^= 1;
        assert_eq!(verify(Compression::Zstd, &compressed, 1), Err(Error::Zstd));
    }

    #[test]
    fn only_magic_not_full_nar_structure_is_checked() {
        assert_eq!(
            verify(Compression::None, MAGIC, 1).unwrap(),
            expected(MAGIC, MAGIC)
        );
        let mut body = MAGIC.to_vec();
        body.extend_from_slice(b"not a valid NAR body");
        assert_eq!(
            verify(Compression::None, &body, 1).unwrap(),
            expected(&body, &body)
        );
    }
}
