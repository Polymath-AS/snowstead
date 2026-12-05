//! Single-pass compressing and dual-hashing NAR sink.

use std::ffi::c_int;
use std::io::Write;

use crate::buf::PageBuf;
use crate::sha256::Sha256;
use crate::zstd_ffi::{self, InBuffer, OutBuffer, PooledCCtx};
use crate::{Digest, Error};

/// Input buffer capacity (1 MiB). Writes at least this large bypass buffering.
pub(crate) const IN_CAPACITY: usize = 1 << 20;

/// NAR streams below this size compress on the calling thread.
const MULTITHREAD_THRESHOLD: u64 = 4 << 20;

#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// 0 disables compression (raw NAR output).
    pub level: i32,
    /// zstd worker threads; 0 compresses on the calling thread.
    pub threads: i32,
    /// Exact NAR size when known (0 when unknown). Pledged to zstd when non-zero.
    pub nar_size: u64,
    /// 0 keeps the level's default window; otherwise LDM window 2^window_log (10..=27).
    pub window_log: i32,
    /// false skips both SHA-256 passes; digest carries sizes only.
    pub hash: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            level: 3,
            threads: 0,
            nar_size: 0,
            window_log: 0,
            hash: true,
        }
    }
}

pub struct Sink<W: Write> {
    hash: bool,
    nar_hasher: Sha256,
    nar_size: u64,
    file_hasher: Sha256,
    file_size: u64,
    cctx: Option<PooledCCtx>,
    in_buf: PageBuf,
    in_len: usize,
    out_buf: PageBuf,
    writer: W,
}

impl<W: Write> Sink<W> {
    pub fn new(options: Options, writer: W) -> Result<Self, Error> {
        Self::new_inner(options, writer, false)
    }

    #[doc(hidden)]
    pub fn new_portable(options: Options, writer: W) -> Result<Self, Error> {
        Self::new_inner(options, writer, true)
    }

    fn new_inner(options: Options, writer: W, portable: bool) -> Result<Self, Error> {
        let in_buf = PageBuf::acquire(IN_CAPACITY).ok_or(Error::OutOfMemory)?;

        let (cctx, out_len) = if options.level != 0 {
            let ctx = PooledCCtx::acquire().ok_or(Error::OutOfMemory)?;
            let ptr = ctx.as_ptr();
            if zstd_ffi::is_error(unsafe {
                zstd_ffi::ZSTD_CCtx_setParameter(
                    ptr,
                    zstd_ffi::C_COMPRESSION_LEVEL,
                    options.level as c_int,
                )
            }) {
                return Err(Error::Zstd);
            }
            if options.threads > 0
                && (options.nar_size == 0 || options.nar_size >= MULTITHREAD_THRESHOLD)
            {
                // Fails harmlessly on a single-threaded libzstd build.
                unsafe {
                    zstd_ffi::ZSTD_CCtx_setParameter(
                        ptr,
                        zstd_ffi::C_NB_WORKERS,
                        options.threads as c_int,
                    );
                }
            }
            if options.window_log != 0 {
                if !(10..=27).contains(&options.window_log) {
                    return Err(Error::Zstd);
                }
                if zstd_ffi::is_error(unsafe {
                    zstd_ffi::ZSTD_CCtx_setParameter(
                        ptr,
                        zstd_ffi::C_ENABLE_LONG_DISTANCE_MATCHING,
                        1,
                    )
                }) {
                    return Err(Error::Zstd);
                }
                if zstd_ffi::is_error(unsafe {
                    zstd_ffi::ZSTD_CCtx_setParameter(
                        ptr,
                        zstd_ffi::C_WINDOW_LOG,
                        options.window_log as c_int,
                    )
                }) {
                    return Err(Error::Zstd);
                }
            }
            if options.nar_size > 0
                && zstd_ffi::is_error(unsafe {
                    zstd_ffi::ZSTD_CCtx_setPledgedSrcSize(ptr, options.nar_size)
                })
            {
                return Err(Error::Zstd);
            }
            let out_len = unsafe { zstd_ffi::ZSTD_CStreamOutSize() };
            (Some(ctx), out_len)
        } else {
            (None, 0)
        };

        let out_buf = PageBuf::acquire(out_len).ok_or(Error::OutOfMemory)?;
        let (nar_hasher, file_hasher) = if portable {
            (Sha256::new_portable(), Sha256::new_portable())
        } else {
            (Sha256::new(), Sha256::new())
        };

        Ok(Self {
            hash: options.hash,
            nar_hasher,
            nar_size: 0,
            file_hasher,
            file_size: 0,
            cctx,
            in_buf,
            in_len: 0,
            out_buf,
            writer,
        })
    }

    /// Buffered write of NAR bytes.
    #[inline]
    pub fn write(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let cap = self.in_buf.len();
        if self.in_len + bytes.len() <= cap {
            self.in_buf.as_mut_slice()[self.in_len..self.in_len + bytes.len()]
                .copy_from_slice(bytes);
            self.in_len += bytes.len();
            return Ok(());
        }
        self.flush()?;
        if bytes.len() >= cap {
            self.feed(bytes)
        } else {
            self.in_buf.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
            self.in_len = bytes.len();
            Ok(())
        }
    }

    /// Fast-path NAR string writer: writes u64 LE length + bytes + 8-byte zero padding in one check.
    #[inline]
    pub(crate) fn write_nar_str(&mut self, s: &[u8]) -> Result<(), Error> {
        let padded = s.len().next_multiple_of(8);
        let total = 8 + padded;
        if self.in_len + total <= self.in_buf.len() {
            let dst = &mut self.in_buf.as_mut_slice()[self.in_len..self.in_len + total];
            dst[..8].copy_from_slice(&(s.len() as u64).to_le_bytes());
            dst[8..8 + s.len()].copy_from_slice(s);
            if padded > s.len() {
                dst[8 + s.len()..].fill(0);
            }
            self.in_len += total;
            return Ok(());
        }
        self.write(&(s.len() as u64).to_le_bytes())?;
        self.write(s)?;
        let rem = s.len() & 7;
        if rem != 0 {
            self.write(&[0u8; 8][..8 - rem])?;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn write_u64(&mut self, n: u64) -> Result<(), Error> {
        self.write(&n.to_le_bytes())
    }

    #[inline]
    pub(crate) fn write_pad(&mut self, n: u64) -> Result<(), Error> {
        let rem = (n & 7) as usize;
        if rem != 0 {
            self.write(&[0u8; 8][..8 - rem])?;
        }
        Ok(())
    }

    /// Free tail of the input buffer, for callers that read directly into it.
    #[inline]
    pub(crate) fn spare(&mut self) -> &mut [u8] {
        &mut self.in_buf.as_mut_slice()[self.in_len..]
    }

    #[inline]
    pub(crate) fn commit(&mut self, n: usize) -> Result<(), Error> {
        self.in_len += n;
        if self.in_len == self.in_buf.len() {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), Error> {
        if self.in_len == 0 {
            return Ok(());
        }
        let len = self.in_len;
        self.in_len = 0;
        // Borrow `in_buf` without overlapping `&mut self` by taking a raw slice
        // (`feed` only reads `data` and writes to `out_buf` / `writer` / hashers).
        let ptr = self.in_buf.as_slice().as_ptr();
        // SAFETY: `in_buf` is not mutated or reallocated during `feed`.
        let pending = unsafe { std::slice::from_raw_parts(ptr, len) };
        self.feed(pending)
    }

    fn feed(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.hash {
            self.nar_hasher.update(data);
        }
        self.nar_size += data.len() as u64;
        let Some(cctx_ptr) = self.cctx.as_ref().map(PooledCCtx::as_ptr) else {
            return self.emit(data);
        };
        let mut input = InBuffer {
            src: data.as_ptr().cast(),
            size: data.len(),
            pos: 0,
        };
        while input.pos < input.size {
            let mut output = OutBuffer {
                dst: self.out_buf.as_mut_ptr().cast(),
                size: self.out_buf.len(),
                pos: 0,
            };
            let rc = unsafe {
                zstd_ffi::ZSTD_compressStream2(
                    cctx_ptr,
                    &mut output,
                    &mut input,
                    zstd_ffi::E_CONTINUE,
                )
            };
            if zstd_ffi::is_error(rc) {
                return Err(Error::Zstd);
            }
            if output.pos > 0 {
                let ptr = self.out_buf.as_slice().as_ptr();
                let out_slice = unsafe { std::slice::from_raw_parts(ptr, output.pos) };
                self.emit(out_slice)?;
            }
        }
        Ok(())
    }

    #[inline]
    fn emit(&mut self, data: &[u8]) -> Result<(), Error> {
        // Uncompressed output is the NAR itself: hash once, not twice.
        if self.hash && self.cctx.is_some() {
            self.file_hasher.update(data);
        }
        self.file_size += data.len() as u64;
        self.writer.write_all(data).map_err(Error::Io)
    }

    pub fn finish(mut self) -> Result<Digest, Error> {
        self.flush()?;
        if let Some(cctx_ptr) = self.cctx.as_ref().map(PooledCCtx::as_ptr) {
            let mut input = InBuffer {
                src: std::ptr::null(),
                size: 0,
                pos: 0,
            };
            loop {
                let mut output = OutBuffer {
                    dst: self.out_buf.as_mut_ptr().cast(),
                    size: self.out_buf.len(),
                    pos: 0,
                };
                let remaining = unsafe {
                    zstd_ffi::ZSTD_compressStream2(
                        cctx_ptr,
                        &mut output,
                        &mut input,
                        zstd_ffi::E_END,
                    )
                };
                if zstd_ffi::is_error(remaining) {
                    return Err(Error::Zstd);
                }
                if output.pos > 0 {
                    let ptr = self.out_buf.as_slice().as_ptr();
                    let out_slice = unsafe { std::slice::from_raw_parts(ptr, output.pos) };
                    self.emit(out_slice)?;
                }
                if remaining == 0 {
                    break;
                }
            }
        }
        let (nar_hash, file_hash) = if !self.hash {
            ([0u8; 32], [0u8; 32])
        } else {
            let nh = self.nar_hasher.finalize();
            let fh = if self.cctx.is_some() {
                self.file_hasher.finalize()
            } else {
                nh
            };
            (nh, fh)
        };
        Ok(Digest {
            file_hash,
            file_size: self.file_size,
            nar_hash,
            nar_size: self.nar_size,
        })
    }
}
