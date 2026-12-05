//! Minimal FFI bindings to system `libzstd` with thread-local context pooling.

use std::cell::RefCell;
use std::ffi::{c_int, c_uint, c_ulonglong, c_void};
use std::ptr::NonNull;

#[repr(C)]
pub(crate) struct CCtx {
    _private: [u8; 0],
}

#[repr(C)]
pub(crate) struct DCtx {
    _private: [u8; 0],
}

#[repr(C)]
pub(crate) struct InBuffer {
    pub src: *const c_void,
    pub size: usize,
    pub pos: usize,
}

#[repr(C)]
pub(crate) struct OutBuffer {
    pub dst: *mut c_void,
    pub size: usize,
    pub pos: usize,
}

pub(crate) const C_COMPRESSION_LEVEL: c_int = 100;
pub(crate) const C_WINDOW_LOG: c_int = 101;
pub(crate) const C_ENABLE_LONG_DISTANCE_MATCHING: c_int = 160;
pub(crate) const C_NB_WORKERS: c_int = 400;
pub(crate) const D_WINDOW_LOG_MAX: c_int = 100;

pub(crate) const E_CONTINUE: c_int = 0;
pub(crate) const E_END: c_int = 2;

pub(crate) const RESET_SESSION_AND_PARAMETERS: c_int = 3;

unsafe extern "C" {
    pub(crate) fn ZSTD_createCCtx() -> *mut CCtx;
    pub(crate) fn ZSTD_freeCCtx(cctx: *mut CCtx) -> usize;
    pub(crate) fn ZSTD_CCtx_reset(cctx: *mut CCtx, reset: c_int) -> usize;
    pub(crate) fn ZSTD_CCtx_setParameter(cctx: *mut CCtx, param: c_int, value: c_int) -> usize;
    pub(crate) fn ZSTD_compressStream2(
        cctx: *mut CCtx,
        output: *mut OutBuffer,
        input: *mut InBuffer,
        end_op: c_int,
    ) -> usize;
    pub(crate) fn ZSTD_CCtx_setPledgedSrcSize(
        cctx: *mut CCtx,
        pledged_src_size: c_ulonglong,
    ) -> usize;
    pub(crate) fn ZSTD_CStreamOutSize() -> usize;

    pub(crate) fn ZSTD_createDCtx() -> *mut DCtx;
    pub(crate) fn ZSTD_freeDCtx(dctx: *mut DCtx) -> usize;
    pub(crate) fn ZSTD_DCtx_reset(dctx: *mut DCtx, reset: c_int) -> usize;
    pub(crate) fn ZSTD_DCtx_setParameter(dctx: *mut DCtx, param: c_int, value: c_int) -> usize;
    pub(crate) fn ZSTD_decompressStream(
        dctx: *mut DCtx,
        output: *mut OutBuffer,
        input: *mut InBuffer,
    ) -> usize;
    pub(crate) fn ZSTD_DStreamOutSize() -> usize;

    pub(crate) fn ZSTD_isError(code: usize) -> c_uint;
}

#[inline]
pub(crate) fn is_error(code: usize) -> bool {
    unsafe { ZSTD_isError(code) != 0 }
}

const MAX_POOLED_CTX: usize = 4;

struct CtxPool<T> {
    items: Vec<NonNull<T>>,
    free_fn: unsafe extern "C" fn(*mut T) -> usize,
}

impl<T> CtxPool<T> {
    const fn new(free_fn: unsafe extern "C" fn(*mut T) -> usize) -> Self {
        Self {
            items: Vec::new(),
            free_fn,
        }
    }

    fn pop(&mut self) -> Option<NonNull<T>> {
        self.items.pop()
    }

    fn push(&mut self, ptr: NonNull<T>) {
        if self.items.len() < MAX_POOLED_CTX {
            self.items.push(ptr);
        } else {
            unsafe { (self.free_fn)(ptr.as_ptr()) };
        }
    }
}

impl<T> Drop for CtxPool<T> {
    fn drop(&mut self) {
        for ptr in self.items.drain(..) {
            unsafe { (self.free_fn)(ptr.as_ptr()) };
        }
    }
}

thread_local! {
    static DCTX_POOL: RefCell<CtxPool<DCtx>> = RefCell::new(CtxPool::new(ZSTD_freeDCtx));
    static CCTX_POOL: RefCell<CtxPool<CCtx>> = RefCell::new(CtxPool::new(ZSTD_freeCCtx));
}

pub(crate) struct PooledDCtx(NonNull<DCtx>);

// SAFETY: ZSTD_DCtx has no thread affinity and is exclusively owned.
unsafe impl Send for PooledDCtx {}

impl PooledDCtx {
    pub(crate) fn acquire() -> Option<Self> {
        let cached = DCTX_POOL
            .try_with(|pool| pool.borrow_mut().pop())
            .ok()
            .flatten();
        let ptr = match cached {
            Some(ptr) => {
                let rc = unsafe { ZSTD_DCtx_reset(ptr.as_ptr(), RESET_SESSION_AND_PARAMETERS) };
                if is_error(rc) {
                    unsafe { ZSTD_freeDCtx(ptr.as_ptr()) };
                    NonNull::new(unsafe { ZSTD_createDCtx() })?
                } else {
                    ptr
                }
            }
            None => NonNull::new(unsafe { ZSTD_createDCtx() })?,
        };
        Some(Self(ptr))
    }

    #[inline]
    pub(crate) fn as_ptr(&self) -> *mut DCtx {
        self.0.as_ptr()
    }
}

impl Drop for PooledDCtx {
    fn drop(&mut self) {
        if DCTX_POOL
            .try_with(|pool| pool.borrow_mut().push(self.0))
            .is_err()
        {
            unsafe { ZSTD_freeDCtx(self.0.as_ptr()) };
        }
    }
}

pub(crate) struct PooledCCtx(NonNull<CCtx>);

// SAFETY: ZSTD_CCtx has no thread affinity and is exclusively owned.
unsafe impl Send for PooledCCtx {}

impl PooledCCtx {
    pub(crate) fn acquire() -> Option<Self> {
        let cached = CCTX_POOL
            .try_with(|pool| pool.borrow_mut().pop())
            .ok()
            .flatten();
        let ptr = match cached {
            Some(ptr) => {
                let rc = unsafe { ZSTD_CCtx_reset(ptr.as_ptr(), RESET_SESSION_AND_PARAMETERS) };
                if is_error(rc) {
                    unsafe { ZSTD_freeCCtx(ptr.as_ptr()) };
                    NonNull::new(unsafe { ZSTD_createCCtx() })?
                } else {
                    ptr
                }
            }
            None => NonNull::new(unsafe { ZSTD_createCCtx() })?,
        };
        Some(Self(ptr))
    }

    #[inline]
    pub(crate) fn as_ptr(&self) -> *mut CCtx {
        self.0.as_ptr()
    }
}

impl Drop for PooledCCtx {
    fn drop(&mut self) {
        // Reset before pooling so multi-threaded worker pools are released promptly.
        let rc = unsafe { ZSTD_CCtx_reset(self.0.as_ptr(), RESET_SESSION_AND_PARAMETERS) };
        if is_error(rc)
            || CCTX_POOL
                .try_with(|pool| pool.borrow_mut().push(self.0))
                .is_err()
        {
            unsafe { ZSTD_freeCCtx(self.0.as_ptr()) };
        }
    }
}
