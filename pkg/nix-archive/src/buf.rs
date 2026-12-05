//! Page-aligned buffers backed by `allockit::PageAllocator` with thread-local reuse.

use std::alloc::{Allocator, Layout};
use std::cell::RefCell;
use std::ptr::NonNull;

use allockit::PageAllocator;

const MAX_POOLED_BUFS: usize = 2;

/// A page-aligned mutable byte buffer allocated with `allockit::PageAllocator`.
pub(crate) struct PageBuf {
    ptr: NonNull<u8>,
    len: usize,
    layout: Layout,
}

// SAFETY: `PageBuf` uniquely owns its allocation and has no thread affinity.
unsafe impl Send for PageBuf {}

impl PageBuf {
    pub(crate) fn alloc_in<A: Allocator>(alloc: &A, len: usize) -> Option<Self> {
        if len == 0 {
            return Some(Self {
                ptr: NonNull::dangling(),
                len: 0,
                layout: Layout::new::<u8>(),
            });
        }
        let layout = Layout::from_size_align(len, 4096).ok()?;
        let block = alloc.allocate(layout).ok()?;
        Some(Self {
            ptr: block.cast::<u8>(),
            len,
            layout,
        })
    }

    /// Acquire a `PageBuf` of exact `len` from the thread-local pool or `PageAllocator`.
    pub(crate) fn acquire(len: usize) -> Option<Self> {
        if len == 0 {
            return Self::alloc_in(&PageAllocator, 0);
        }
        let cached = BUF_POOL
            .try_with(|pool| {
                let mut pool = pool.borrow_mut();
                let idx = pool.iter().position(|b| b.len == len)?;
                Some(pool.swap_remove(idx))
            })
            .ok()
            .flatten();
        match cached {
            Some(buf) => Some(buf),
            None => Self::alloc_in(&PageAllocator, len),
        }
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        if self.len == 0 {
            return &[];
        }
        // SAFETY: `self.ptr` is valid for `self.len` bytes; callers only read initialized prefixes.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    #[inline]
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        if self.len == 0 {
            return &mut [];
        }
        // SAFETY: `self.ptr` is uniquely owned and valid for `self.len` bytes.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    #[inline]
    pub(crate) fn as_uninit_mut_slice(&mut self) -> &mut [std::mem::MaybeUninit<u8>] {
        if self.len == 0 {
            return &mut [];
        }
        // SAFETY: `self.ptr` is uniquely owned and valid for `self.len` bytes.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr().cast(), self.len) }
    }

    #[inline]
    pub(crate) fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    fn free_now(&mut self) {
        if self.len != 0 {
            // SAFETY: `self.ptr` was allocated by `PageAllocator` with `self.layout`.
            unsafe { PageAllocator.deallocate(self.ptr, self.layout) };
            self.len = 0;
        }
    }
}

impl Drop for PageBuf {
    fn drop(&mut self) {
        if self.len == 0 {
            return;
        }
        let buf = Self {
            ptr: self.ptr,
            len: self.len,
            layout: self.layout,
        };
        self.len = 0;
        let returned = BUF_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            let same_len = pool.iter().filter(|b| b.len == buf.len).count();
            if same_len < MAX_POOLED_BUFS {
                pool.push(buf);
                Ok(())
            } else {
                Err(buf)
            }
        });
        match returned {
            Ok(Ok(())) => {}
            Ok(Err(mut buf)) => buf.free_now(),
            Err(_) => {
                // Thread-local already destroyed; reconstruct and free directly.
                let mut buf = Self {
                    ptr: self.ptr,
                    len: self.layout.size(),
                    layout: self.layout,
                };
                buf.free_now();
            }
        }
    }
}

struct BufPool(Vec<PageBuf>);

impl Drop for BufPool {
    fn drop(&mut self) {
        for mut buf in self.0.drain(..) {
            buf.free_now();
        }
    }
}

thread_local! {
    static BUF_POOL: RefCell<BufPool> = const { RefCell::new(BufPool(Vec::new())) };
}

impl std::ops::Deref for BufPool {
    type Target = Vec<PageBuf>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for BufPool {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
