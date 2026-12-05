//! Fast Linux filesystem NAR serializer using `openat`/`getdents64`/`statx`/`fstat`/`mmap`
//! and `allockit` (`BufferFirstAllocator` + `ArenaAllocator` + `PageAllocator`) for
//! zero-syscall directory metadata allocation.

use std::io::Write;
use std::path::Path;

use crate::Error;
use crate::sink::Sink;

pub const SUPPORTED: bool = cfg!(target_os = "linux");

/// Serialize `path` as a NAR into `sink`.
#[cfg(target_os = "linux")]
pub fn dump<W: Write>(sink: &mut Sink<W>, path: &Path) -> Result<(), Error> {
    linux::dump(sink, path)
}

#[cfg(not(target_os = "linux"))]
pub fn dump<W: Write>(_sink: &mut Sink<W>, _path: &Path) -> Result<(), Error> {
    Err(Error::UnsupportedPlatform)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{CString, c_char, c_int};
    use std::io::{self, Write};
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use allockit::{ArenaAllocator, BufferFirstAllocator, PageAllocator};

    use crate::Error;
    use crate::buf::PageBuf;
    use crate::sink::{IN_CAPACITY, Sink};

    const MMAP_THRESHOLD: u64 = IN_CAPACITY as u64;
    const MMAP_WINDOW: usize = 64 << 20;
    const ARENA_FAST_BUF: usize = 256 << 10;

    // Pre-encoded NAR structural tokens (length-prefixed + 8-byte padded).
    const NAR_MAGIC: &[u8] = b"\x0d\0\0\0\0\0\0\0nix-archive-1\0\0\0";
    // "(" "type" "regular" "contents"
    const REG_PREFIX: &[u8] = concat_nar!(b"(", b"type", b"regular", b"contents");
    // "(" "type" "regular" "executable" "" "contents"
    const EXEC_PREFIX: &[u8] =
        concat_nar!(b"(", b"type", b"regular", b"executable", b"", b"contents");
    // "(" "type" "directory"
    const DIR_PREFIX: &[u8] = concat_nar!(b"(", b"type", b"directory");
    // "(" "type" "symlink" "target"
    const SYMLINK_PREFIX: &[u8] = concat_nar!(b"(", b"type", b"symlink", b"target");
    // "entry" "(" "name"
    const ENTRY_PREFIX: &[u8] = concat_nar!(b"entry", b"(", b"name");
    // "node"
    const ENTRY_NODE: &[u8] = concat_nar!(b"node");
    // ")"
    const CLOSE_PAREN: &[u8] = concat_nar!(b")");

    macro_rules! concat_nar {
        ($($s:literal),+ $(,)?) => {{
            const LEN: usize = 0 $(+ 8 + $s.len().next_multiple_of(8))+;
            const BUF: [u8; LEN] = {
                let mut out = [0u8; LEN];
                let mut pos = 0usize;
                $(
                    let bytes: &[u8] = $s;
                    let len_bytes = (bytes.len() as u64).to_le_bytes();
                    let mut i = 0;
                    while i < 8 {
                        out[pos + i] = len_bytes[i];
                        i += 1;
                    }
                    pos += 8;
                    let mut j = 0;
                    while j < bytes.len() {
                        out[pos + j] = bytes[j];
                        j += 1;
                    }
                    pos += bytes.len().next_multiple_of(8);
                )+
                let _ = pos;
                out
            };
            &BUF
        }};
    }
    use concat_nar;

    struct Fd(c_int);
    impl Drop for Fd {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }

    #[derive(Clone, Copy)]
    enum Kind {
        Regular,
        Executable,
        Symlink,
        Directory,
    }

    #[derive(Clone, Copy)]
    struct Node {
        kind: Kind,
        size: u64,
    }

    fn stat_at(dirfd: c_int, name: *const c_char) -> Result<Node, Error> {
        let mut stx = MaybeUninit::<libc::statx>::zeroed();
        let rc = unsafe {
            libc::statx(
                dirfd,
                name,
                libc::AT_SYMLINK_NOFOLLOW,
                libc::STATX_TYPE | libc::STATX_MODE | libc::STATX_SIZE,
                stx.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::Io(io::Error::last_os_error()));
        }
        let stx = unsafe { stx.assume_init() };
        let mode = stx.stx_mode as libc::mode_t;
        match mode & libc::S_IFMT {
            libc::S_IFREG => Ok(Node {
                kind: if mode & 0o100 != 0 {
                    Kind::Executable
                } else {
                    Kind::Regular
                },
                size: stx.stx_size,
            }),
            libc::S_IFLNK => Ok(Node {
                kind: Kind::Symlink,
                size: stx.stx_size,
            }),
            libc::S_IFDIR => Ok(Node {
                kind: Kind::Directory,
                size: 0,
            }),
            _ => Err(Error::UnsupportedFileType),
        }
    }

    type WalkArena<'a> = ArenaAllocator<BufferFirstAllocator<'a, PageAllocator>>;

    struct Entry {
        off: u32,
        len: u32,
        dtype: u8,
    }

    struct Walker<'a, 'b, W: Write> {
        sink: &'b mut Sink<W>,
        arena: &'b WalkArena<'a>,
        dents: &'b mut [u8],
    }

    impl<'a, 'b, W: Write> Walker<'a, 'b, W> {
        fn node(&mut self, dirfd: c_int, name: *const c_char, n: Node) -> Result<(), Error> {
            match n.kind {
                Kind::Regular | Kind::Executable => {
                    let fd = self.open_readonly(dirfd, name)?;
                    self.write_regular_fd(fd.0, matches!(n.kind, Kind::Executable), n.size)
                }
                Kind::Symlink => {
                    self.sink.write(SYMLINK_PREFIX)?;
                    let mut buf = [0u8; 4096];
                    let got = unsafe {
                        libc::readlinkat(dirfd, name, buf.as_mut_ptr().cast(), buf.len())
                    };
                    if got < 0 {
                        return Err(Error::Io(io::Error::last_os_error()));
                    }
                    let got = got as usize;
                    if got >= buf.len() {
                        return Err(Error::NameTooLong);
                    }
                    self.sink.write_nar_str(&buf[..got])?;
                    self.sink.write(CLOSE_PAREN)
                }
                Kind::Directory => {
                    self.sink.write(DIR_PREFIX)?;
                    self.directory(dirfd, name)?;
                    self.sink.write(CLOSE_PAREN)
                }
            }
        }

        /// Fast path for `DT_REG` directory entries: single `openat` + `fstat`
        /// instead of `statx` + `openat` (halves kernel path lookups).
        fn regular_entry(&mut self, dirfd: c_int, name: *const c_char) -> Result<(), Error> {
            let fd = self.open_readonly(dirfd, name)?;
            let mut st = MaybeUninit::<libc::stat>::zeroed();
            if unsafe { libc::fstat(fd.0, st.as_mut_ptr()) } != 0 {
                return Err(Error::Io(io::Error::last_os_error()));
            }
            let st = unsafe { st.assume_init() };
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Err(Error::FileChanged);
            }
            let executable = (st.st_mode & 0o100) != 0;
            self.write_regular_fd(fd.0, executable, st.st_size as u64)
        }

        #[inline]
        fn open_readonly(&self, dirfd: c_int, name: *const c_char) -> Result<Fd, Error> {
            let fd = unsafe {
                libc::openat(
                    dirfd,
                    name,
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0,
                )
            };
            if fd < 0 {
                return Err(Error::Io(io::Error::last_os_error()));
            }
            Ok(Fd(fd))
        }

        fn write_regular_fd(
            &mut self,
            fd: c_int,
            executable: bool,
            size: u64,
        ) -> Result<(), Error> {
            self.sink
                .write(if executable { EXEC_PREFIX } else { REG_PREFIX })?;
            self.sink.write_u64(size)?;

            let mut done: u64 = 0;
            if size >= MMAP_THRESHOLD {
                while done < size {
                    let window = (size - done).min(MMAP_WINDOW as u64) as usize;
                    let ptr = unsafe {
                        libc::mmap(
                            std::ptr::null_mut(),
                            window,
                            libc::PROT_READ,
                            libc::MAP_PRIVATE | libc::MAP_POPULATE,
                            fd,
                            done as libc::off_t,
                        )
                    };
                    if ptr == libc::MAP_FAILED {
                        if unsafe { libc::lseek(fd, done as libc::off_t, libc::SEEK_SET) } < 0 {
                            return Err(Error::Io(io::Error::last_os_error()));
                        }
                        break;
                    }
                    let slice = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), window) };
                    let write_res = self.sink.write(slice);
                    unsafe { libc::munmap(ptr, window) };
                    write_res?;
                    done += window as u64;
                }
            }

            let mut remaining = size - done;
            while remaining > 0 {
                let mut dst = self.sink.spare();
                if dst.is_empty() {
                    self.sink.flush()?;
                    dst = self.sink.spare();
                }
                let want = remaining.min(dst.len() as u64) as usize;
                let got = unsafe { libc::read(fd, dst.as_mut_ptr().cast(), want) };
                if got < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(Error::Io(err));
                }
                if got == 0 {
                    return Err(Error::FileChanged);
                }
                let got = got as usize;
                remaining -= got as u64;
                self.sink.commit(got)?;
            }

            self.sink.write_pad(size)?;
            self.sink.write(CLOSE_PAREN)
        }

        fn directory(&mut self, parent: c_int, name: *const c_char) -> Result<(), Error> {
            let fd = unsafe {
                libc::openat(
                    parent,
                    name,
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0,
                )
            };
            if fd < 0 {
                return Err(Error::Io(io::Error::last_os_error()));
            }
            let fd = Fd(fd);

            // Bump-allocate directory metadata in `allockit::ArenaAllocator` backed by
            // a pooled `BufferFirstAllocator` -> zero heap/mmap syscalls for typical trees.
            let mut entries: Vec<Entry, &WalkArena<'a>> = Vec::with_capacity_in(64, self.arena);
            let mut names: Vec<u8, &WalkArena<'a>> = Vec::with_capacity_in(1024, self.arena);

            loop {
                let n = unsafe {
                    libc::syscall(
                        libc::SYS_getdents64,
                        fd.0,
                        self.dents.as_mut_ptr(),
                        self.dents.len(),
                    )
                };
                if n < 0 {
                    return Err(Error::Io(io::Error::last_os_error()));
                }
                if n == 0 {
                    break;
                }
                let n = n as usize;
                let mut off = 0usize;
                while off < n {
                    let reclen =
                        u16::from_ne_bytes([self.dents[off + 16], self.dents[off + 17]]) as usize;
                    let dtype = self.dents[off + 18];
                    let name_start = off + 19;
                    let name_end = self.dents[name_start..off + reclen]
                        .iter()
                        .position(|&b| b == 0)
                        .map(|p| name_start + p)
                        .unwrap_or(off + reclen);
                    let entry_name = &self.dents[name_start..name_end];
                    off += reclen;

                    if entry_name == b"." || entry_name == b".." {
                        continue;
                    }
                    let name_off = names.len() as u32;
                    names.extend_from_slice(entry_name);
                    names.push(0);
                    entries.push(Entry {
                        off: name_off,
                        len: entry_name.len() as u32,
                        dtype,
                    });
                }
            }

            // NAR entries are ordered bytewise.
            entries.sort_unstable_by(|a, b| {
                let sa = &names[a.off as usize..(a.off + a.len) as usize];
                let sb = &names[b.off as usize..(b.off + b.len) as usize];
                sa.cmp(sb)
            });

            for entry in &entries {
                let name_bytes = &names[entry.off as usize..(entry.off + entry.len) as usize];
                let name_ptr = names[entry.off as usize..].as_ptr().cast::<c_char>();

                self.sink.write(ENTRY_PREFIX)?;
                self.sink.write_nar_str(name_bytes)?;
                self.sink.write(ENTRY_NODE)?;

                match entry.dtype {
                    libc::DT_REG => self.regular_entry(fd.0, name_ptr)?,
                    libc::DT_DIR => {
                        self.sink.write(DIR_PREFIX)?;
                        self.directory(fd.0, name_ptr)?;
                        self.sink.write(CLOSE_PAREN)?;
                    }
                    libc::DT_LNK => {
                        self.node(
                            fd.0,
                            name_ptr,
                            Node {
                                kind: Kind::Symlink,
                                size: 0,
                            },
                        )?;
                    }
                    _ => {
                        let child = stat_at(fd.0, name_ptr)?;
                        self.node(fd.0, name_ptr, child)?;
                    }
                }
                self.sink.write(CLOSE_PAREN)?;
            }

            Ok(())
        }
    }

    pub(super) fn dump<W: Write>(sink: &mut Sink<W>, path: &Path) -> Result<(), Error> {
        let path_c = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| Error::Io(io::Error::new(io::ErrorKind::InvalidInput, "NUL in path")))?;

        // 256 KiB pooled `PageBuf` backs `BufferFirstAllocator` -> spills to `PageAllocator` if needed.
        let mut backing = PageBuf::acquire(ARENA_FAST_BUF).ok_or(Error::OutOfMemory)?;
        let bfa = BufferFirstAllocator::new_in(PageAllocator, backing.as_uninit_mut_slice());
        let arena = ArenaAllocator::new_in(bfa);
        let mut dents = PageBuf::acquire(64 * 1024).ok_or(Error::OutOfMemory)?;

        let root = stat_at(libc::AT_FDCWD, path_c.as_ptr())?;
        sink.write(NAR_MAGIC)?;
        let mut walker = Walker {
            sink,
            arena: &arena,
            dents: dents.as_mut_slice(),
        };
        walker.node(libc::AT_FDCWD, path_c.as_ptr(), root)
    }
}
