//! Pure-Rust Linux `/dev/fuse` kernel UAPI (ABI 7.31) wire structures, opcodes, flags,
//! packet encoders/decoders, kernel push-invalidation frames, and POSIX `errno` mappings.

use openboxsync_core::box_api::BoxApiError;
use openboxsync_core::hydration::HydrationError;
use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub(crate) const FUSE_KERNEL_VERSION: u32 = 7;
pub(crate) const FUSE_SUPPORTED_MINOR_VERSION: u32 = 31;
pub(crate) const FUSE_ROOT_ID: u64 = openboxsync_core::virtual_fs::VIRTUAL_ROOT_NODE_ID;
pub(crate) const VIRTUAL_NOINDEX_INO: u64 = openboxsync_core::virtual_fs::VIRTUAL_NOINDEX_NODE_ID;
pub(crate) const VIRTUAL_ROOT_MARKER_INO: u64 =
    openboxsync_core::virtual_fs::VIRTUAL_ROOT_MARKER_NODE_ID;

pub(crate) const FUSE_MAX_WRITE_BYTES: u32 = 1024 * 1024; // 1 MiB
pub(crate) const FUSE_READ_BUF_BYTES: usize = (FUSE_MAX_WRITE_BYTES as usize) + 8192;

// FUSE opcodes (`include/uapi/linux/fuse.h`)
pub(crate) const FUSE_LOOKUP: u32 = 1;
pub(crate) const FUSE_FORGET: u32 = 2;
pub(crate) const FUSE_GETATTR: u32 = 3;
pub(crate) const FUSE_SETATTR: u32 = 4;
pub(crate) const FUSE_MKNOD: u32 = 8;
pub(crate) const FUSE_MKDIR: u32 = 9;
pub(crate) const FUSE_UNLINK: u32 = 10;
pub(crate) const FUSE_RMDIR: u32 = 11;
pub(crate) const FUSE_RENAME: u32 = 12;
pub(crate) const FUSE_OPEN: u32 = 14;
pub(crate) const FUSE_READ: u32 = 15;
pub(crate) const FUSE_WRITE: u32 = 16;
pub(crate) const FUSE_STATFS: u32 = 17;
pub(crate) const FUSE_RELEASE: u32 = 18;
pub(crate) const FUSE_FSYNC: u32 = 20;
pub(crate) const FUSE_SETXATTR: u32 = 21;
pub(crate) const FUSE_GETXATTR: u32 = 22;
pub(crate) const FUSE_LISTXATTR: u32 = 23;
pub(crate) const FUSE_REMOVEXATTR: u32 = 24;
pub(crate) const FUSE_FLUSH: u32 = 25;
pub(crate) const FUSE_INIT: u32 = 26;
pub(crate) const FUSE_OPENDIR: u32 = 27;
pub(crate) const FUSE_READDIR: u32 = 28;
pub(crate) const FUSE_RELEASEDIR: u32 = 29;
pub(crate) const FUSE_FSYNCDIR: u32 = 30;
pub(crate) const FUSE_ACCESS: u32 = 34;
pub(crate) const FUSE_CREATE: u32 = 35;
pub(crate) const FUSE_INTERRUPT: u32 = 36;
pub(crate) const FUSE_DESTROY: u32 = 38;
pub(crate) const FUSE_BATCH_FORGET: u32 = 42;
#[allow(dead_code)]
pub(crate) const FUSE_READDIRPLUS: u32 = 44;
pub(crate) const FUSE_RENAME2: u32 = 45;
pub(crate) const FUSE_SYNCFS: u32 = 50;

// FUSE INIT flags
pub(crate) const FUSE_ASYNC_READ: u32 = 1 << 0;
pub(crate) const FUSE_ATOMIC_O_TRUNC: u32 = 1 << 3;
pub(crate) const FUSE_BIG_WRITES: u32 = 1 << 5;
pub(crate) const FUSE_AUTO_INVAL_DATA: u32 = 1 << 12;
#[allow(dead_code)]
pub(crate) const FUSE_DO_READDIRPLUS: u32 = 1 << 13;
#[allow(dead_code)]
pub(crate) const FUSE_READDIRPLUS_AUTO: u32 = 1 << 14;
pub(crate) const FUSE_PARALLEL_DIROPS: u32 = 1 << 18;
pub(crate) const FUSE_MAX_PAGES: u32 = 1 << 22;

// FUSE OPEN / OPENDIR reply flags
#[allow(dead_code)]
pub(crate) const FOPEN_DIRECT_IO: u32 = 1 << 0;
#[allow(dead_code)]
pub(crate) const FOPEN_KEEP_CACHE: u32 = 1 << 1;
#[allow(dead_code)]
pub(crate) const FOPEN_CACHE_DIR: u32 = 1 << 3;

// FUSE kernel asynchronous notification codes (`FuseOutHeader.unique = 0`, `error = FUSE_NOTIFY_*`)
pub(crate) const FUSE_NOTIFY_INVAL_INODE: i32 = 2;
pub(crate) const FUSE_NOTIFY_INVAL_ENTRY: i32 = 3;

// FUSE SETATTR `valid` bitmasks
pub(crate) const FATTR_SIZE: u32 = 1 << 3;
pub(crate) const FATTR_MTIME: u32 = 1 << 5;
pub(crate) const FATTR_FH: u32 = 1 << 6;
pub(crate) const FATTR_MTIME_NOW: u32 = 1 << 8;

// Linux `renameat2` flags
pub(crate) const RENAME_NOREPLACE: u32 = 1 << 0;
pub(crate) const RENAME_EXCHANGE: u32 = 1 << 1;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseInHeader {
    pub len: u32,
    pub opcode: u32,
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub total_extlen: u16,
    pub padding: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseOutHeader {
    pub len: u32,
    pub error: i32,
    pub unique: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FuseAttr {
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub atimensec: u32,
    pub mtimensec: u32,
    pub ctimensec: u32,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    pub blksize: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FuseEntryOut {
    pub nodeid: u64,
    pub generation: u64,
    pub entry_valid: u64,
    pub attr_valid: u64,
    pub entry_valid_nsec: u32,
    pub attr_valid_nsec: u32,
    pub attr: FuseAttr,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FuseAttrOut {
    pub attr_valid: u64,
    pub attr_valid_nsec: u32,
    pub dummy: u32,
    pub attr: FuseAttr,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseForgetIn {
    pub nlookup: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseBatchForgetIn {
    pub count: u32,
    pub dummy: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseForgetOne {
    pub nodeid: u64,
    pub nlookup: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseSetattrIn {
    pub valid: u32,
    pub padding: u32,
    pub fh: u64,
    pub size: u64,
    pub lock_owner: u64,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub atimensec: u32,
    pub mtimensec: u32,
    pub ctimensec: u32,
    pub mode: u32,
    pub unused4: u32,
    pub uid: u32,
    pub gid: u32,
    pub unused5: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseMknodIn {
    pub mode: u32,
    pub rdev: u32,
    pub umask: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseMkdirIn {
    pub mode: u32,
    pub umask: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseRenameIn {
    pub newdir: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseRename2In {
    pub newdir: u64,
    pub flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseOpenIn {
    pub flags: u32,
    pub open_flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseCreateIn {
    pub flags: u32,
    pub mode: u32,
    pub umask: u32,
    pub open_flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FuseOpenOut {
    pub fh: u64,
    pub open_flags: u32,
    pub backing_id: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FuseCreateOut {
    pub entry: FuseEntryOut,
    pub open: FuseOpenOut,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseReadIn {
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
    pub read_flags: u32,
    pub lock_owner: u64,
    pub flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseWriteIn {
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
    pub write_flags: u32,
    pub lock_owner: u64,
    pub flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FuseWriteOut {
    pub size: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseFlushIn {
    pub fh: u64,
    pub unused: u32,
    pub padding: u32,
    pub lock_owner: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseReleaseIn {
    pub fh: u64,
    pub flags: u32,
    pub release_flags: u32,
    pub lock_owner: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseFsyncIn {
    pub fh: u64,
    pub fsync_flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseSetxattrCompatIn {
    pub size: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseGetxattrIn {
    pub size: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FuseGetxattrOut {
    pub size: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseInterruptIn {
    pub unique: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub(crate) struct FuseAccessIn {
    pub mask: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FuseKstatfs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
    pub frsize: u32,
    pub padding: u32,
    pub spare: [u32; 6],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FuseStatfsOut {
    pub st: FuseKstatfs,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseInitPrefixIn {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FuseInitOut {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
    pub max_background: u16,
    pub congestion_threshold: u16,
    pub max_write: u32,
    pub time_gran: u32,
    pub max_pages: u16,
    pub map_alignment: u16,
    pub flags2: u32,
    pub max_stack_depth: u32,
    pub request_timeout: u16,
    pub unused: [u16; 11],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuseDirentHeader {
    pub ino: u64,
    pub off: u64,
    pub namelen: u32,
    pub typ: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub(crate) struct FuseDirentPlusHeader {
    pub entry_out: FuseEntryOut,
    pub dirent: FuseDirentHeader,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub(crate) struct FuseNotifyInvalInodeOut {
    pub ino: u64,
    pub off: i64,
    pub len: i64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub(crate) struct FuseNotifyInvalEntryOut {
    pub parent: u64,
    pub namelen: u32,
    pub flags: u32,
}

/// Non-blocking single-packet read from `/dev/fuse`. Loops past `EINTR` and `ENOENT`
/// (kernel-interrupted FUSE requests) so edge-triggered `AsyncFd` never stalls; returns `Ok(None)`
/// on `ENODEV` (clean unmount) and `Err(WouldBlock)` on `EAGAIN`.
pub(crate) fn read_one_fuse_packet(fuse_fd: RawFd, buf: &mut [u8]) -> io::Result<Option<Vec<u8>>> {
    loop {
        let n = unsafe { libc::read(fuse_fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            let len = n as usize;
            return Ok(Some(buf[..len].to_vec()));
        }
        if n == 0 {
            return Ok(None);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) | Some(libc::ENOENT) => continue,
            Some(libc::ENODEV) => return Ok(None),
            _ => return Err(err),
        }
    }
}

pub(crate) fn write_fuse_reply(fuse_fd: RawFd, unique: u64, payload: &[u8]) {
    let hdr = FuseOutHeader {
        len: (size_of::<FuseOutHeader>() + payload.len()) as u32,
        error: 0,
        unique,
    };
    let hdr_bytes = pod_to_slice(&hdr);
    let iov = [
        libc::iovec {
            iov_base: hdr_bytes.as_ptr() as *mut libc::c_void,
            iov_len: hdr_bytes.len(),
        },
        libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        },
    ];
    let iovcnt = if payload.is_empty() { 1 } else { 2 };
    loop {
        let rc = unsafe { libc::writev(fuse_fd, iov.as_ptr(), iovcnt) };
        if rc >= 0 {
            break;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
}

pub(crate) fn write_fuse_error(fuse_fd: RawFd, unique: u64, pos_errno: i32) {
    let errno = pos_errno.abs().max(1);
    let hdr = FuseOutHeader {
        len: size_of::<FuseOutHeader>() as u32,
        error: -errno,
        unique,
    };
    let hdr_bytes = pod_to_slice(&hdr);
    loop {
        let rc = unsafe { libc::write(fuse_fd, hdr_bytes.as_ptr().cast(), hdr_bytes.len()) };
        if rc >= 0 {
            break;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
}

/// Sends a kernel dcache entry invalidation (`FUSE_NOTIFY_INVAL_ENTRY`, `unique = 0`) for
/// `(parent_ino, name)` without blocking callers.
#[allow(dead_code)]
pub(crate) fn write_fuse_notify_inval_entry(fuse_fd: RawFd, parent_ino: u64, name: &str) {
    if fuse_fd < 0 || name.is_empty() {
        return;
    }
    let name_bytes = name.as_bytes();
    let body = FuseNotifyInvalEntryOut {
        parent: parent_ino,
        namelen: name_bytes.len() as u32,
        flags: 0,
    };
    let nul = [0u8; 1];
    let hdr = FuseOutHeader {
        len: (size_of::<FuseOutHeader>()
            + size_of::<FuseNotifyInvalEntryOut>()
            + name_bytes.len()
            + 1) as u32,
        error: FUSE_NOTIFY_INVAL_ENTRY,
        unique: 0,
    };
    let hdr_bytes = pod_to_slice(&hdr);
    let body_bytes = pod_to_slice(&body);
    let iov = [
        libc::iovec {
            iov_base: hdr_bytes.as_ptr() as *mut libc::c_void,
            iov_len: hdr_bytes.len(),
        },
        libc::iovec {
            iov_base: body_bytes.as_ptr() as *mut libc::c_void,
            iov_len: body_bytes.len(),
        },
        libc::iovec {
            iov_base: name_bytes.as_ptr() as *mut libc::c_void,
            iov_len: name_bytes.len(),
        },
        libc::iovec {
            iov_base: nul.as_ptr() as *mut libc::c_void,
            iov_len: nul.len(),
        },
    ];
    loop {
        let rc = unsafe { libc::writev(fuse_fd, iov.as_ptr(), 4) };
        if rc >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
}

/// Sends a kernel inode attribute/page-cache invalidation (`FUSE_NOTIFY_INVAL_INODE`, `unique = 0`).
#[allow(dead_code)]
pub(crate) fn write_fuse_notify_inval_inode(fuse_fd: RawFd, ino: u64, off: i64, len: i64) {
    if fuse_fd < 0 || ino == 0 {
        return;
    }
    let body = FuseNotifyInvalInodeOut { ino, off, len };
    let hdr = FuseOutHeader {
        len: (size_of::<FuseOutHeader>() + size_of::<FuseNotifyInvalInodeOut>()) as u32,
        error: FUSE_NOTIFY_INVAL_INODE,
        unique: 0,
    };
    let hdr_bytes = pod_to_slice(&hdr);
    let body_bytes = pod_to_slice(&body);
    let iov = [
        libc::iovec {
            iov_base: hdr_bytes.as_ptr() as *mut libc::c_void,
            iov_len: hdr_bytes.len(),
        },
        libc::iovec {
            iov_base: body_bytes.as_ptr() as *mut libc::c_void,
            iov_len: body_bytes.len(),
        },
    ];
    loop {
        let rc = unsafe { libc::writev(fuse_fd, iov.as_ptr(), 2) };
        if rc >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
}

/// Appends an 8-byte-aligned `fuse_dirent` record into `out` if it fits within `max_cap`.
pub(crate) fn append_fuse_dirent(
    out: &mut Vec<u8>,
    max_cap: usize,
    ino: u64,
    next_offset: u64,
    dt_type: u32,
    name_bytes: &[u8],
) -> bool {
    let raw_len = size_of::<FuseDirentHeader>() + name_bytes.len();
    let aligned_len = (raw_len + 7) & !7;
    if out.len() + aligned_len > max_cap {
        return false;
    }

    let hdr = FuseDirentHeader {
        ino,
        off: next_offset,
        namelen: name_bytes.len() as u32,
        typ: dt_type,
    };
    out.extend_from_slice(pod_to_slice(&hdr));
    out.extend_from_slice(name_bytes);
    let pad = aligned_len - raw_len;
    if pad > 0 {
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    true
}

/// Appends an 8-byte-aligned `fuse_direntplus` record (`FuseEntryOut` + `FuseDirentHeader` + `name`)
/// into `out` if it fits within `max_cap`.
#[allow(dead_code)]
pub(crate) fn append_fuse_dirent_plus(
    out: &mut Vec<u8>,
    max_cap: usize,
    entry_out: FuseEntryOut,
    ino: u64,
    next_offset: u64,
    dt_type: u32,
    name_bytes: &[u8],
) -> bool {
    let raw_len = size_of::<FuseDirentPlusHeader>() + name_bytes.len();
    let aligned_len = (raw_len + 7) & !7;
    if out.len() + aligned_len > max_cap {
        return false;
    }

    let hdr = FuseDirentPlusHeader {
        entry_out,
        dirent: FuseDirentHeader {
            ino,
            off: next_offset,
            namelen: name_bytes.len() as u32,
            typ: dt_type,
        },
    };
    out.extend_from_slice(pod_to_slice(&hdr));
    out.extend_from_slice(name_bytes);
    let pad = aligned_len - raw_len;
    if pad > 0 {
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    true
}

pub(crate) fn encode_xattr_reply(value: &[u8], max_size: u32) -> Result<Vec<u8>, i32> {
    if max_size == 0 {
        let out = FuseGetxattrOut {
            size: value.len() as u32,
            padding: 0,
        };
        return Ok(pod_to_bytes(&out));
    }
    if (max_size as usize) < value.len() {
        return Err(libc::ERANGE);
    }
    Ok(value.to_vec())
}

pub(crate) fn statvfs_bytes(path: &Path) -> io::Result<(u64, u64)> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let unit = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    Ok((
        (st.f_blocks as u64).saturating_mul(unit),
        (st.f_bavail as u64).saturating_mul(unit),
    ))
}

pub(crate) unsafe fn read_pod_unaligned<T: Copy>(bytes: &[u8], offset: usize) -> T {
    debug_assert!(offset + size_of::<T>() <= bytes.len());
    unsafe { std::ptr::read_unaligned(bytes.as_ptr().add(offset).cast::<T>()) }
}

pub(crate) fn try_read_pod<T: Copy>(bytes: &[u8]) -> Option<T> {
    if bytes.len() < size_of::<T>() {
        None
    } else {
        Some(unsafe { read_pod_unaligned(bytes, 0) })
    }
}

pub(crate) fn pod_to_slice<T: Copy>(val: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts((val as *const T).cast::<u8>(), size_of::<T>()) }
}

pub(crate) fn pod_to_bytes<T: Copy>(val: &T) -> Vec<u8> {
    pod_to_slice(val).to_vec()
}

pub(crate) fn parse_cstr(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let nul_pos = bytes.iter().position(|&b| b == 0)?;
    let s = std::str::from_utf8(&bytes[..nul_pos]).ok()?;
    Some((s, &bytes[nul_pos + 1..]))
}

pub(crate) fn parse_two_cstrs(bytes: &[u8]) -> Option<(&str, &str)> {
    let (first, rest) = parse_cstr(bytes)?;
    let (second, _) = parse_cstr(rest)?;
    Some((first, second))
}

pub(crate) fn io_err_to_errno(err: io::Error) -> i32 {
    if let Some(raw) = err.raw_os_error() {
        return raw;
    }
    match err.kind() {
        io::ErrorKind::NotFound => libc::ENOENT,
        io::ErrorKind::PermissionDenied => libc::EACCES,
        io::ErrorKind::AlreadyExists => libc::EEXIST,
        io::ErrorKind::InvalidInput => libc::EINVAL,
        io::ErrorKind::WouldBlock => libc::EAGAIN,
        io::ErrorKind::Interrupted => libc::EINTR,
        _ => libc::EIO,
    }
}

pub(crate) fn box_api_err_to_errno(err: BoxApiError) -> i32 {
    match err {
        BoxApiError::NotFound(_) => libc::ENOENT,
        BoxApiError::Forbidden { .. } => libc::EACCES,
        BoxApiError::Conflict { .. } => libc::EEXIST,
        BoxApiError::StorageQuotaExceeded { .. } => libc::ENOSPC,
        BoxApiError::FileSizeLimitExceeded { .. } => libc::EFBIG,
        BoxApiError::Api {
            code: Some(ref c), ..
        } if c.contains("not_empty") => libc::ENOTEMPTY,
        BoxApiError::Api {
            code: Some(ref c), ..
        } if c.contains("item_name_too_long") => libc::ENAMETOOLONG,
        BoxApiError::Api {
            code: Some(ref c), ..
        } if c.contains("item_name_invalid") => libc::EINVAL,
        BoxApiError::Api {
            status: 400,
            ref message,
            ..
        } if message.contains("255") => libc::ENAMETOOLONG,
        BoxApiError::Io(io_err) => io_err_to_errno(io_err),
        _ => libc::EIO,
    }
}

pub(crate) fn hydration_err_to_errno(err: HydrationError) -> i32 {
    match err {
        HydrationError::ThumbnailerBlocked { .. } => libc::EACCES,
        HydrationError::Api(api_err) => box_api_err_to_errno(api_err),
        HydrationError::Io(io_err) => io_err_to_errno(io_err),
        HydrationError::Transfer(openboxsync_core::transfers::TransferError::Api(api_err)) => {
            box_api_err_to_errno(api_err)
        }
        HydrationError::Transfer(openboxsync_core::transfers::TransferError::Io(io_err)) => {
            io_err_to_errno(io_err)
        }
        HydrationError::InvalidCachePath(_) => libc::EINVAL,
        HydrationError::Transfer(_) | HydrationError::Db(_) => libc::EIO,
    }
}
