//! Uncached streaming I/O (`RWF_DONTCACHE` `0x80`) for `> 1 MiB` local filesystem bundles
//! using safe `rustix` wrappers (`#![forbid(unsafe_code)]`) with automatic fallback.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Minimum bundle or slice byte size that opts into `RWF_DONTCACHE` uncached streaming (`1 MiB`).
pub const DONTCACHE_THRESHOLD_BYTES: usize = 1024 * 1024;

/// Linux `RWF_DONTCACHE` flag (`include/uapi/linux/fs.h`, bit 7) supported on `iomap` filesystems.
#[cfg(all(target_os = "linux", not(target_os = "android")))]
pub const RWF_DONTCACHE_BIT: u32 = 0x80;

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn is_unsupported(err: rustix::io::Errno) -> bool {
    matches!(
        err,
        rustix::io::Errno::OPNOTSUPP | rustix::io::Errno::INVAL | rustix::io::Errno::NOSYS
    )
}

/// Writes `bytes` atomically via a temporary sibling file using `RWF_DONTCACHE` when supported.
pub fn write_file_dontcache(path: &Path, bytes: &[u8]) -> io::Result<bool> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp)?;
    let used = write_at_dontcache(&file, 0, bytes)?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    Ok(used)
}

/// Writes `bytes` at `offset` using `pwritev2(..., RWF_DONTCACHE)` with fallback.
#[cfg(all(target_os = "linux", not(target_os = "android")))]
pub fn write_at_dontcache(file: &File, offset: u64, bytes: &[u8]) -> io::Result<bool> {
    use rustix::io::{Errno, ReadWriteFlags, pwritev2};
    use std::io::IoSlice;
    use std::os::fd::AsFd;

    let flags = ReadWriteFlags::from_bits_retain(RWF_DONTCACHE_BIT);
    let mut pos = 0usize;
    let mut cur = offset;
    let mut supported = true;
    while pos < bytes.len() {
        let iov = [IoSlice::new(&bytes[pos..])];
        let res = if supported {
            match pwritev2(file.as_fd(), &iov, cur, flags) {
                Ok(n) => Ok(n),
                Err(e) if is_unsupported(e) => {
                    supported = false;
                    pwritev2(file.as_fd(), &iov, cur, ReadWriteFlags::empty())
                }
                Err(e) => Err(e),
            }
        } else {
            pwritev2(file.as_fd(), &iov, cur, ReadWriteFlags::empty())
        };
        match res {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "short write")),
            Ok(n) => {
                pos += n;
                cur = cur.saturating_add(n as u64);
            }
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(supported)
}

#[cfg(not(all(target_os = "linux", not(target_os = "android"))))]
pub fn write_at_dontcache(file: &File, _offset: u64, bytes: &[u8]) -> io::Result<bool> {
    use std::io::Write;
    let mut f = file;
    f.write_all(bytes)?;
    Ok(false)
}

/// Reads an exact range `[offset, offset + len)` using `preadv2(..., RWF_DONTCACHE)` with fallback.
#[cfg(all(target_os = "linux", not(target_os = "android")))]
pub fn read_range_dontcache(file: &File, offset: u64, len: usize) -> io::Result<(Vec<u8>, bool)> {
    use rustix::io::{Errno, ReadWriteFlags, preadv2};
    use std::io::IoSliceMut;
    use std::os::fd::AsFd;

    let flags = ReadWriteFlags::from_bits_retain(RWF_DONTCACHE_BIT);
    let mut out = vec![0u8; len];
    let mut pos = 0usize;
    let mut cur = offset;
    let mut supported = true;
    while pos < len {
        let mut iov = [IoSliceMut::new(&mut out[pos..])];
        let res = if supported {
            match preadv2(file.as_fd(), &mut iov, cur, flags) {
                Ok(n) => Ok(n),
                Err(e) if is_unsupported(e) => {
                    supported = false;
                    preadv2(file.as_fd(), &mut iov, cur, ReadWriteFlags::empty())
                }
                Err(e) => Err(e),
            }
        } else {
            preadv2(file.as_fd(), &mut iov, cur, ReadWriteFlags::empty())
        };
        match res {
            Ok(0) => {
                out.truncate(pos);
                break;
            }
            Ok(n) => {
                pos += n;
                cur = cur.saturating_add(n as u64);
            }
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok((out, supported))
}

#[cfg(not(all(target_os = "linux", not(target_os = "android"))))]
pub fn read_range_dontcache(file: &File, offset: u64, len: usize) -> io::Result<(Vec<u8>, bool)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = file;
    f.seek(SeekFrom::Start(offset))?;
    let mut out = vec![0u8; len];
    let n = f.read(&mut out)?;
    out.truncate(n);
    Ok((out, false))
}

/// Reads an entire file using `RWF_DONTCACHE` when supported.
pub fn read_file_dontcache(path: &Path) -> io::Result<(Vec<u8>, bool)> {
    let file = File::open(path)?;
    let len = file.metadata()?.len() as usize;
    read_range_dontcache(&file, 0, len)
}
