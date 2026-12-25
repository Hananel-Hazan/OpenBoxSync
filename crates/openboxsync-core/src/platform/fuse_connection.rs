use std::fs::{File, OpenOptions};
use std::io::{self, Write};

/// The kernel's end of one FUSE mount.
///
/// The open file stays bound to its connection. The number alone does not: the kernel gives it to
/// the next mount, which may belong to another program.
#[derive(Debug)]
pub struct FuseConnection(File);

impl FuseConnection {
    pub(crate) fn open(device_minor: u32) -> io::Result<Self> {
        OpenOptions::new()
            .write(true)
            .open(format!("/sys/fs/fuse/connections/{device_minor}/abort"))
            .map(Self)
    }

    /// Fails every request on this mount, now and later, so that nothing waits for an answer any
    /// more. Without effect once the mount is gone.
    pub fn abort(&self) -> io::Result<()> {
        (&self.0).write_all(b"1")
    }
}
