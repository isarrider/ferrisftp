//! Open file and directory handles.
//!
//! Handles go over the wire as opaque 4-byte strings. Ids are never reused
//! while a handle with the same id is open, and the table is capped so a
//! client cannot exhaust file descriptors.

use std::collections::HashMap;
use std::fs::{File, ReadDir};
use std::path::PathBuf;

use crate::protocol::MAX_HANDLES;

pub enum Handle {
    File {
        file: File,
        /// The path as the client sent it, for logging.
        path: PathBuf,
        /// Opened with read access (O_RDONLY or O_RDWR). Requests that
        /// read must check this rather than rely on read(2) failing,
        /// because a read of zero bytes never reaches read(2).
        readable: bool,
        bytes_read: u64,
        bytes_written: u64,
    },
    Dir {
        path: PathBuf,
        entries: ReadDir,
        /// "." and ".." have been returned already.
        dots_sent: bool,
        /// An already encoded entry that did not fit into the previous
        /// READDIR reply; it opens the next one.
        pending: Option<Vec<u8>>,
    },
}

/// File descriptors a session needs besides its open handles: stdin,
/// stdout, stderr and the syslog socket, plus a few that requests open
/// for a moment (check-file-name, copy-data, user lookups).
const RESERVED_FDS: u64 = 8;

/// How many handles a client can really have open, for limits@openssh.com:
/// [`MAX_HANDLES`], or less if the process may not open that many files
/// (`ulimit -n`). Clients that trust a number that is too high run into
/// "Too many open files" in the middle of a transfer.
pub fn max_open_handles() -> u64 {
    // SAFETY: an all-zero rlimit is a valid value to pass for filling in.
    let mut lim: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: `lim` is a live rlimit the call may write to.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return MAX_HANDLES as u64;
    }
    #[allow(clippy::unnecessary_cast)] // rlim_t varies between libc targets
    handles_for_fd_limit(lim.rlim_cur as u64)
}

/// [`max_open_handles`] for a given limit of open files. "Unlimited" is a
/// very large number and needs no special case. Never 0, which in
/// limits@openssh.com means "no limit is known".
fn handles_for_fd_limit(fds: u64) -> u64 {
    fds.saturating_sub(RESERVED_FDS)
        .clamp(1, MAX_HANDLES as u64)
}

#[derive(Default)]
pub struct HandleTable {
    open: HashMap<u32, Handle>,
    next_id: u32,
}

/// The table is full.
#[derive(Debug)]
pub struct TooManyHandles;

impl HandleTable {
    pub fn insert(&mut self, handle: Handle) -> Result<[u8; 4], TooManyHandles> {
        if self.open.len() >= MAX_HANDLES {
            return Err(TooManyHandles);
        }
        // With at most MAX_HANDLES ids in use this finds a free one quickly.
        while self.open.contains_key(&self.next_id) {
            self.next_id = self.next_id.wrapping_add(1);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.open.insert(id, handle);
        Ok(id.to_be_bytes())
    }

    fn decode(raw: &[u8]) -> Option<u32> {
        let bytes: [u8; 4] = raw.try_into().ok()?;
        Some(u32::from_be_bytes(bytes))
    }

    pub fn get_mut(&mut self, raw: &[u8]) -> Option<&mut Handle> {
        self.open.get_mut(&Self::decode(raw)?)
    }

    pub fn remove(&mut self, raw: &[u8]) -> Option<Handle> {
        self.open.remove(&Self::decode(raw)?)
    }

    pub fn len(&self) -> usize {
        self.open.len()
    }

    pub fn is_empty(&self) -> bool {
        self.open.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_handle() -> Handle {
        Handle::File {
            file: File::open("/dev/null").unwrap(),
            path: "/dev/null".into(),
            readable: true,
            bytes_read: 0,
            bytes_written: 0,
        }
    }

    #[test]
    fn advertised_handles_respect_the_fd_limit() {
        // limits@openssh.com always said 512, whatever `ulimit -n` was.
        let max = MAX_HANDLES as u64;
        for (fds, want) in [
            (0, 1),
            (RESERVED_FDS, 1),
            (64, 64 - RESERVED_FDS),
            (256, 256 - RESERVED_FDS),
            (1024, max),
            (u64::MAX, max), // unlimited
        ] {
            assert_eq!(handles_for_fd_limit(fds), want, "ulimit -n {fds}");
        }
    }

    #[test]
    fn insert_get_remove() {
        let mut t = HandleTable::default();
        let a = t.insert(file_handle()).unwrap();
        let b = t.insert(file_handle()).unwrap();
        assert_ne!(a, b);
        assert!(t.get_mut(&a).is_some());
        assert!(t.remove(&a).is_some());
        assert!(t.get_mut(&a).is_none());
        assert!(t.get_mut(b"bogus").is_none());
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn capped() {
        let mut t = HandleTable::default();
        for _ in 0..MAX_HANDLES {
            t.insert(file_handle()).unwrap();
        }
        assert!(t.insert(file_handle()).is_err());
    }
}
