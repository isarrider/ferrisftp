//! User and group database lookups.

use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

/// First size of the scratch buffer for the reentrant passwd/group calls;
/// enough for any ordinary entry.
const BUF_LEN: usize = 16 * 1024;

/// Largest scratch buffer we try, enough for a group with well over
/// 100,000 members. The limit keeps a broken name service that always
/// answers ERANGE from making us allocate without end.
const MAX_BUF_LEN: usize = 16 * 1024 * 1024;

/// Run one of the reentrant passwd/group calls, giving it a larger buffer
/// for as long as it answers ERANGE, "the buffer is too small". Returns
/// its last return value.
///
/// A group's entry holds the names of all its members, so its size has no
/// fixed limit. With a fixed 16 KiB buffer, a group with some 1,500
/// members or more was treated as having no name, and `ls -l` showed its
/// number (v0.2.4 code review, finding 7).
///
/// `call` stores its results in the buffer, so the buffer stays with the
/// caller, who can then still read them.
fn with_growing_buffer(
    buf: &mut Vec<libc::c_char>,
    mut call: impl FnMut(&mut [libc::c_char]) -> libc::c_int,
) -> libc::c_int {
    buf.resize(BUF_LEN, 0);
    loop {
        let rc = call(buf);
        if rc != libc::ERANGE || buf.len() >= MAX_BUF_LEN {
            return rc;
        }
        let larger = buf.len() * 4;
        buf.resize(larger.min(MAX_BUF_LEN), 0);
    }
}

/// The passwd fields we use.
pub struct PasswdEntry {
    pub name: String,
    pub home: PathBuf,
}

/// SAFETY: `pwd` must have been filled in by a successful getpw*_r call.
unsafe fn passwd_entry(pwd: &libc::passwd) -> Option<PasswdEntry> {
    if pwd.pw_name.is_null() || pwd.pw_dir.is_null() {
        return None;
    }
    // SAFETY: both pointers point into the caller's buffer and are
    // NUL-terminated, as guaranteed by getpw*_r.
    let (name, dir) = unsafe { (CStr::from_ptr(pwd.pw_name), CStr::from_ptr(pwd.pw_dir)) };
    Some(PasswdEntry {
        name: name.to_string_lossy().into_owned(),
        home: PathBuf::from(OsStr::from_bytes(dir.to_bytes())),
    })
}

pub fn passwd_by_uid(uid: u32) -> Option<PasswdEntry> {
    let mut buf = Vec::new();
    // SAFETY: an all-zero passwd is a valid value to pass for filling in.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let rc = with_growing_buffer(&mut buf, |buf| {
        // SAFETY: all pointers refer to live, correctly sized buffers.
        unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) }
    });
    if rc != 0 || result.is_null() {
        return None;
    }
    // SAFETY: the call succeeded and `buf` is still alive.
    unsafe { passwd_entry(&pwd) }
}

pub fn passwd_by_name(name: &[u8]) -> Option<PasswdEntry> {
    let cname = CString::new(name).ok()?;
    let mut buf = Vec::new();
    // SAFETY: an all-zero passwd is a valid value to pass for filling in.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let rc = with_growing_buffer(&mut buf, |buf| {
        // SAFETY: all pointers refer to live, correctly sized buffers.
        unsafe {
            libc::getpwnam_r(
                cname.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            )
        }
    });
    if rc != 0 || result.is_null() {
        return None;
    }
    // SAFETY: the call succeeded and `buf` is still alive.
    unsafe { passwd_entry(&pwd) }
}

pub fn group_name(gid: u32) -> Option<String> {
    let mut buf = Vec::new();
    // SAFETY: an all-zero group is a valid value to pass for filling in.
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::group = std::ptr::null_mut();
    let rc = with_growing_buffer(&mut buf, |buf| {
        // SAFETY: all pointers refer to live, correctly sized buffers.
        unsafe { libc::getgrgid_r(gid, &mut grp, buf.as_mut_ptr(), buf.len(), &mut result) }
    });
    if rc != 0 || result.is_null() || grp.gr_name.is_null() {
        return None;
    }
    // SAFETY: getgrgid_r succeeded, so gr_name points into `buf`.
    let name = unsafe { CStr::from_ptr(grp.gr_name) };
    Some(name.to_string_lossy().into_owned())
}

/// Home directory of the user this process runs as. Prefers the passwd
/// entry, falling back to `$HOME`.
pub fn current_home() -> Option<PathBuf> {
    // SAFETY: getuid has no failure modes.
    let uid = unsafe { libc::getuid() };
    passwd_by_uid(uid)
        .map(|p| p.home)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
}

/// Expand a leading `~` or `~user` the way a shell would. Paths without
/// a leading tilde are returned unchanged; `None` means the user does not
/// exist.
pub fn expand_tilde(path: &[u8]) -> Option<PathBuf> {
    let Some(rest) = path.strip_prefix(b"~") else {
        return Some(PathBuf::from(OsStr::from_bytes(path)));
    };
    let (user, tail) = match rest.iter().position(|&b| b == b'/') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, &b""[..]),
    };
    // Skip any further slashes, as OpenSSH's tilde_expand does
    // (strspn(path, "/")). Otherwise "~//etc" leaves the tail "/etc",
    // an absolute path, and Path::join drops the home directory for it,
    // giving "/etc" instead of "$HOME/etc" (review V4-02).
    let tail = &tail[tail.iter().take_while(|&&b| b == b'/').count()..];
    let home = if user.is_empty() {
        current_home()
    } else {
        passwd_by_name(user).map(|p| p.home)
    }?;
    Some(if tail.is_empty() {
        home
    } else {
        home.join(OsStr::from_bytes(tail))
    })
}

/// Most uid (and, separately, gid) lookups a [`NameCache`] keeps. A real
/// directory listing involves a handful of owners, so this never limits
/// normal use; it only stops a client that asks for many distinct ids
/// (e.g. through users-groups-by-id) from growing session memory without
/// bound.
pub const MAX_CACHE_ENTRIES: usize = 1024;

/// Caches uid/gid → name lookups for the session, including misses.
#[derive(Default)]
pub struct NameCache {
    users: HashMap<u32, Option<String>>,
    groups: HashMap<u32, Option<String>>,
}

/// Look `id` up in `cache`, computing and storing it on a miss. When the
/// cache is full, it is emptied first: simple, bounded, and the next
/// listing refills it with the few ids it needs.
fn cached(
    cache: &mut HashMap<u32, Option<String>>,
    id: u32,
    lookup: impl FnOnce(u32) -> Option<String>,
) -> Option<&str> {
    if !cache.contains_key(&id) && cache.len() >= MAX_CACHE_ENTRIES {
        cache.clear();
    }
    cache.entry(id).or_insert_with(|| lookup(id)).as_deref()
}

impl NameCache {
    pub fn user(&mut self, uid: u32) -> Option<&str> {
        cached(&mut self.users, uid, |uid| {
            passwd_by_uid(uid).map(|p| p.name)
        })
    }

    pub fn group(&mut self, gid: u32) -> Option<&str> {
        cached(&mut self.groups, gid, group_name)
    }

    /// Number of cached (user, group) entries.
    pub fn len(&self) -> (usize, usize) {
        (self.users.len(), self.groups.len())
    }
}

/// Whether the other end of `fd`, a pipe or socket we write to, is gone.
///
/// The SSH server closes its end when the client disconnects. A request
/// that runs for a long time without writing would not notice; this asks
/// without writing or waiting. Meant for the output side: a client may
/// close its input side early (`printf ... | ferrisftp`) and still expect
/// all replies. Files and terminals never count as gone.
pub fn peer_gone(fd: libc::c_int) -> bool {
    let mut p = libc::pollfd {
        fd,
        events: 0, // errors and hang-ups are reported regardless
        revents: 0,
    };
    // SAFETY: `p` is one live pollfd; a timeout of 0 returns at once.
    let rc = unsafe { libc::poll(&mut p, 1, 0) };
    // A pipe without readers gives POLLERR, a closed socket POLLHUP.
    rc > 0 && p.revents & (libc::POLLERR | libc::POLLHUP) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_buffer_grows_until_the_entry_fits() {
        // An entry that needs 100,000 bytes, like a very large group.
        let mut buf = Vec::new();
        let rc = with_growing_buffer(
            &mut buf,
            |b| {
                if b.len() < 100_000 { libc::ERANGE } else { 0 }
            },
        );
        assert_eq!(rc, 0);
        assert!(buf.len() >= 100_000);

        // Any other result, good or bad, is returned at once.
        for want in [0, libc::EIO] {
            let mut calls = 0;
            let rc = with_growing_buffer(&mut Vec::new(), |_| {
                calls += 1;
                want
            });
            assert_eq!((rc, calls), (want, 1));
        }

        // A lookup that never fits ends at the limit.
        let mut buf = Vec::new();
        let rc = with_growing_buffer(&mut buf, |_| libc::ERANGE);
        assert_eq!((rc, buf.len()), (libc::ERANGE, MAX_BUF_LEN));
    }

    #[test]
    fn root_lookups() {
        let root = passwd_by_uid(0).unwrap();
        assert_eq!(root.name, "root");
        assert_eq!(passwd_by_name(b"root").unwrap().home, root.home);
        assert!(passwd_by_name(b"no-such-user-ferrisftp").is_none());
        assert_eq!(group_name(0).as_deref(), Some("root"));

        let mut c = NameCache::default();
        assert_eq!(c.user(0), Some("root"));
        assert_eq!(c.user(4_000_000_000), None);
    }

    #[test]
    fn tilde_with_several_slashes_stays_in_home() {
        // Review V4-02: "~//etc" expanded to "/etc", since the tail
        // "/etc" is absolute and Path::join then drops the home.
        let home = current_home().unwrap();
        let root = passwd_by_uid(0).unwrap().home;
        for (input, want) in [
            ("~//etc/passwd", home.join("etc/passwd")),
            ("~///sub//x", home.join("sub//x")),
            ("~//", home.clone()),
            ("~///", home.clone()),
            ("~/x", home.join("x")),
            ("~root//etc/hostname", root.join("etc/hostname")),
            ("~root///", root.clone()),
        ] {
            assert_eq!(expand_tilde(input.as_bytes()).unwrap(), want, "{input}");
        }
        // Paths without a leading tilde stay as they are.
        assert_eq!(expand_tilde(b"//etc").unwrap(), PathBuf::from("//etc"));
    }

    #[test]
    fn notices_when_the_peer_is_gone() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        use std::process::{Command, Stdio};

        // A socket, as some SSH servers use.
        let (a, b) = UnixStream::pair().unwrap();
        assert!(!peer_gone(a.as_raw_fd()));
        drop(b);
        assert!(peer_gone(a.as_raw_fd()));

        // A pipe, as Dropbear uses: the reader is a child process.
        let mut child = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let pipe = child.stdin.take().unwrap();
        assert!(!peer_gone(pipe.as_raw_fd()));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(peer_gone(pipe.as_raw_fd()));

        // Output into a file (or /dev/null) is never "gone".
        let file = std::fs::File::create("/dev/null").unwrap();
        assert!(!peer_gone(file.as_raw_fd()));
    }

    #[test]
    fn name_cache_is_bounded() {
        // Audit finding F-02: every distinct id used to stay cached for the
        // whole session, misses included.
        let mut c = NameCache::default();
        for id in 4_000_000_000..4_000_000_000 + 2 * MAX_CACHE_ENTRIES as u32 {
            c.user(id);
            c.group(id);
        }
        let (users, groups) = c.len();
        assert!(users <= MAX_CACHE_ENTRIES && groups <= MAX_CACHE_ENTRIES);
        // Still correct after being emptied.
        assert_eq!(c.user(0), Some("root"));
    }
}
