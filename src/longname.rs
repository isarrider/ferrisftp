//! `ls -l`-style "longname" strings for READDIR responses.
//!
//! SFTP v3 clients display this field verbatim, and some parse it, so the
//! layout follows what OpenSSH's sftp-server produces.

use std::ffi::CStr;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::sys::NameCache;

/// Ten-character mode string, e.g. `drwxr-xr-x`.
pub fn mode_string(mode: u32) -> String {
    // POSIX file-type bits, which SFTP v3 permissions carry verbatim.
    let kind = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o020000 => 'c',
        0o060000 => 'b',
        0o010000 => 'p',
        0o140000 => 's',
        _ => '-',
    };
    let bit = |mask: u32, c: char| if mode & mask != 0 { c } else { '-' };
    let exec =
        |x: u32, special: u32, set: char, unset: char| match (mode & x != 0, mode & special != 0) {
            (true, true) => set,
            (false, true) => unset,
            (true, false) => 'x',
            (false, false) => '-',
        };
    let mut s = String::with_capacity(10);
    s.push(kind);
    s.push(bit(0o400, 'r'));
    s.push(bit(0o200, 'w'));
    s.push(exec(0o100, 0o4000, 's', 'S'));
    s.push(bit(0o040, 'r'));
    s.push(bit(0o020, 'w'));
    s.push(exec(0o010, 0o2000, 's', 'S'));
    s.push(bit(0o004, 'r'));
    s.push(bit(0o002, 'w'));
    s.push(exec(0o001, 0o1000, 't', 'T'));
    s
}

/// `t` as a `time_t`, or None if this target's `time_t` cannot hold it.
/// On 32-bit targets it is a signed 32-bit integer; elsewhere every value
/// fits.
#[allow(clippy::useless_conversion)] // time_t is i64 on 64-bit targets
pub(crate) fn to_time_t(t: i64) -> Option<libc::time_t> {
    t.try_into().ok()
}

/// `ls`-style date: time of day for recent files, year for older ones.
fn date_string(mtime: i64) -> String {
    const SIX_MONTHS: i64 = 182 * 24 * 60 * 60;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // saturating_add: an mtime near i64::MAX (only possible on a file
    // system that stores such times) would overflow, which panics in debug
    // builds (review V3-03). Saturated, it simply counts as "not recent".
    let fmt: &CStr = if mtime.saturating_add(SIX_MONTHS) > now && mtime <= now {
        c"%b %e %H:%M"
    } else {
        c"%b %e  %Y"
    };
    // On 32-bit targets time_t ends in January 2038; a cast would wrap a
    // later date around and show it as one from 1901 on. "?" is honest;
    // the entry's attributes, which clients use, hold the right date.
    let Some(t) = to_time_t(mtime) else {
        return "?".into();
    };
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let mut buf = [0u8; 64];
    // SAFETY: localtime_r writes into `tm`; strftime writes at most
    // `buf.len()` bytes into `buf` and returns how many it wrote.
    let n = unsafe {
        if libc::localtime_r(&t, &mut tm).is_null() {
            return "?".into();
        }
        libc::strftime(buf.as_mut_ptr().cast(), buf.len(), fmt.as_ptr(), &tm)
    };
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

/// Build the longname for one directory entry.
pub fn longname(name: &[u8], m: &Metadata, names: &mut NameCache) -> Vec<u8> {
    // Unknown ids are shown numerically, like ls does.
    let user = names
        .user(m.uid())
        .map_or_else(|| m.uid().to_string(), str::to_owned);
    let group = names
        .group(m.gid())
        .map_or_else(|| m.gid().to_string(), str::to_owned);
    let head = format!(
        "{} {:>4} {:<8} {:<8} {:>8} {} ",
        mode_string(m.mode()),
        m.nlink(),
        user,
        group,
        m.size(),
        date_string(m.mtime()),
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(name);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes() {
        assert_eq!(mode_string(0o040755), "drwxr-xr-x");
        assert_eq!(mode_string(0o100644), "-rw-r--r--");
        assert_eq!(mode_string(0o104755), "-rwsr-xr-x");
        assert_eq!(mode_string(0o041777), "drwxrwxrwt");
        assert_eq!(mode_string(0o120777), "lrwxrwxrwx");
        assert_eq!(mode_string(0o102644), "-rw-r-Sr--");
    }

    #[test]
    fn extreme_dates_do_not_panic() {
        // Review V3-03: `mtime + SIX_MONTHS` overflowed for mtimes near
        // i64::MAX, a panic in debug builds (which the tests are).
        for t in [i64::MAX, i64::MAX - 1, i64::MIN, 0, -1] {
            assert!(!date_string(t).is_empty());
        }
    }
}
