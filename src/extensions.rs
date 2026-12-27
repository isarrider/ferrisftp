//! OpenSSH protocol extensions (see OpenSSH's PROTOCOL file).
//!
//! These are what real clients negotiate on top of SFTP v3. Each is
//! advertised in the VERSION reply and reached through SSH_FXP_EXTENDED.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::attrs::FileAttrs;
use crate::checkfile;
use crate::handles::{Handle, max_open_handles};
use crate::log::Quoted;
use crate::protocol::*;
use crate::server::{
    OpResult, Server, Status, cstring, last_os_error, log_setstat, ok, path_from, realpath,
    request_times, single_name, status_text,
};
use crate::sys;
use crate::wire::{DecodeError, DecodeResult, Reader, Writer};

/// Request extensions and their versions, as advertised in SSH_FXP_VERSION.
pub const ADVERTISED: &[(&str, &str)] = &[
    ("posix-rename@openssh.com", "1"),
    ("statvfs@openssh.com", "2"),
    ("fstatvfs@openssh.com", "2"),
    ("hardlink@openssh.com", "1"),
    ("fsync@openssh.com", "1"),
    ("lsetstat@openssh.com", "1"),
    ("limits@openssh.com", "1"),
    ("expand-path@openssh.com", "1"),
    ("copy-data", "1"),
    ("home-directory", "1"),
    ("users-groups-by-id@openssh.com", "1"),
];

/// Append every extension pair for the SSH_FXP_VERSION reply: the request
/// extensions above plus informational ones.
pub fn write_version_extensions(w: &mut Writer) {
    for (name, version) in ADVERTISED {
        w.string(name.as_bytes()).string(version.as_bytes());
    }

    // vendor-id (draft-ietf-secsh-filexfer-13, section 4.4): vendor name,
    // product name, product version, build number.
    let mut vendor = Writer::new(0);
    vendor
        .string(b"isarrider")
        .string(b"ferrisftp")
        .string(env!("CARGO_PKG_VERSION").as_bytes())
        .u64(0);
    let vendor = vendor.finish();
    // Skip the 4-byte length and 1-byte type that Writer frames packets with.
    w.string(b"vendor-id").string(&vendor[5..]);

    // Tells clients which SSH_FXP_SYMLINK argument order we use, see
    // https://www.greenend.org.uk/rjk/sftp/symlink-order@rjk.greenend.org.uk.html
    w.string(b"symlink-order@rjk.greenend.org.uk")
        .string(b"targetpath-linkpath");

    // Server-side hashing. The draft defines no extension data for SFTP v3;
    // we list the supported algorithms (only sha256). WinSCP detects the
    // extension by this name.
    w.string(b"check-file").string(checkfile::SHA256.as_bytes());
}

/// Which wire format a check-file request uses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckFileVariant {
    /// check-file-name / check-file-handle
    /// (draft-ietf-secsh-filexfer-extensions-00): the reply is the
    /// algorithm name followed by the hashes. WinSCP uses this.
    Current,
    /// check-file with a handle, from the older filexfer drafts: the reply
    /// starts with the string "check-file". Paramiko uses this.
    Legacy,
}

/// Bytes of a users-groups-by-id reply other than the two name lists:
/// packet length, type and request id.
const USERS_GROUPS_OVERHEAD: usize = 16;

/// Bytes of a check-file reply other than the hashes: header, request
/// id, "check-file" for the legacy variant and the algorithm name.
const CHECK_FILE_OVERHEAD: usize = 64;

/// Chunk size for server-side copies.
const COPY_CHUNK: usize = 64 * 1024;

// statvfs flag bits as defined by the extension.
const SSH_FXE_STATVFS_ST_RDONLY: u64 = 0x1;
const SSH_FXE_STATVFS_ST_NOSUID: u64 = 0x2;

/// For a request given up because the client disconnected. Nobody reads
/// the reply; writing it fails, which ends the session.
fn client_gone_status() -> Status {
    crate::log_info!("client disconnected, request stopped");
    Status::new(SSH_FX_FAILURE, "Client disconnected")
}

fn unsupported() -> Status {
    Status::new(SSH_FX_OP_UNSUPPORTED, status_text(SSH_FX_OP_UNSUPPORTED))
}

impl Server {
    pub(crate) fn extended(
        &mut self,
        id: u32,
        request: &[u8],
        r: &mut Reader<'_>,
    ) -> DecodeResult<OpResult> {
        Ok(match request {
            b"posix-rename@openssh.com" => {
                let from = r.string()?;
                let to = r.string()?;
                crate::log_info!("posix-rename old {} new {}", Quoted(from), Quoted(to));
                fs::rename(path_from(from), path_from(to))
                    .map_err(Status::from)
                    .and_then(|()| ok(id))
            }
            b"hardlink@openssh.com" => {
                let existing = r.string()?;
                let link = r.string()?;
                crate::log_info!("hardlink old {} new {}", Quoted(existing), Quoted(link));
                fs::hard_link(path_from(existing), path_from(link))
                    .map_err(Status::from)
                    .and_then(|()| ok(id))
            }
            b"statvfs@openssh.com" => {
                let path = r.string()?;
                statvfs(id, path_from(path))
            }
            b"fstatvfs@openssh.com" => {
                let handle = r.string()?;
                match self.handles.get_mut(handle) {
                    Some(Handle::File { file, .. }) => fstatvfs(id, file),
                    _ => Err(Status::bad_handle()),
                }
            }
            b"fsync@openssh.com" => {
                let handle = r.string()?;
                match self.handles.get_mut(handle) {
                    Some(Handle::File { file, .. }) => {
                        file.sync_all().map_err(Status::from).and_then(|()| ok(id))
                    }
                    _ => Err(Status::bad_handle()),
                }
            }
            b"lsetstat@openssh.com" => {
                let path = r.string()?;
                let attrs = FileAttrs::decode(r)?;
                log_setstat(path, &attrs);
                lsetstat(path_from(path), &attrs).and_then(|()| ok(id))
            }
            b"limits@openssh.com" => {
                let mut w = Writer::new(SSH_FXP_EXTENDED_REPLY);
                w.u32(id)
                    .u64(MAX_PACKET_LEN.into())
                    .u64(MAX_READ_LEN.into())
                    .u64(MAX_READ_LEN.into())
                    .u64(max_open_handles());
                Ok(w.finish())
            }
            b"expand-path@openssh.com" => {
                let path = r.string()?;
                expand_path(path)
                    .and_then(|p| realpath(&p))
                    .map(|p| single_name(id, p.as_os_str().as_bytes()))
            }
            b"home-directory" => {
                let user = r.string()?;
                let home = if user.is_empty() {
                    sys::current_home()
                } else {
                    sys::passwd_by_name(user).map(|p| p.home)
                };
                match home {
                    Some(h) => Ok(single_name(id, h.as_os_str().as_bytes())),
                    None => Err(Status::new(SSH_FX_NO_SUCH_FILE, "No such user")),
                }
            }
            b"copy-data" => {
                let read_handle = r.string()?;
                let read_offset = r.u64()?;
                let read_len = r.u64()?;
                let write_handle = r.string()?;
                let write_offset = r.u64()?;
                self.copy_data(
                    read_handle,
                    read_offset,
                    read_len,
                    write_handle,
                    write_offset,
                )
                .and_then(|()| ok(id))
            }
            b"users-groups-by-id@openssh.com" => {
                let uids = r.string()?;
                let gids = r.string()?;
                // Each 4-byte id becomes a name of up to 256 bytes, so a
                // request near the packet limit could ask for a reply many
                // times larger than any packet may be. Build both lists
                // against one byte budget and refuse once it runs out
                // (audit finding F-02).
                let mut budget = MAX_PACKET_LEN as usize - USERS_GROUPS_OVERHEAD;
                let users =
                    self.packed_names(uids, &mut budget, |c, id| c.user(id).map(str::to_owned))?;
                let groups =
                    self.packed_names(gids, &mut budget, |c, id| c.group(id).map(str::to_owned))?;
                match (users, groups) {
                    (Some(users), Some(groups)) => {
                        let mut w = Writer::new(SSH_FXP_EXTENDED_REPLY);
                        w.u32(id).string(&users).string(&groups);
                        Ok(w.finish())
                    }
                    _ => Err(Status::new(SSH_FX_FAILURE, "Reply too large")),
                }
            }
            b"check-file-name" => {
                let path = r.string()?;
                let algorithms = r.string()?;
                let (start, length, block_size) = (r.u64()?, r.u64()?, r.u32()?);
                // Follows symlinks, as the draft specifies.
                //
                // O_NONBLOCK: open(2) on a FIFO without it waits until some
                // other process opens the write end, which would hang this
                // session before hash_file() gets to refuse non-regular
                // files. With it, a FIFO opens at once and is then refused;
                // regular files ignore the flag, so reading is unaffected.
                // (std adds O_CLOEXEC itself.)
                let opened = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(path_from(path));
                match opened {
                    Ok(file) => check_file(
                        id,
                        &file,
                        path,
                        CheckFileVariant::Current,
                        algorithms,
                        (start, length, block_size),
                        self.client_gone,
                    ),
                    Err(e) => Err(e.into()),
                }
            }
            b"check-file-handle" | b"check-file" => {
                let handle = r.string()?;
                let algorithms = r.string()?;
                let (start, length, block_size) = (r.u64()?, r.u64()?, r.u32()?);
                let variant = if request == b"check-file" {
                    CheckFileVariant::Legacy
                } else {
                    CheckFileVariant::Current
                };
                let client_gone = self.client_gone;
                match self.handles.get_mut(handle) {
                    // The draft requires read access. Checked explicitly: on
                    // an empty file hash_file() reads nothing, so a
                    // write-only handle would otherwise get the hash of
                    // zero bytes instead of an error (audit finding F-03).
                    Some(Handle::File {
                        readable: false, ..
                    }) => Err(Status::new(
                        SSH_FX_PERMISSION_DENIED,
                        "Handle not open for reading",
                    )),
                    Some(Handle::File { file, path, .. }) => check_file(
                        id,
                        file,
                        path.as_os_str().as_bytes(),
                        variant,
                        algorithms,
                        (start, length, block_size),
                        client_gone,
                    ),
                    _ => Err(Status::bad_handle()),
                }
            }
            _ => Err(unsupported()),
        })
    }

    /// Resolve a packed list of u32 ids into a packed list of name strings,
    /// using an empty string for ids without a name.
    ///
    /// The result's length prefix plus its contents are charged against
    /// `budget`. Returns `Ok(None)` as soon as the budget would be
    /// exceeded, before doing further lookups or allocating more.
    fn packed_names(
        &mut self,
        ids: &[u8],
        budget: &mut usize,
        lookup: impl Fn(&mut sys::NameCache, u32) -> Option<String>,
    ) -> DecodeResult<Option<Vec<u8>>> {
        if ids.len() % 4 != 0 {
            return Err(DecodeError);
        }
        // The string's own 4-byte length prefix in the reply.
        let Some(left) = budget.checked_sub(4) else {
            return Ok(None);
        };
        *budget = left;
        let mut r = Reader::new(ids);
        let mut out = Vec::new();
        while r.remaining() > 0 {
            let name = lookup(&mut self.names, r.u32()?).unwrap_or_default();
            let Some(left) = budget.checked_sub(4 + name.len()) else {
                return Ok(None);
            };
            *budget = left;
            out.extend_from_slice(&(name.len() as u32).to_be_bytes());
            out.extend_from_slice(name.as_bytes());
        }
        Ok(Some(out))
    }

    fn copy_data(
        &mut self,
        read_handle: &[u8],
        read_offset: u64,
        read_len: u64,
        write_handle: &[u8],
        write_offset: u64,
    ) -> Result<(), Status> {
        let (src, src_path) = match self.handles.get_mut(read_handle) {
            // A source opened only for writing is refused up front, as for
            // check-file-handle (review V4-04). Reading from it would fail
            // with EBADF anyway, but a copy that reads nothing, e.g. one
            // starting at offset u64::MAX, used to report success.
            Some(Handle::File {
                readable: false, ..
            }) => {
                return Err(Status::new(
                    SSH_FX_PERMISSION_DENIED,
                    "Handle not open for reading",
                ));
            }
            Some(Handle::File { file, path, .. }) => (file.try_clone()?, path.clone()),
            _ => return Err(Status::bad_handle()),
        };
        let src_meta = src.metadata()?;
        // Only regular files are copied from (review V3-01). A device such
        // as /dev/zero never reaches end of file, so a copy "until end of
        // file" (or of a huge length) from it would keep the session busy
        // forever, even after the client has gone: this loop does not
        // read further requests, so it never notices the disconnect.
        // (/proc and /sys files are regular files and still work.)
        if !src_meta.is_file() {
            return Err(Status::new(SSH_FX_FAILURE, "Not a regular file"));
        }

        let Some(Handle::File {
            file: dst,
            path: dst_path,
            bytes_written,
            ..
        }) = self.handles.get_mut(write_handle)
        else {
            return Err(Status::bad_handle());
        };
        let dst_meta = dst.metadata()?;

        // A zero length means "until end of file".
        let mut read_end = if read_len == 0 {
            u64::MAX
        } else {
            read_offset.saturating_add(read_len)
        };
        // Copying within one file: compared by device and inode, not by
        // handle (review V3-01), since two handles (or a hard link, or a
        // symlink) can name the same file. A copy that writes into what
        // it still has to read would feed itself and grow the file until
        // the disk is full. So it is allowed only between explicit ranges
        // that cannot overlap, and never into a handle opened for
        // appending, whose write position is wherever the file ends.
        // (OpenSSH refuses every copy within one file; this still allows
        // the safe cases.)
        let same_file = read_handle == write_handle
            || (src_meta.dev() == dst_meta.dev() && src_meta.ino() == dst_meta.ino());
        if same_file {
            let write_end = write_offset.saturating_add(read_end.saturating_sub(read_offset));
            if read_len == 0
                || is_append_only(dst)
                || (write_offset < read_end && read_offset < write_end)
            {
                return Err(Status::new(SSH_FX_FAILURE, "Overlapping copy"));
            }
            // Stop at the size the file has now. Two ranges that do not
            // overlap are not enough: if the source range reaches past the
            // end of the file, the first bytes written at `write_offset`
            // move that end, and the gap in between reads as zeros. The
            // copy would then go on through zeros it created itself, up
            // to the full requested length or a full disk: a 4 KiB file
            // copied with a 1 TiB range to offset 1 TiB filled any disk
            // (v0.2.4 code review, finding 1).
            // Only here, not for copies between two files: those cannot
            // move their own source's end, and /proc files report size 0.
            read_end = read_end.min(src_meta.len());
        }

        crate::log_info!(
            "copy-data from {} offset {read_offset} length {read_len} to {} offset {write_offset}",
            Quoted(src_path.as_os_str().as_bytes()),
            Quoted(dst_path.as_os_str().as_bytes())
        );

        let (mut src_pos, mut dst_pos) = (read_offset, write_offset);
        // Copied in steps, so that a client that has gone is noticed in
        // between instead of after the whole file.
        let mut result = Ok(());
        while src_pos < read_end {
            let step_end = read_end.min(src_pos.saturating_add(COPY_STEP));
            result = copy_range(&src, dst, &mut src_pos, &mut dst_pos, step_end);
            // Less than a full step: an error, or the end of the source.
            if result.is_err() || src_pos < step_end {
                break;
            }
            if src_pos < read_end && (self.client_gone)() {
                result = Err(client_gone_status());
                break;
            }
        }

        // Count the copy in both handles' totals, which the close log line
        // reports (review V2-02); also what was copied before an error.
        let copied = src_pos - read_offset;
        *bytes_written += copied;
        if let Some(Handle::File { bytes_read, .. }) = self.handles.get_mut(read_handle) {
            *bytes_read += copied;
        }
        result
    }
}

/// Copy from `*src_pos` up to `end` (or the end of `src`) to `dst` at
/// `*dst_pos`, advancing both positions by what was copied.
fn copy_range(
    src: &File,
    dst: &File,
    src_pos: &mut u64,
    dst_pos: &mut u64,
    end: u64,
) -> Result<(), Status> {
    // Let the kernel copy (performance brief P-05): no round trip through
    // our memory, and file systems that can share blocks (Btrfs, XFS) or
    // copy on the server (NFS) do so. Where the kernel cannot, fall back
    // to reading and writing from where it stopped.
    if !is_append_only(dst) {
        match kernel_copy(src, dst, src_pos, dst_pos, end) {
            Ok(()) => return Ok(()),
            Err(e) if kernel_copy_unsupported(&e) => {
                crate::log_debug!("copy-data: copy_file_range unavailable ({e}), copying by hand");
            }
            Err(e) => return Err(e.into()),
        }
    }

    // Allocated only here, so the usual case needs no buffer at all.
    let mut buf = vec![0u8; COPY_CHUNK];
    while *src_pos < end {
        let want = (end - *src_pos).min(COPY_CHUNK as u64) as usize;
        let n = match src.read_at(&mut buf[..want], *src_pos) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        dst.write_all_at(&buf[..n], *dst_pos)?;
        *src_pos += n as u64;
        *dst_pos += n as u64;
    }
    Ok(())
}

/// Bytes copied between two checks whether the client is still there: a
/// few seconds on an SD card. A round power of two, so that file systems
/// that share blocks instead of copying them (Btrfs, XFS) still can.
const COPY_STEP: u64 = 64 << 20;

/// Whether `file` was opened with `O_APPEND` (SSH_FXF_APPEND).
/// copy_file_range refuses such files, and writing them by hand gives the
/// append semantics the client asked for when it opened the file.
fn is_append_only(file: &File) -> bool {
    // SAFETY: F_GETFL only reads the descriptor's flags.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    flags >= 0 && flags & libc::O_APPEND != 0
}

/// Copy from `*src_pos` up to `end` (or the end of the source file) with
/// copy_file_range(2), advancing both positions by what was copied, so a
/// failure can be continued by hand from there.
///
/// If the very first call copies nothing, this reports EOPNOTSUPP rather
/// than success: Linux 5.3 to 5.11 return 0 for files whose size is not
/// known in advance, such as those in /proc and /sys, copied to another
/// file system, which would silently produce an empty copy. Copying by
/// hand then finds out whether the source really is at its end.
fn kernel_copy(
    src: &File,
    dst: &File,
    src_pos: &mut u64,
    dst_pos: &mut u64,
    end: u64,
) -> std::io::Result<()> {
    let start = *src_pos;
    while *src_pos < end {
        let want = (end - *src_pos).min(COPY_STEP) as usize;
        // Offsets beyond i64 are past any file Linux can hold.
        let (Ok(mut off_in), Ok(mut off_out)) = (
            libc::loff_t::try_from(*src_pos),
            libc::loff_t::try_from(*dst_pos),
        ) else {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        };
        // The raw system call rather than the libc wrapper: older musl
        // and glibc versions lack the wrapper on some targets, and the
        // call is the same everywhere.
        // SAFETY: both descriptors are open for the duration of the call,
        // and the kernel only writes the two offsets we pass pointers to.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_copy_file_range,
                src.as_raw_fd(),
                &mut off_in as *mut libc::loff_t,
                dst.as_raw_fd(),
                &mut off_out as *mut libc::loff_t,
                want,
                0u32,
            )
        };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if rc == 0 {
            if *src_pos == start {
                return Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP));
            }
            break; // end of the source file
        }
        *src_pos += rc as u64;
        *dst_pos += rc as u64;
    }
    Ok(())
}

/// Errors meaning "the kernel cannot copy this", as opposed to a real I/O
/// failure: no copy_file_range (before Linux 4.5, or blocked by a seccomp
/// filter, which returns ENOSYS or EPERM), files on different file systems
/// (before Linux 5.3, and again from 5.19 for most), or a file system or
/// file type that does not support it (some FUSE and virtual file
/// systems).
fn kernel_copy_unsupported(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOSYS | libc::EXDEV | libc::EOPNOTSUPP | libc::EINVAL | libc::EPERM)
    )
}

/// Hash a file for check-file-name, check-file-handle or check-file.
fn check_file(
    id: u32,
    file: &File,
    path: &[u8],
    variant: CheckFileVariant,
    algorithms: &[u8],
    (start, length, block_size): (u64, u64, u32),
    client_gone: fn() -> bool,
) -> OpResult {
    if !checkfile::accepts_sha256(algorithms) {
        return Err(Status::new(
            SSH_FX_OP_UNSUPPORTED,
            "Only sha256 is supported",
        ));
    }
    crate::log_info!(
        "check-file {} algorithm sha256 offset {start} length {length} block-size {block_size}",
        Quoted(path)
    );
    let max_output = MAX_PACKET_LEN as usize - CHECK_FILE_OVERHEAD;
    let range = (start, length, block_size);
    let hashes =
        checkfile::hash_unless(client_gone, file, range, max_output).map_err(|e| match e {
            checkfile::Error::BlockSizeTooSmall => {
                Status::new(SSH_FX_FAILURE, "Block size must be 0 or at least 256")
            }
            checkfile::Error::TooManyBlocks => {
                Status::new(SSH_FX_FAILURE, "Too many blocks for one reply")
            }
            checkfile::Error::UnknownSize => {
                Status::new(SSH_FX_FAILURE, "File does not report its size")
            }
            checkfile::Error::NotRegularFile => Status::new(SSH_FX_FAILURE, "Not a regular file"),
            // A handle opened without read access.
            checkfile::Error::Io(e) if e.raw_os_error() == Some(libc::EBADF) => {
                Status::new(SSH_FX_PERMISSION_DENIED, "Handle not open for reading")
            }
            checkfile::Error::Io(e) => e.into(),
            checkfile::Error::Cancelled => client_gone_status(),
        })?;
    let mut w = Writer::with_capacity(SSH_FXP_EXTENDED_REPLY, hashes.len() + 32);
    w.u32(id);
    if variant == CheckFileVariant::Legacy {
        w.string(b"check-file");
    }
    w.string(checkfile::SHA256.as_bytes()).bytes(&hashes);
    Ok(w.finish())
}

fn expand_path(path: &[u8]) -> Result<PathBuf, Status> {
    sys::expand_tilde(path).ok_or_else(|| Status::new(SSH_FX_NO_SUCH_FILE, "No such user"))
}

/// The statvfs64 forms are used, not statvfs: on 32-bit glibc, statvfs
/// has 32-bit block and inode counts and fails with EOVERFLOW on file
/// systems with more than 2^32 blocks (16 TiB with 4 KiB blocks) or
/// inodes (review V4-03). On 64-bit targets and musl they are the same.
#[allow(clippy::unnecessary_cast)] // field types vary between libc targets
fn statvfs_reply(id: u32, st: &libc::statvfs64) -> Vec<u8> {
    let mut flag = 0;
    if st.f_flag & libc::ST_RDONLY != 0 {
        flag |= SSH_FXE_STATVFS_ST_RDONLY;
    }
    if st.f_flag & libc::ST_NOSUID != 0 {
        flag |= SSH_FXE_STATVFS_ST_NOSUID;
    }
    let mut w = Writer::new(SSH_FXP_EXTENDED_REPLY);
    w.u32(id)
        .u64(st.f_bsize as u64)
        .u64(st.f_frsize as u64)
        .u64(st.f_blocks as u64)
        .u64(st.f_bfree as u64)
        .u64(st.f_bavail as u64)
        .u64(st.f_files as u64)
        .u64(st.f_ffree as u64)
        .u64(st.f_favail as u64)
        .u64(st.f_fsid as u64)
        .u64(flag)
        .u64(st.f_namemax as u64);
    w.finish()
}

fn statvfs(id: u32, path: &Path) -> OpResult {
    let cpath = cstring(path)?;
    let mut st = MaybeUninit::<libc::statvfs64>::uninit();
    // SAFETY: cpath is valid; st is written by statvfs64 on success.
    if unsafe { libc::statvfs64(cpath.as_ptr(), st.as_mut_ptr()) } != 0 {
        return last_os_error();
    }
    // SAFETY: statvfs64 returned 0, so st is initialized.
    Ok(statvfs_reply(id, &unsafe { st.assume_init() }))
}

fn fstatvfs(id: u32, file: &File) -> OpResult {
    let mut st = MaybeUninit::<libc::statvfs64>::uninit();
    // SAFETY: the fd is open for the lifetime of `file`.
    if unsafe { libc::fstatvfs64(file.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return last_os_error();
    }
    // SAFETY: fstatvfs64 returned 0, so st is initialized.
    Ok(statvfs_reply(id, &unsafe { st.assume_init() }))
}

/// Like SETSTAT but applies to a symlink itself rather than its target.
fn lsetstat(path: &Path, attrs: &FileAttrs) -> Result<(), Status> {
    if attrs.size.is_some() {
        // There is no way to truncate a symlink.
        return Err(unsupported());
    }
    let times = request_times(attrs)?;
    let cpath: CString = cstring(path)?;
    if let Some(perm) = attrs.permissions {
        // SAFETY: cpath is a valid NUL-terminated string. Linux refuses to
        // chmod symlinks themselves; that error is passed to the client.
        let rc = unsafe {
            libc::fchmodat(
                libc::AT_FDCWD,
                cpath.as_ptr(),
                (perm & 0o7777) as libc::mode_t,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return last_os_error();
        }
    }
    if let Some((atime, mtime)) = times {
        let ts = [
            libc::timespec {
                tv_sec: atime,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: mtime,
                tv_nsec: 0,
            },
        ];
        // SAFETY: cpath is valid and ts holds exactly two timespecs.
        let rc = unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                cpath.as_ptr(),
                ts.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return last_os_error();
        }
    }
    if let Some((uid, gid)) = attrs.uid_gid {
        std::os::unix::fs::lchown(path, Some(uid), Some(gid))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tilde_expansion() {
        let home = sys::current_home().unwrap();
        assert_eq!(expand_path(b"~").unwrap(), home);
        assert_eq!(expand_path(b"~/a/b").unwrap(), home.join("a/b"));
        let root = sys::passwd_by_name(b"root").unwrap().home;
        assert_eq!(expand_path(b"~root/x").unwrap(), root.join("x"));
        assert_eq!(expand_path(b"/abs").unwrap(), PathBuf::from("/abs"));
        assert_eq!(expand_path(b"rel/~x").unwrap(), PathBuf::from("rel/~x"));
        assert_eq!(
            expand_path(b"~no-such-user-ferrisftp").unwrap_err().code,
            SSH_FX_NO_SUCH_FILE
        );
    }
}
