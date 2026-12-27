//! Request dispatch and the SFTP v3 operations.

use std::ffi::{CString, OsStr};
use std::fs::{self, DirBuilder, File, FileTimes};
use std::io::{self, BufReader, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use crate::attrs::FileAttrs;
use crate::handles::{Handle, HandleTable};
use crate::log::Quoted;
use crate::longname::{longname, to_time_t};
use crate::policy::{Policy, request_name};
use crate::protocol::*;
use crate::sys::NameCache;
use crate::wire::{DecodeError, DecodeResult, Reader, Writer};

/// The client broke the protocol badly enough that the session must end.
#[derive(Debug)]
pub struct Fatal(pub &'static str);

impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Fatal {}

/// Outcome of one operation: a reply packet, or a status code to send.
pub(crate) type OpResult = Result<Vec<u8>, Status>;

/// An SFTP status reply that is not `SSH_FX_OK`.
#[derive(Debug)]
pub(crate) struct Status {
    pub(crate) code: u32,
    pub(crate) message: String,
}

impl Status {
    pub(crate) fn new(code: u32, message: impl Into<String>) -> Self {
        Status {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn bad_handle() -> Self {
        Status::new(SSH_FX_FAILURE, "Invalid handle")
    }
}

impl From<io::Error> for Status {
    fn from(e: io::Error) -> Self {
        let code = match e.kind() {
            ErrorKind::NotFound => SSH_FX_NO_SUCH_FILE,
            ErrorKind::PermissionDenied => SSH_FX_PERMISSION_DENIED,
            _ => SSH_FX_FAILURE,
        };
        Status::new(code, error_message(&e))
    }
}

/// Human-readable error text without Rust's " (os error N)" suffix.
fn error_message(e: &io::Error) -> String {
    // std's message for an OS error is strerror_r's text followed by
    // " (os error N)"; SFTP clients get just the text, as from OpenSSH.
    // This used to call strerror directly, which is not thread-safe
    // (glibc formats unknown error numbers into a shared buffer); the
    // server is single-threaded, but the library's tests are not
    // (review V4-04). strerror_r, which std uses, has no such problem.
    let text = e.to_string();
    match e.raw_os_error() {
        Some(code) => match text.strip_suffix(&format!(" (os error {code})")) {
            Some(plain) => plain.to_owned(),
            None => text,
        },
        None => text,
    }
}

pub(crate) fn status_text(code: u32) -> &'static str {
    match code {
        SSH_FX_OK => "Success",
        SSH_FX_EOF => "End of file",
        SSH_FX_NO_SUCH_FILE => "No such file",
        SSH_FX_PERMISSION_DENIED => "Permission denied",
        SSH_FX_BAD_MESSAGE => "Bad message",
        SSH_FX_OP_UNSUPPORTED => "Operation unsupported",
        _ => "Failure",
    }
}

fn status_packet(id: u32, code: u32, message: &str) -> Vec<u8> {
    let mut w = Writer::new(SSH_FXP_STATUS);
    w.u32(id).u32(code).string(message.as_bytes()).string(b"");
    w.finish()
}

pub(crate) fn ok(id: u32) -> OpResult {
    Ok(status_packet(id, SSH_FX_OK, status_text(SSH_FX_OK)))
}

pub(crate) fn path_from(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

pub(crate) fn cstring(path: &Path) -> Result<CString, Status> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Status::new(SSH_FX_FAILURE, "Path contains NUL byte"))
}

pub(crate) fn last_os_error<T>() -> Result<T, Status> {
    Err(io::Error::last_os_error().into())
}

pub struct Server {
    initialized: bool,
    pub(crate) handles: HandleTable,
    pub(crate) names: NameCache,
    /// Bytes of entries per READDIR reply; [`READDIR_BUDGET`], smaller in
    /// tests so that batching can be exercised with ordinary file names.
    pub(crate) readdir_budget: usize,
    policy: Policy,
    /// Tells long-running requests that the client is gone, see
    /// [`Server::stop_when`].
    pub(crate) client_gone: fn() -> bool,
}

impl Default for Server {
    fn default() -> Self {
        Self::new()
    }
}

impl Server {
    pub fn new() -> Self {
        Self::with_policy(Policy::default())
    }

    /// A server that refuses the requests `policy` does not permit.
    pub fn with_policy(policy: Policy) -> Self {
        Server {
            initialized: false,
            handles: HandleTable::default(),
            names: NameCache::default(),
            readdir_budget: READDIR_BUDGET,
            policy,
            client_gone: || false,
        }
    }

    /// Set how to find out that the client has disconnected.
    ///
    /// The server only notices a disconnect when it reads the next request
    /// or writes a reply. Hashing or copying a large file does neither for
    /// minutes or hours, and used to go on to the end for nobody (v0.2.4
    /// code review, finding 3). Such requests call `client_gone` every few
    /// megabytes and stop once it returns true. By default they never stop.
    pub fn stop_when(&mut self, client_gone: fn() -> bool) {
        self.client_gone = client_gone;
    }

    /// Serve one session until the client closes the stream.
    pub fn run<R: Read, W: Write>(&mut self, input: R, output: W) -> io::Result<()> {
        let mut input = BufReader::with_capacity(64 * 1024, input);
        let mut output = io::BufWriter::with_capacity(64 * 1024, output);
        let mut packet = Vec::new();
        let mut reply = Vec::new();
        loop {
            let mut len = [0u8; 4];
            match input.read_exact(&mut len) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }
            let len = u32::from_be_bytes(len);
            if len == 0 || len > MAX_PACKET_LEN {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    Fatal("invalid packet length"),
                ));
            }
            packet.resize(len as usize, 0);
            input.read_exact(&mut packet)?;

            reply.clear();
            self.process(&packet, &mut reply)
                .map_err(|f| io::Error::new(ErrorKind::InvalidData, f))?;
            if output.buffer().is_empty() && input.buffer().is_empty() {
                // Nothing to batch this reply with and nothing queued before
                // it: write it straight out rather than copying it into the
                // BufWriter first (BufWriter only does that by itself for
                // replies at least as large as its buffer).
                output.get_mut().write_all(&reply)?;
                continue;
            }
            output.write_all(&reply)?;
            // Let pipelined requests batch their replies into one write; flush
            // once we would otherwise block waiting for more input.
            if input.buffer().is_empty() {
                output.flush()?;
            }
        }
        output.flush()
    }

    /// Handle one packet (type byte plus body, without the length prefix)
    /// and append any reply to `out`.
    pub fn process(&mut self, packet: &[u8], out: &mut Vec<u8>) -> Result<(), Fatal> {
        let Some((&kind, body)) = packet.split_first() else {
            return Err(Fatal("empty packet"));
        };
        let mut r = Reader::new(body);

        if kind == SSH_FXP_INIT {
            if self.initialized {
                return Err(Fatal("duplicate SSH_FXP_INIT"));
            }
            let client_version = r.u32().map_err(|_| Fatal("malformed SSH_FXP_INIT"))?;
            self.initialized = true;
            let mut w = Writer::new(SSH_FXP_VERSION);
            w.u32(client_version.min(SFTP_VERSION));
            crate::extensions::write_version_extensions(&mut w);
            out.extend_from_slice(&w.finish());
            return Ok(());
        }
        if !self.initialized {
            return Err(Fatal("request before SSH_FXP_INIT"));
        }

        // Every other request starts with a request id. Without one we
        // cannot even address an error reply.
        let id = r.u32().map_err(|_| Fatal("request without id"))?;
        let extension = if kind == SSH_FXP_EXTENDED {
            r.clone().string().ok()
        } else {
            None
        };
        let name = request_name(kind, extension).unwrap_or("unknown");
        crate::log_debug!("request {id}: {name}");
        if !self.policy.permits(kind, extension) {
            crate::log_verbose!("refusing {name} request");
            out.extend_from_slice(&status_packet(
                id,
                SSH_FX_PERMISSION_DENIED,
                status_text(SSH_FX_PERMISSION_DENIED),
            ));
            return Ok(());
        }
        if kind == SSH_FXP_READ {
            self.read_into(id, &mut r, out);
            return Ok(());
        }
        let reply = match self.dispatch(kind, id, &mut r) {
            Ok(Ok(packet)) => packet,
            Ok(Err(status)) => status_packet(id, status.code, &status.message),
            Err(DecodeError) => {
                status_packet(id, SSH_FX_BAD_MESSAGE, status_text(SSH_FX_BAD_MESSAGE))
            }
        };
        out.extend_from_slice(&enforce_reply_limit(id, reply));
        Ok(())
    }

    fn dispatch(&mut self, kind: u8, id: u32, r: &mut Reader<'_>) -> DecodeResult<OpResult> {
        Ok(match kind {
            SSH_FXP_OPEN => {
                let path = r.string()?;
                let pflags = r.u32()?;
                let attrs = FileAttrs::decode(r)?;
                self.open(id, path_from(path), pflags, &attrs)
            }
            SSH_FXP_CLOSE => {
                let handle = r.string()?;
                self.close(id, handle)
            }
            SSH_FXP_WRITE => {
                let handle = r.string()?;
                let offset = r.u64()?;
                let data = r.string()?;
                self.write(id, handle, offset, data)
            }
            SSH_FXP_LSTAT => {
                let path = r.string()?;
                attrs_reply(id, fs::symlink_metadata(path_from(path)))
            }
            SSH_FXP_STAT => {
                let path = r.string()?;
                attrs_reply(id, fs::metadata(path_from(path)))
            }
            SSH_FXP_FSTAT => {
                let handle = r.string()?;
                match self.handles.get_mut(handle) {
                    Some(Handle::File { file, .. }) => attrs_reply(id, file.metadata()),
                    _ => Err(Status::bad_handle()),
                }
            }
            SSH_FXP_SETSTAT => {
                let path = r.string()?;
                let attrs = FileAttrs::decode(r)?;
                log_setstat(path, &attrs);
                setstat(path_from(path), &attrs).and_then(|()| ok(id))
            }
            SSH_FXP_FSETSTAT => {
                let handle = r.string()?;
                let attrs = FileAttrs::decode(r)?;
                match self.handles.get_mut(handle) {
                    Some(Handle::File { file, path, .. }) => {
                        log_setstat(path.as_os_str().as_bytes(), &attrs);
                        fsetstat(file, &attrs).and_then(|()| ok(id))
                    }
                    _ => Err(Status::bad_handle()),
                }
            }
            SSH_FXP_OPENDIR => {
                let path = r.string()?;
                self.opendir(id, path_from(path))
            }
            SSH_FXP_READDIR => {
                let handle = r.string()?;
                self.readdir(id, handle)
            }
            SSH_FXP_REMOVE => {
                let path = r.string()?;
                crate::log_info!("remove name {}", Quoted(path));
                fs::remove_file(path_from(path))
                    .map_err(Status::from)
                    .and_then(|()| ok(id))
            }
            SSH_FXP_MKDIR => {
                let path = r.string()?;
                let attrs = FileAttrs::decode(r)?;
                let mode = attrs.permissions.map_or(0o777, |p| p & 0o7777);
                crate::log_info!("mkdir name {} mode 0{mode:o}", Quoted(path));
                DirBuilder::new()
                    .mode(mode)
                    .create(path_from(path))
                    .map_err(Status::from)
                    .and_then(|()| ok(id))
            }
            SSH_FXP_RMDIR => {
                let path = r.string()?;
                crate::log_info!("rmdir name {}", Quoted(path));
                fs::remove_dir(path_from(path))
                    .map_err(Status::from)
                    .and_then(|()| ok(id))
            }
            SSH_FXP_REALPATH => {
                let path = r.string()?;
                realpath(path_from(path)).map(|p| single_name(id, p.as_os_str().as_bytes()))
            }
            SSH_FXP_RENAME => {
                let from = r.string()?;
                let to = r.string()?;
                crate::log_info!("rename old {} new {}", Quoted(from), Quoted(to));
                rename_noreplace(path_from(from), path_from(to)).and_then(|()| ok(id))
            }
            SSH_FXP_READLINK => {
                let path = r.string()?;
                fs::read_link(path_from(path))
                    .map_err(Status::from)
                    .map(|target| single_name(id, target.as_os_str().as_bytes()))
            }
            SSH_FXP_SYMLINK => {
                // OpenSSH sends these in the opposite order to the draft:
                // link target first, then the path of the new link. Every
                // client in practice follows OpenSSH, so we do too.
                let target = r.string()?;
                let link = r.string()?;
                crate::log_info!("symlink old {} new {}", Quoted(target), Quoted(link));
                std::os::unix::fs::symlink(path_from(target), path_from(link))
                    .map_err(Status::from)
                    .and_then(|()| ok(id))
            }
            SSH_FXP_EXTENDED => {
                let request = r.string()?;
                return self.extended(id, request, r);
            }
            _ => Err(Status::new(
                SSH_FX_OP_UNSUPPORTED,
                status_text(SSH_FX_OP_UNSUPPORTED),
            )),
        })
    }

    fn open(&mut self, id: u32, path: &Path, pflags: u32, attrs: &FileAttrs) -> OpResult {
        const MODIFYING: u32 = SSH_FXF_WRITE | SSH_FXF_APPEND | SSH_FXF_CREAT | SSH_FXF_TRUNC;
        if self.policy.read_only && pflags & MODIFYING != 0 {
            return Err(Status::new(
                SSH_FX_PERMISSION_DENIED,
                status_text(SSH_FX_PERMISSION_DENIED),
            ));
        }
        let read = pflags & SSH_FXF_READ != 0;
        let write = pflags & SSH_FXF_WRITE != 0;
        let mut flags = match (read, write) {
            (true, true) => libc::O_RDWR,
            (false, true) => libc::O_WRONLY,
            _ => libc::O_RDONLY,
        };
        if pflags & SSH_FXF_APPEND != 0 {
            flags |= libc::O_APPEND;
        }
        if pflags & SSH_FXF_CREAT != 0 {
            flags |= libc::O_CREAT;
        }
        if pflags & SSH_FXF_TRUNC != 0 {
            flags |= libc::O_TRUNC;
        }
        if pflags & SSH_FXF_EXCL != 0 {
            flags |= libc::O_EXCL;
        }
        flags |= libc::O_CLOEXEC;
        let mode = attrs.permissions.map_or(0o666, |p| p & 0o7777);
        crate::log_info!(
            "open {} flags {} mode 0{mode:o}",
            Quoted(path.as_os_str().as_bytes()),
            open_flags_string(pflags)
        );

        // std's OpenOptions rejects some combinations SFTP allows (e.g.
        // create without write), so call open(2) directly. The umask still
        // applies, as with any other program the user runs. open64, like
        // std: on 32-bit glibc, plain open refuses files of 2 GiB and more
        // (EOVERFLOW), as it does not set O_LARGEFILE. On musl and 64-bit
        // targets the two are the same.
        let cpath = cstring(path)?;
        // SAFETY: cpath is a valid NUL-terminated string.
        let fd = unsafe { libc::open64(cpath.as_ptr(), flags, mode as libc::c_uint) };
        if fd < 0 {
            return last_os_error();
        }
        // SAFETY: fd is a freshly opened descriptor we exclusively own.
        let file = unsafe { File::from_raw_fd(fd) };
        self.new_handle(
            id,
            Handle::File {
                file,
                path: path.to_path_buf(),
                // Matches the open mode chosen above: only WRITE without
                // READ gives O_WRONLY.
                readable: read || !write,
                bytes_read: 0,
                bytes_written: 0,
            },
        )
    }

    fn new_handle(&mut self, id: u32, handle: Handle) -> OpResult {
        let raw = self
            .handles
            .insert(handle)
            .map_err(|_| Status::new(SSH_FX_FAILURE, "Too many open handles"))?;
        let mut w = Writer::new(SSH_FXP_HANDLE);
        w.u32(id).string(&raw);
        Ok(w.finish())
    }

    fn close(&mut self, id: u32, handle: &[u8]) -> OpResult {
        // Dropping the handle closes it; close(2) errors on regular files
        // are not reported by std, matching common sftp-server behaviour.
        match self.handles.remove(handle) {
            Some(Handle::File {
                path,
                bytes_read,
                bytes_written,
                ..
            }) => {
                crate::log_info!(
                    "close {} bytes read {bytes_read} written {bytes_written}",
                    Quoted(path.as_os_str().as_bytes())
                );
                ok(id)
            }
            Some(Handle::Dir { path, .. }) => {
                crate::log_info!("closedir {}", Quoted(path.as_os_str().as_bytes()));
                ok(id)
            }
            None => Err(Status::bad_handle()),
        }
    }

    /// SSH_FXP_READ, handled outside [`Self::dispatch`] so that the data
    /// goes from the kernel straight into the reply buffer `out`, instead
    /// of into a scratch buffer, then a reply packet, then `out`. A reply
    /// carries at most [`MAX_READ_LEN`] bytes of data, so it stays within
    /// [`MAX_PACKET_LEN`] by construction and needs no reply-limit check.
    fn read_into(&mut self, id: u32, r: &mut Reader<'_>, out: &mut Vec<u8>) {
        let start = out.len();
        let status = match self.read_data(id, r, out) {
            Ok(Ok(())) => return,
            Ok(Err(status)) => status,
            Err(DecodeError) => Status::new(SSH_FX_BAD_MESSAGE, status_text(SSH_FX_BAD_MESSAGE)),
        };
        out.truncate(start);
        out.extend_from_slice(&status_packet(id, status.code, &status.message));
    }

    fn read_data(
        &mut self,
        id: u32,
        r: &mut Reader<'_>,
        out: &mut Vec<u8>,
    ) -> DecodeResult<Result<(), Status>> {
        let handle = r.string()?;
        let offset = r.u64()?;
        let len = r.u32()?.min(MAX_READ_LEN) as usize;
        let Some(Handle::File {
            file, bytes_read, ..
        }) = self.handles.get_mut(handle)
        else {
            return Ok(Err(Status::bad_handle()));
        };
        // pread64 and off64_t, not pread and off_t: on 32-bit glibc
        // targets off_t is 32 bits, which would end every download at
        // 2 GiB. (std's read_at, used before v0.2.2, calls pread64 too.)
        let Ok(offset) = libc::off64_t::try_from(offset) else {
            // Beyond any file Linux can hold.
            return Ok(Err(Status::new(SSH_FX_EOF, status_text(SSH_FX_EOF))));
        };

        // uint32 length, byte type, uint32 id, uint32 data length, data.
        const HEADER: usize = 4 + 1 + 4 + 4;
        let start = out.len();
        out.reserve(HEADER + len);
        out.extend_from_slice(&[0, 0, 0, 0, SSH_FXP_DATA]);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        let n = loop {
            let spare = out.spare_capacity_mut();
            // SAFETY: `spare` has room for at least `len` bytes (reserved
            // above) and pread writes at most `len` bytes into it.
            let rc =
                unsafe { libc::pread64(file.as_raw_fd(), spare.as_mut_ptr().cast(), len, offset) };
            if rc >= 0 {
                break rc as usize;
            }
            let e = io::Error::last_os_error();
            if e.kind() != ErrorKind::Interrupted {
                return Ok(Err(e.into()));
            }
        };
        if n == 0 && len > 0 {
            return Ok(Err(Status::new(SSH_FX_EOF, status_text(SSH_FX_EOF))));
        }
        // SAFETY: pread initialised the first `n` bytes of the spare
        // capacity, and n <= len fits in the reservation.
        unsafe { out.set_len(start + HEADER + n) };
        out[start..start + 4].copy_from_slice(&((HEADER - 4 + n) as u32).to_be_bytes());
        out[start + 9..start + 13].copy_from_slice(&(n as u32).to_be_bytes());
        *bytes_read += n as u64;
        Ok(Ok(()))
    }

    fn write(&mut self, id: u32, handle: &[u8], offset: u64, data: &[u8]) -> OpResult {
        let Some(Handle::File {
            file,
            bytes_written,
            ..
        }) = self.handles.get_mut(handle)
        else {
            return Err(Status::bad_handle());
        };
        // With O_APPEND, Linux ignores the offset and appends, which is the
        // semantics SSH_FXF_APPEND asks for.
        if data.is_empty() {
            // write_all_at returns at once for empty data, so a handle
            // opened read-only would report success (review V2-02). One
            // zero-length pwrite lets the kernel check the handle and fail
            // with EBADF, as OpenSSH's write() of zero bytes does.
            file.write_at(data, offset)?;
        } else {
            file.write_all_at(data, offset)?;
        }
        *bytes_written += data.len() as u64;
        ok(id)
    }

    fn opendir(&mut self, id: u32, path: &Path) -> OpResult {
        crate::log_verbose!("opendir {}", Quoted(path.as_os_str().as_bytes()));
        let entries = fs::read_dir(path)?;
        self.new_handle(
            id,
            Handle::Dir {
                path: path.to_path_buf(),
                entries,
                dots_sent: false,
                pending: None,
            },
        )
    }

    fn readdir(&mut self, id: u32, handle: &[u8]) -> OpResult {
        let Some(Handle::Dir {
            path,
            entries,
            dots_sent,
            pending,
        }) = self.handles.get_mut(handle)
        else {
            return Err(Status::bad_handle());
        };

        // Entries are encoded one by one and appended to `out` while they
        // fit into `self.readdir_budget` bytes. An entry that does not fit
        // is kept in `pending` and opens the next batch, so nothing is
        // lost or sent twice. The first entry of a batch is always taken;
        // a single entry is at most a few KiB, far below the budget.
        let budget = self.readdir_budget;
        let mut out = Vec::new();
        let mut count = 0usize;

        let mut full = false;
        if let Some(entry) = pending.take() {
            add_entry(&mut out, &mut count, budget, entry, pending);
        }
        if !*dots_sent {
            // Only on the first READDIR, when nothing is pending yet. Both
            // tiny entries always fit the real budget, but if ".." does
            // not (as with a tiny test budget), it becomes the pending
            // entry and the batch must end, or the next entry would
            // replace it in `pending` and ".." would be lost (review V2-03).
            *dots_sent = true;
            for dot in [".", ".."] {
                if full {
                    break;
                }
                if let Ok(m) = fs::symlink_metadata(path.join(dot)) {
                    let encoded = encode_entry(dot.as_bytes(), &m, &mut self.names);
                    full = !add_entry(&mut out, &mut count, budget, encoded, pending);
                }
            }
        }
        while !full && count < READDIR_BATCH {
            let Some(entry) = entries.next() else { break };
            let entry = entry?;
            // Entries can vanish between readdir and lstat; skip those.
            let Ok(meta) = entry.metadata() else { continue };
            let encoded = encode_entry(entry.file_name().as_bytes(), &meta, &mut self.names);
            full = !add_entry(&mut out, &mut count, budget, encoded, pending);
        }

        if count == 0 {
            return Err(Status::new(SSH_FX_EOF, status_text(SSH_FX_EOF)));
        }
        let mut w = Writer::with_capacity(SSH_FXP_NAME, out.len() + 8);
        w.u32(id).u32(count as u32).bytes(&out);
        Ok(w.finish())
    }
}

/// Append an encoded READDIR entry to `out` if it fits into `budget`
/// bytes, or park it in `pending` for the next batch and return false.
/// The first entry of a batch is always taken.
fn add_entry(
    out: &mut Vec<u8>,
    count: &mut usize,
    budget: usize,
    entry: Vec<u8>,
    pending: &mut Option<Vec<u8>>,
) -> bool {
    if *count > 0 && out.len() + entry.len() > budget {
        *pending = Some(entry);
        return false;
    }
    out.extend_from_slice(&entry);
    *count += 1;
    true
}

/// One READDIR entry as it appears in a NAME reply: file name, `ls -l`
/// style long name and attributes.
fn encode_entry(name: &[u8], meta: &fs::Metadata, names: &mut NameCache) -> Vec<u8> {
    let mut w = Writer::new(0);
    w.string(name);
    w.string(&longname(name, meta, names));
    FileAttrs::from_metadata(meta).encode(&mut w);
    // Drop the 4-byte length and 1-byte type that Writer frames with.
    w.finish().split_off(5)
}

/// Most bytes of NAME entries per READDIR reply: the packet limit minus
/// type byte, request id and entry count.
const READDIR_BUDGET: usize = MAX_PACKET_LEN as usize - (1 + 4 + 4);

/// Replace a reply whose body would exceed [`MAX_PACKET_LEN`] with an
/// error, so the limit advertised in `limits@openssh.com` holds for every
/// reply even if a handler gets a size calculation wrong. Request
/// handlers bound their replies themselves; this is the backstop.
fn enforce_reply_limit(id: u32, reply: Vec<u8>) -> Vec<u8> {
    let body = reply.len().saturating_sub(4);
    if body <= MAX_PACKET_LEN as usize {
        return reply;
    }
    crate::log_error!("refusing to send a {body}-byte reply to request {id}");
    status_packet(id, SSH_FX_FAILURE, "Reply too large")
}

/// OpenSSH-style flag list for open log lines, e.g. `WRITE,CREATE,TRUNCATE`.
fn open_flags_string(pflags: u32) -> String {
    const NAMES: [(u32, &str); 6] = [
        (SSH_FXF_READ, "READ"),
        (SSH_FXF_WRITE, "WRITE"),
        (SSH_FXF_APPEND, "APPEND"),
        (SSH_FXF_CREAT, "CREATE"),
        (SSH_FXF_TRUNC, "TRUNCATE"),
        (SSH_FXF_EXCL, "EXCL"),
    ];
    let names: Vec<&str> = NAMES
        .iter()
        .filter(|(bit, _)| pflags & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    names.join(",")
}

/// Log the attribute changes of a setstat-family request.
pub(crate) fn log_setstat(path: &[u8], attrs: &FileAttrs) {
    if let Some(size) = attrs.size {
        crate::log_info!("set {} size {size}", Quoted(path));
    }
    if let Some(perm) = attrs.permissions {
        crate::log_info!("set {} mode {:04o}", Quoted(path), perm & 0o7777);
    }
    if let Some((atime, mtime)) = attrs.times {
        crate::log_info!("set {} atime {atime} mtime {mtime}", Quoted(path));
    }
    if let Some((uid, gid)) = attrs.uid_gid {
        crate::log_info!("set {} owner {uid} group {gid}", Quoted(path));
    }
}

fn attrs_reply(id: u32, meta: io::Result<fs::Metadata>) -> OpResult {
    let meta = meta?;
    let mut w = Writer::new(SSH_FXP_ATTRS);
    w.u32(id);
    FileAttrs::from_metadata(&meta).encode(&mut w);
    Ok(w.finish())
}

/// A NAME reply with one entry and empty attributes, as used by REALPATH
/// and READLINK.
pub(crate) fn single_name(id: u32, name: &[u8]) -> Vec<u8> {
    let mut w = Writer::new(SSH_FXP_NAME);
    w.u32(id).u32(1).string(name).string(name);
    FileAttrs::default().encode(&mut w);
    w.finish()
}

fn file_times(atime: u32, mtime: u32) -> FileTimes {
    FileTimes::new()
        .set_accessed(UNIX_EPOCH + Duration::from_secs(atime.into()))
        .set_modified(UNIX_EPOCH + Duration::from_secs(mtime.into()))
}

/// The (atime, mtime) of a request as `time_t`, or an error if this
/// target's `time_t` cannot hold them.
///
/// SFTP v3 times are unsigned 32-bit and reach the year 2106. On 32-bit
/// targets, including the armv6l and armv7l release binaries, the `libc`
/// crate's `time_t` is a signed 32-bit integer and ends in January 2038.
/// A plain cast wrapped later dates around: a file meant to get a date in
/// 2065 silently got one in 1928 (v0.2.4 code review, finding 5).
pub(crate) fn request_times(
    attrs: &FileAttrs,
) -> Result<Option<(libc::time_t, libc::time_t)>, Status> {
    let Some((atime, mtime)) = attrs.times else {
        return Ok(None);
    };
    match (to_time_t(atime.into()), to_time_t(mtime.into())) {
        (Some(atime), Some(mtime)) => Ok(Some((atime, mtime))),
        _ => Err(Status::new(
            SSH_FX_FAILURE,
            "Date after 2038 not supported on this system",
        )),
    }
}

fn setstat(path: &Path, attrs: &FileAttrs) -> Result<(), Status> {
    // Checked before anything is changed, so a refused request does not
    // leave a file with, say, the new size but the old date.
    let times = request_times(attrs)?;
    if let Some(size) = attrs.size {
        let cpath = cstring(path)?;
        // truncate64 and off64_t for the same reason as in read_data:
        // 32-bit glibc's off_t cannot hold sizes of 2 GiB and more.
        let size = libc::off64_t::try_from(size)
            .map_err(|_| Status::new(SSH_FX_FAILURE, "Size out of range"))?;
        // SAFETY: cpath is a valid NUL-terminated string.
        if unsafe { libc::truncate64(cpath.as_ptr(), size) } != 0 {
            return last_os_error();
        }
    }
    if let Some(perm) = attrs.permissions {
        fs::set_permissions(path, fs::Permissions::from_mode(perm & 0o7777))?;
    }
    if let Some((atime, mtime)) = times {
        let cpath = cstring(path)?;
        let tv = [
            libc::timeval {
                tv_sec: atime,
                tv_usec: 0,
            },
            libc::timeval {
                tv_sec: mtime,
                tv_usec: 0,
            },
        ];
        // SAFETY: cpath is valid and tv holds exactly two timevals.
        if unsafe { libc::utimes(cpath.as_ptr(), tv.as_ptr()) } != 0 {
            return last_os_error();
        }
    }
    if let Some((uid, gid)) = attrs.uid_gid {
        std::os::unix::fs::chown(path, Some(uid), Some(gid))?;
    }
    Ok(())
}

fn fsetstat(file: &File, attrs: &FileAttrs) -> Result<(), Status> {
    if let Some(size) = attrs.size {
        file.set_len(size)?;
    }
    if let Some(perm) = attrs.permissions {
        file.set_permissions(fs::Permissions::from_mode(perm & 0o7777))?;
    }
    if let Some((atime, mtime)) = attrs.times {
        file.set_times(file_times(atime, mtime))?;
    }
    if let Some((uid, gid)) = attrs.uid_gid {
        std::os::unix::fs::fchown(file, Some(uid), Some(gid))?;
    }
    Ok(())
}

/// Canonicalize a path. An empty path means the current directory. If the
/// final component does not exist yet, resolve its parent instead, since
/// clients use REALPATH on upload targets before creating them.
pub(crate) fn realpath(path: &Path) -> Result<PathBuf, Status> {
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    match fs::canonicalize(path) {
        Ok(p) => Ok(p),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                return Err(e.into());
            };
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            Ok(fs::canonicalize(parent)?.join(name))
        }
        Err(e) => Err(e.into()),
    }
}

/// SFTP v3 RENAME must fail if the target exists. For regular files,
/// link + unlink gives that atomically; for other types, or filesystems
/// without hard links, fall back to an existence check plus rename(2).
fn rename_noreplace(from: &Path, to: &Path) -> Result<(), Status> {
    let meta = fs::symlink_metadata(from)?;
    if meta.file_type().is_file() {
        match fs::hard_link(from, to) {
            Ok(()) => {
                if let Err(e) = fs::remove_file(from) {
                    // Undo the link so we don't leave two names behind.
                    let _ = fs::remove_file(to);
                    return Err(e.into());
                }
                return Ok(());
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                return Err(Status::new(SSH_FX_FAILURE, "Target exists"));
            }
            Err(e) => match e.raw_os_error() {
                Some(libc::EPERM | libc::EOPNOTSUPP | libc::EMLINK | libc::ENOSYS) => {}
                _ => return Err(e.into()),
            },
        }
    }
    if fs::symlink_metadata(to).is_ok() {
        return Err(Status::new(SSH_FX_FAILURE, "Target exists"));
    }
    fs::rename(from, to)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Send one request (type byte + body after the id) and return the
    /// reply packet including its length prefix.
    fn request(s: &mut Server, kind: u8, id: u32, body: &[u8]) -> Vec<u8> {
        let mut w = Writer::new(kind);
        w.u32(id).bytes(body);
        let packet = w.finish();
        let mut out = Vec::new();
        s.process(&packet[4..], &mut out).unwrap();
        out
    }

    fn string(b: &[u8]) -> Vec<u8> {
        let mut v = (b.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(b);
        v
    }

    #[test]
    fn reads_and_truncates_past_4_gib() {
        // Review V2-01: READ used pread with off_t, which is 32 bits on
        // 32-bit glibc targets, so downloads ended at 2 GiB there; SETSTAT
        // truncate had the same limit, and OPEN refused such files. CI runs this test as a 32-bit
        // glibc build (i686), where it failed before the fix. The file is
        // sparse, so it takes no real disk space.
        let path = std::env::temp_dir().join(format!("ferrisftp-big-{}", std::process::id()));
        let far: u64 = (5 << 30) - 4; // past both 2 GiB and 4 GiB
        {
            let f = File::create(&path).unwrap();
            f.write_all_at(b"tail", far).unwrap();
        }
        let mut s = initialised();
        // OPEN itself failed for such files on 32-bit glibc (open without
        // O_LARGEFILE); open_handle checks for a HANDLE reply.
        let handle = open_handle(&mut s, &path, SSH_FXF_READ);

        let mut body = string(&handle);
        body.extend_from_slice(&far.to_be_bytes());
        body.extend_from_slice(&100u32.to_be_bytes());
        let reply = request(&mut s, SSH_FXP_READ, 2, &body);
        assert_eq!(reply[4], SSH_FXP_DATA, "READ at {far} failed");
        let mut r = Reader::new(&reply[5..]);
        r.u32().unwrap();
        assert_eq!(r.string().unwrap(), b"tail");

        // SETSTAT to a size past 4 GiB, by path (truncate64).
        let size: u64 = (4 << 30) + 123;
        let mut body = string(path.as_os_str().as_bytes());
        body.extend_from_slice(&SSH_FILEXFER_ATTR_SIZE.to_be_bytes());
        body.extend_from_slice(&size.to_be_bytes());
        let reply = request(&mut s, SSH_FXP_SETSTAT, 3, &body);
        assert_eq!(&reply[9..13], &SSH_FX_OK.to_be_bytes());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), size);
        std::fs::remove_file(path).unwrap();
    }

    /// Open `path` with `pflags` on an initialised server; return the handle.
    fn open_handle(s: &mut Server, path: &std::path::Path, pflags: u32) -> Vec<u8> {
        let mut open = string(path.as_os_str().as_bytes());
        open.extend_from_slice(&pflags.to_be_bytes());
        open.extend_from_slice(&0u32.to_be_bytes()); // no attributes
        let reply = request(s, SSH_FXP_OPEN, 1, &open);
        assert_eq!(reply[4], SSH_FXP_HANDLE);
        let mut r = Reader::new(&reply[5..]);
        r.u32().unwrap();
        r.string().unwrap().to_vec()
    }

    fn initialised() -> Server {
        let mut s = Server::new();
        let mut w = Writer::new(SSH_FXP_INIT);
        w.u32(3);
        s.process(&w.finish()[4..], &mut Vec::new()).unwrap();
        s
    }

    fn counters(s: &mut Server, handle: &[u8]) -> (u64, u64) {
        match s.handles.get_mut(handle) {
            Some(Handle::File {
                bytes_read,
                bytes_written,
                ..
            }) => (*bytes_read, *bytes_written),
            _ => panic!("not a file handle"),
        }
    }

    #[test]
    fn empty_write_on_read_only_handle_fails() {
        // Review V2-02: a zero-byte WRITE on a read-only handle returned
        // OK, because no pwrite was made.
        let path = std::env::temp_dir().join(format!("ferrisftp-ro-{}", std::process::id()));
        std::fs::write(&path, b"data").unwrap();
        let mut s = initialised();
        let write = |s: &mut Server, handle: &[u8], data: &[u8]| {
            let mut body = string(handle);
            body.extend_from_slice(&0u64.to_be_bytes());
            body.extend_from_slice(&string(data));
            let reply = request(s, SSH_FXP_WRITE, 2, &body);
            u32::from_be_bytes(reply[9..13].try_into().unwrap())
        };
        let ro = open_handle(&mut s, &path, SSH_FXF_READ);
        assert_ne!(write(&mut s, &ro, b""), SSH_FX_OK);
        assert_ne!(write(&mut s, &ro, b"x"), SSH_FX_OK);
        // Still fine on a handle opened for writing.
        let rw = open_handle(&mut s, &path, SSH_FXF_WRITE);
        assert_eq!(write(&mut s, &rw, b""), SSH_FX_OK);
        assert_eq!(std::fs::read(&path).unwrap(), b"data");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn copy_data_refuses_write_only_source() {
        // Review V4-04: a copy that reads nothing from a write-only
        // handle, here one starting at offset u64::MAX, reported success.
        let dir = std::env::temp_dir();
        let src = dir.join(format!("ferrisftp-wo-src-{}", std::process::id()));
        let dst = dir.join(format!("ferrisftp-wo-dst-{}", std::process::id()));
        std::fs::write(&src, b"data").unwrap();
        let mut s = initialised();
        let wo = open_handle(&mut s, &src, SSH_FXF_WRITE);
        let rd = open_handle(&mut s, &dst, SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_CREAT);
        for offset in [u64::MAX, 0] {
            let mut body = string(b"copy-data");
            body.extend_from_slice(&string(&wo));
            body.extend_from_slice(&offset.to_be_bytes());
            body.extend_from_slice(&0u64.to_be_bytes());
            body.extend_from_slice(&string(&rd));
            body.extend_from_slice(&0u64.to_be_bytes());
            let reply = request(&mut s, SSH_FXP_EXTENDED, 3, &body);
            assert_eq!(
                &reply[9..13],
                &SSH_FX_PERMISSION_DENIED.to_be_bytes(),
                "offset {offset}"
            );
        }
        std::fs::remove_file(src).unwrap();
        std::fs::remove_file(dst).unwrap();
    }

    #[test]
    fn copy_data_counts_bytes() {
        // Review V2-02: copy-data did not add to the byte counters that
        // the close log line reports.
        let dir = std::env::temp_dir();
        let src = dir.join(format!("ferrisftp-cnt-src-{}", std::process::id()));
        let dst = dir.join(format!("ferrisftp-cnt-dst-{}", std::process::id()));
        std::fs::write(&src, vec![7u8; 300_000]).unwrap();
        let mut s = initialised();
        let rh = open_handle(&mut s, &src, SSH_FXF_READ);
        let wh = open_handle(&mut s, &dst, SSH_FXF_WRITE | SSH_FXF_CREAT);
        let copy = |s: &mut Server, offset: u64, len: u64| {
            let mut body = string(b"copy-data");
            body.extend_from_slice(&string(&rh));
            body.extend_from_slice(&offset.to_be_bytes());
            body.extend_from_slice(&len.to_be_bytes());
            body.extend_from_slice(&string(&wh));
            body.extend_from_slice(&0u64.to_be_bytes());
            let reply = request(s, SSH_FXP_EXTENDED, 3, &body);
            assert_eq!(&reply[9..13], &SSH_FX_OK.to_be_bytes());
        };
        copy(&mut s, 1000, 50_000);
        copy(&mut s, 0, 0); // to the end of the file
        assert_eq!(counters(&mut s, &rh), (50_000 + 300_000, 0));
        assert_eq!(counters(&mut s, &wh), (0, 50_000 + 300_000));
        std::fs::remove_file(src).unwrap();
        std::fs::remove_file(dst).unwrap();
    }

    #[test]
    fn readdir_with_a_tiny_budget_keeps_the_dot_entries() {
        // Review V2-03: with a budget too small for both "." and "..",
        // ".." became pending and was then replaced by the next entry.
        // A one-byte budget puts exactly one entry in every reply.
        let dir = std::env::temp_dir().join(format!("ferrisftp-dots-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(dir.join(name), b"").unwrap();
        }
        let mut s = initialised();
        s.readdir_budget = 1;
        let reply = request(
            &mut s,
            SSH_FXP_OPENDIR,
            1,
            &string(dir.as_os_str().as_bytes()),
        );
        let mut r = Reader::new(&reply[5..]);
        r.u32().unwrap();
        let handle = r.string().unwrap().to_vec();
        let mut seen = Vec::new();
        loop {
            let reply = request(&mut s, SSH_FXP_READDIR, 2, &string(&handle));
            if reply[4] == SSH_FXP_STATUS {
                break;
            }
            let mut r = Reader::new(&reply[5..]);
            r.u32().unwrap();
            assert_eq!(r.u32().unwrap(), 1, "one entry per reply");
            seen.push(String::from_utf8(r.string().unwrap().to_vec()).unwrap());
        }
        seen.sort();
        assert_eq!(seen, [".", "..", "a", "b", "c"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn os_error_messages_are_plain() {
        // Review V4-04: built from std's message now, not strerror.
        let msg = |errno| error_message(&io::Error::from_raw_os_error(errno));
        assert_eq!(msg(libc::ENOENT), "No such file or directory");
        assert_eq!(msg(libc::EACCES), "Permission denied");
        // An unknown error number still gives some text, no suffix.
        let unknown = msg(99_999);
        assert!(
            !unknown.is_empty() && !unknown.contains("os error"),
            "{unknown}"
        );
        // Errors that are not OS errors keep their own message.
        let other = io::Error::other("custom");
        assert_eq!(error_message(&other), "custom");
    }

    #[test]
    fn read_replies_are_built_in_place() {
        // Performance brief P-01: READ writes its DATA header and data
        // straight into the output buffer. Check the patched lengths, that
        // an earlier reply in the buffer survives, and the error paths.
        let path = std::env::temp_dir().join(format!("ferrisftp-read-{}", std::process::id()));
        let data: Vec<u8> = (0..400_000u32).map(|i| (i * 13) as u8).collect();
        std::fs::write(&path, &data).unwrap();

        let mut s = Server::new();
        let mut out = Vec::new();
        let mut w = Writer::new(SSH_FXP_INIT);
        w.u32(3);
        s.process(&w.finish()[4..], &mut out).unwrap();
        let mut open = string(path.as_os_str().as_bytes());
        open.extend_from_slice(&SSH_FXF_READ.to_be_bytes());
        open.extend_from_slice(&0u32.to_be_bytes()); // no attributes
        let reply = request(&mut s, SSH_FXP_OPEN, 1, &open);
        let mut r = Reader::new(&reply[5..]);
        r.u32().unwrap();
        let handle = r.string().unwrap().to_vec();

        let read = |s: &mut Server, out: &mut Vec<u8>, id: u32, offset: u64, len: u32| {
            let mut w = Writer::new(SSH_FXP_READ);
            w.u32(id).string(&handle).u64(offset).u32(len);
            s.process(&w.finish()[4..], out).unwrap();
        };
        let mut out = b"earlier".to_vec();
        read(&mut s, &mut out, 2, 1000, 5000);
        // More than MAX_READ_LEN asked; a read across the end of file; one
        // at the end.
        read(&mut s, &mut out, 3, 100_000, u32::MAX);
        read(&mut s, &mut out, 4, 399_000, 5000);
        read(&mut s, &mut out, 5, 400_000, 10);

        assert_eq!(&out[..7], b"earlier");
        let mut rest = &out[7..];
        let mut packet = |kind| {
            let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            let mut p = Reader::new(&rest[4..4 + len]);
            rest = &rest[4 + len..];
            assert_eq!(p.u8().unwrap(), kind);
            p
        };
        let mut p = packet(SSH_FXP_DATA);
        assert_eq!(p.u32().unwrap(), 2);
        assert_eq!(p.string().unwrap(), &data[1000..6000]);
        assert_eq!(p.remaining(), 0);
        let mut p = packet(SSH_FXP_DATA);
        assert_eq!(p.u32().unwrap(), 3);
        let end = 100_000 + MAX_READ_LEN as usize;
        assert_eq!(p.string().unwrap(), &data[100_000..end]);
        let mut p = packet(SSH_FXP_DATA);
        assert_eq!(p.u32().unwrap(), 4);
        assert_eq!(p.string().unwrap(), &data[399_000..]);
        let mut p = packet(SSH_FXP_STATUS);
        assert_eq!(p.u32().unwrap(), 5);
        assert_eq!(p.u32().unwrap(), SSH_FX_EOF);

        // A bad handle and a truncated request each give one status reply.
        let reply = request(&mut s, SSH_FXP_READ, 5, &string(b"nope"));
        assert_eq!(reply[4], SSH_FXP_STATUS);
        assert_eq!(&reply[9..13], &SSH_FX_BAD_MESSAGE.to_be_bytes());
        let mut body = string(b"nope");
        body.extend_from_slice(&[0; 12]);
        let reply = request(&mut s, SSH_FXP_READ, 6, &body);
        assert_eq!(&reply[9..13], &SSH_FX_FAILURE.to_be_bytes());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn oversized_replies_are_replaced_by_an_error() {
        let fits = vec![0u8; 4 + MAX_PACKET_LEN as usize];
        assert_eq!(enforce_reply_limit(7, fits.clone()), fits);
        let too_big = vec![0u8; 5 + MAX_PACKET_LEN as usize];
        let reply = enforce_reply_limit(7, too_big);
        assert_eq!(reply[4], SSH_FXP_STATUS);
        assert_eq!(&reply[5..9], &7u32.to_be_bytes());
        assert_eq!(&reply[9..13], &SSH_FX_FAILURE.to_be_bytes());
    }

    #[test]
    fn readdir_splits_batches_by_size_without_losing_entries() {
        // Audit note N-01: entries are now counted in bytes, not only in
        // number. A small budget makes 200-byte names split batches.
        let dir = std::env::temp_dir().join(format!("ferrisftp-readdir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut want: Vec<String> = (0..60)
            .map(|i| format!("{i:03}{}", "x".repeat(197)))
            .collect();
        for name in &want {
            std::fs::write(dir.join(name), b"").unwrap();
        }

        let mut s = Server::new();
        let mut out = Vec::new();
        let mut w = Writer::new(SSH_FXP_INIT);
        w.u32(3);
        s.process(&w.finish()[4..], &mut out).unwrap();
        s.readdir_budget = 2048;

        let reply = request(
            &mut s,
            SSH_FXP_OPENDIR,
            1,
            &string(dir.as_os_str().as_bytes()),
        );
        let mut r = Reader::new(&reply[5..]);
        r.u32().unwrap();
        let handle = r.string().unwrap().to_vec();

        let mut seen = Vec::new();
        let mut batches = 0;
        loop {
            let reply = request(&mut s, SSH_FXP_READDIR, 2, &string(&handle));
            if reply[4] == SSH_FXP_STATUS {
                break;
            }
            batches += 1;
            assert_eq!(reply[4], SSH_FXP_NAME);
            let mut r = Reader::new(&reply[5..]);
            r.u32().unwrap();
            let n = r.u32().unwrap() as usize;
            let entries_len = reply.len() - 13;
            assert!(
                n == 1 || entries_len <= 2048,
                "batch of {entries_len} bytes"
            );
            for _ in 0..n {
                seen.push(String::from_utf8(r.string().unwrap().to_vec()).unwrap());
                r.string().unwrap();
                FileAttrs::decode(&mut r).unwrap();
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();

        assert!(batches > 10, "only {batches} batches");
        seen.retain(|n| n != "." && n != "..");
        seen.sort();
        want.sort();
        assert_eq!(seen, want, "every entry exactly once");
    }
}
