//! copy-data must always end, and never feed its own source (review
//! V3-01).
//!
//! These tests live in their own test binary because, without the fix,
//! they do not fail politely: a copy from /dev/zero never ends, and a copy
//! of a file into itself grows it until the disk is full. So this process
//! limits file size to 64 MiB (writes beyond fail with EFBIG instead of
//! filling the disk), and every copy runs on a thread with a timeout, so a
//! copy that never ends fails the test instead of hanging the test run.

mod common;

use std::fs;
use std::path::Path;
use std::sync::Once;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use common::*;
use ferrisftp::attrs::FileAttrs;
use ferrisftp::protocol::*;

/// File size limit for this test process: far above anything these tests
/// write when the server behaves, far below a full disk when it does not.
const FILE_SIZE_LIMIT: u64 = 64 << 20;

/// How long one copy may take before the test calls it endless.
const COPY_TIMEOUT: Duration = Duration::from_secs(10);

fn limit_file_size() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let lim = libc::rlimit {
            rlim_cur: FILE_SIZE_LIMIT as libc::rlim_t,
            rlim_max: FILE_SIZE_LIMIT as libc::rlim_t,
        };
        // SAFETY: plain system calls on valid arguments. SIGXFSZ is
        // ignored so that writing past the limit fails with EFBIG instead
        // of killing the test process.
        unsafe {
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &lim), 0);
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        }
    });
}

/// Open `path` with `pflags` on a fresh client; return the client and the
/// handle. Each copy below gets its own client, because a copy that never
/// ends keeps its client busy on the abandoned thread.
fn open(c: &mut Client, path: &Path, pflags: u32) -> Vec<u8> {
    c.open(path, pflags, FileAttrs::default()).handle()
}

/// Run one copy-data request on a thread; return (status code, message),
/// or fail the test if it does not finish within COPY_TIMEOUT.
fn copy(
    mut c: Client,
    src: Vec<u8>,
    read_offset: u64,
    read_len: u64,
    dst: Vec<u8>,
    write_offset: u64,
) -> (u32, String) {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let r = c.ext("copy-data", |w| {
            w.string(&src)
                .u64(read_offset)
                .u64(read_len)
                .string(&dst)
                .u64(write_offset);
        });
        let mut rd = r.reader(); // starts after the request id
        let code = rd.u32().unwrap();
        let msg = String::from_utf8_lossy(rd.string().unwrap()).into_owned();
        let _ = tx.send((code, msg));
    });
    rx.recv_timeout(COPY_TIMEOUT)
        .expect("copy-data did not finish: it would have run forever")
}

#[test]
fn refuses_devices_as_source() {
    limit_file_size();
    let t = TempDir::new();
    // Until end of file, and with an explicit length that would take
    // practically forever: both must be refused at once.
    for len in [0, u64::MAX / 2] {
        let mut c = Client::new();
        let src = open(&mut c, Path::new("/dev/zero"), SSH_FXF_READ);
        let dst = open(&mut c, Path::new("/dev/null"), SSH_FXF_WRITE);
        let (code, msg) = copy(c, src, 0, len, dst, 0);
        assert_eq!((code, msg.as_str()), (SSH_FX_FAILURE, "Not a regular file"));
    }
    // A device as destination is fine: the regular source bounds the copy.
    fs::write(t.path("f"), vec![1u8; 10_000]).unwrap();
    let mut c = Client::new();
    let src = open(&mut c, &t.path("f"), SSH_FXF_READ);
    let dst = open(&mut c, Path::new("/dev/null"), SSH_FXF_WRITE);
    assert_eq!(copy(c, src, 0, 0, dst, 0).0, SSH_FX_OK);
}

#[test]
fn refuses_copies_that_feed_themselves() {
    limit_file_size();
    let t = TempDir::new();
    let f = t.path("f");
    let link = t.path("hardlink");
    fs::write(&f, vec![7u8; 4096]).unwrap();
    fs::hard_link(&f, &link).unwrap();

    // Gemini's reproductions: the same file under two handles, copied
    // until end of file to its end, by offset and by appending. Plus the
    // same through a hard link (another path, same inode), and an
    // explicit range into an append handle on the same file.
    let cases: [(&Path, u32, u64, u64); 4] = [
        (&f, SSH_FXF_WRITE, 0, 4096),
        (&f, SSH_FXF_WRITE | SSH_FXF_APPEND, 0, 0),
        (&link, SSH_FXF_WRITE, 0, 4096),
        (&f, SSH_FXF_WRITE | SSH_FXF_APPEND, 1000, 0),
    ];
    for (dst_path, pflags, read_len, write_offset) in cases {
        let mut c = Client::new();
        let src = open(&mut c, &f, SSH_FXF_READ);
        let dst = open(&mut c, dst_path, pflags);
        let (code, msg) = copy(c, src, 0, read_len, dst, write_offset);
        assert_eq!(
            (code, msg.as_str()),
            (SSH_FX_FAILURE, "Overlapping copy"),
            "{dst_path:?} flags {pflags:#x} len {read_len} offset {write_offset}"
        );
        assert_eq!(fs::metadata(&f).unwrap().len(), 4096, "file must not grow");
    }

    // Explicit ranges that cannot overlap stay allowed within one file,
    // also through two handles.
    let mut c = Client::new();
    let src = open(&mut c, &f, SSH_FXF_READ);
    let dst = open(&mut c, &f, SSH_FXF_WRITE);
    assert_eq!(copy(c, src, 0, 100, dst, 5000).0, SSH_FX_OK);
    let data = fs::read(&f).unwrap();
    assert_eq!(data.len(), 5100);
    assert!(data[5000..].iter().all(|&b| b == 7));
}

#[test]
fn same_file_copy_stops_at_the_original_end() {
    // The source range (32 MiB) does not overlap the destination, but
    // reaches past the end of the 4 KiB file. The first write moves the
    // end of the file to 32 MiB + 4 KiB, and without the fix the copy went
    // on through the zeros in between, for all 32 MiB (with a larger range,
    // until the disk was full).
    limit_file_size();
    const RANGE: u64 = 32 << 20;
    let t = TempDir::new();
    let f = t.path("f");
    fs::write(&f, vec![7u8; 4096]).unwrap();
    let mut c = Client::new();
    let src = open(&mut c, &f, SSH_FXF_READ);
    let dst = open(&mut c, &f, SSH_FXF_WRITE);
    assert_eq!(copy(c, src, 0, RANGE, dst, RANGE).0, SSH_FX_OK);
    let data = fs::read(&f).unwrap();
    assert_eq!(data.len() as u64, RANGE + 4096, "only the 4 KiB are copied");
    assert!(data[RANGE as usize..].iter().all(|&b| b == 7));

    // A source range starting past the end copies nothing.
    fs::write(&f, vec![7u8; 4096]).unwrap();
    let mut c = Client::new();
    let src = open(&mut c, &f, SSH_FXF_READ);
    let dst = open(&mut c, &f, SSH_FXF_WRITE);
    assert_eq!(copy(c, src, 10_000, 1000, dst, 20_000).0, SSH_FX_OK);
    assert_eq!(fs::metadata(&f).unwrap().len(), 4096);
}
