//! Server-side file hashing: the `check-file` extension
//! (draft-ietf-secsh-filexfer-extensions-00, section 3).
//!
//! The client names a file, a range and a list of acceptable algorithms,
//! and gets back one hash for the whole range or one per block, without
//! the data crossing the network.
//!
//! Only SHA-256 is offered. The draft also lists md5, sha1 and crc32, but
//! those are unsuitable for detecting deliberate tampering, so a client
//! cannot fall back to them.

use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::unix::fs::FileExt;

use sha2::{Digest, Sha256};

/// The algorithm name on the wire, and the advertised algorithm list.
pub const SHA256: &str = "sha256";

/// Bytes per hash.
pub const HASH_LEN: usize = 32;

/// The draft forbids block sizes below this (0 means "no blocks").
pub const MIN_BLOCK_SIZE: u32 = 256;

const CHUNK: usize = 64 * 1024;

/// Whether a comma-separated algorithm list from the client includes
/// SHA-256, the only algorithm we offer.
pub fn accepts_sha256(list: &[u8]) -> bool {
    list.split(|&b| b == b',')
        .any(|name| name.trim_ascii() == SHA256.as_bytes())
}

#[derive(Debug)]
pub enum Error {
    /// A non-zero block size below [`MIN_BLOCK_SIZE`].
    BlockSizeTooSmall,
    /// The hashes would not fit in one reply packet.
    TooManyBlocks,
    /// Not a regular file; hashing a device or FIFO could block forever.
    NotRegularFile,
    /// The file reports size 0 but has content, like the files in /proc.
    UnknownSize,
    Io(io::Error),
    /// The caller's `cancelled` said to stop.
    Cancelled,
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// Bytes hashed between two checks whether to go on. Even an SD card
/// reads this much in well under a second, and next to hashing 4 MiB the
/// check, one system call, costs nothing measurable.
const CANCEL_CHECK_INTERVAL: u64 = 4 << 20;

/// SHA-256 of `length` bytes of `file` from `start` (0 = up to end of
/// file), either as one hash or one per `block_size` bytes. The range is
/// clipped to the end of the file. `max_output` caps the total hash bytes.
pub fn hash_file(
    file: &File,
    start: u64,
    length: u64,
    block_size: u32,
    max_output: usize,
) -> Result<Vec<u8>, Error> {
    hash_unless(|| false, file, (start, length, block_size), max_output)
}

/// [`hash_file`], ended early with [`Error::Cancelled`] once `cancelled`
/// returns true. It is asked every [`CANCEL_CHECK_INTERVAL`] bytes.
pub fn hash_unless(
    cancelled: impl Fn() -> bool,
    file: &File,
    (start, length, block_size): (u64, u64, u32),
    max_output: usize,
) -> Result<Vec<u8>, Error> {
    if block_size != 0 && block_size < MIN_BLOCK_SIZE {
        return Err(Error::BlockSizeTooSmall);
    }
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(Error::NotRegularFile);
    }
    let size = meta.len();
    if size == 0 && !is_really_empty(file)? {
        return Err(Error::UnknownSize);
    }
    let end = if length == 0 {
        size
    } else {
        start.saturating_add(length).min(size)
    };
    let range = end.saturating_sub(start);

    let block = u64::from(block_size);
    let hashes = if block == 0 { 1 } else { range.div_ceil(block) };
    let output = hashes.saturating_mul(HASH_LEN as u64);
    if output > max_output as u64 {
        return Err(Error::TooManyBlocks);
    }

    let mut out = Vec::with_capacity(output as usize);
    let mut buf = vec![0u8; read_buf_len(range)];
    let mut hasher = Sha256::new();
    let mut in_block = 0u64;
    let mut pos = start;
    let mut next_check = start.saturating_add(CANCEL_CHECK_INTERVAL);
    while pos < end {
        if pos >= next_check {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            next_check = pos.saturating_add(CANCEL_CHECK_INTERVAL);
        }
        // Always read a full chunk, whatever the block size: with small
        // blocks, one read per block meant one pread(2) per 256 bytes.
        let want = (end - pos).min(buf.len() as u64) as usize;
        let n = match file.read_at(&mut buf[..want], pos) {
            Ok(0) => break, // the file shrank while we were reading it
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        pos += n as u64;
        if block == 0 {
            hasher.update(&buf[..n]);
            continue;
        }
        // Split the chunk at block boundaries in memory; a block may
        // start in one chunk and end in the next.
        let mut data = &buf[..n];
        while !data.is_empty() {
            let take = (block - in_block).min(data.len() as u64) as usize;
            hasher.update(&data[..take]);
            data = &data[take..];
            in_block += take as u64;
            if in_block == block {
                out.extend_from_slice(&hasher.finalize_reset());
                in_block = 0;
            }
        }
    }
    // One hash for the whole range (even an empty one), or the last,
    // partial block.
    if block == 0 || in_block > 0 {
        out.extend_from_slice(&hasher.finalize());
    }
    Ok(out)
}

/// Whether a file that reports size 0 really has no content.
///
/// Files in /proc and some FUSE file systems make their content up while
/// it is read, so they report size 0. Hashing up to that size gave the
/// SHA-256 of nothing for them, a wrong result that looked like a right
/// one (v0.2.4 code review, finding 4). They are refused rather than read
/// to their end, because some have none (e.g. the kernel's trace_pipe),
/// and most change with every read, so a hash would be of little use.
fn is_really_empty(file: &File) -> io::Result<bool> {
    loop {
        match file.read_at(&mut [0u8; 1], 0) {
            Ok(n) => return Ok(n == 0),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Length of the read buffer for hashing `range` bytes: one CHUNK, or
/// the whole range if it is smaller, and at least 1.
///
/// Clamped while still u64, and only then cast: the result is at most
/// CHUNK, so the cast cannot lose anything. Casting first, as before
/// (review V4-01), wrapped modulo 4 GiB on 32-bit targets, where usize is
/// 32 bits: a range of exactly 4 GiB gave a 0-byte buffer and the hash of
/// nothing.
fn read_buf_len(range: u64) -> usize {
    range.clamp(1, CHUNK as u64) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(data: &[u8]) -> (File, std::path::PathBuf) {
        let p = std::env::temp_dir().join(format!(
            "ferrisftp-checkfile-{}-{}",
            std::process::id(),
            data.len()
        ));
        std::fs::write(&p, data).unwrap();
        (File::open(&p).unwrap(), p)
    }

    #[test]
    fn known_vector() {
        let (f, p) = temp_file(b"abc");
        let got = hash_file(&f, 0, 0, 0, 1024).unwrap();
        let hex: String = got.iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn only_sha256_is_accepted() {
        assert!(accepts_sha256(b"sha256"));
        assert!(accepts_sha256(b"md5, sha256 ,sha1"));
        for weak in [
            "md5",
            "sha1",
            "crc32",
            "md5,sha1,crc32",
            "sha224",
            "sha512",
            "",
        ] {
            assert!(!accepts_sha256(weak.as_bytes()), "{weak}");
        }
    }

    #[test]
    fn ranges_and_blocks() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 31) as u8).collect();
        let (f, p) = temp_file(&data);
        let sha = |d: &[u8]| Sha256::digest(d).to_vec();

        assert_eq!(hash_file(&f, 0, 0, 0, 1024).unwrap(), sha(&data));
        assert_eq!(
            hash_file(&f, 10, 100, 0, 1024).unwrap(),
            sha(&data[10..110])
        );
        // Ranges past the end are clipped; a start past the end hashes
        // nothing.
        assert_eq!(
            hash_file(&f, 900, 5000, 0, 1024).unwrap(),
            sha(&data[900..])
        );
        assert_eq!(hash_file(&f, 5000, 0, 0, 1024).unwrap(), sha(b""));

        let blocks = hash_file(&f, 0, 0, 256, 1024).unwrap();
        let want: Vec<u8> = data.chunks(256).flat_map(sha).collect();
        assert_eq!(blocks, want);
        assert_eq!(blocks.len(), 4 * HASH_LEN);
        assert!(hash_file(&f, 5000, 0, 256, 1024).unwrap().is_empty());

        assert!(matches!(
            hash_file(&f, 0, 0, 255, 1024),
            Err(Error::BlockSizeTooSmall)
        ));
        assert!(matches!(
            hash_file(&f, 0, 0, 256, 100),
            Err(Error::TooManyBlocks)
        ));
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn blocks_spanning_read_chunks() {
        // Blocks that do not divide the 64 KiB read size, and a range not
        // aligned to anything, so blocks start in one read and end in the
        // next (performance brief P-03 changed the read pattern).
        let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + 3) as u8).collect();
        let (f, p) = temp_file(&data);
        for (start, len, block) in [
            (0u64, 0u64, 256u32),
            (13, 250_000, 1000),
            (5, 0, 65_537),
            (70_000, 100_000, 4096),
        ] {
            let end = if len == 0 {
                data.len()
            } else {
                (start + len) as usize
            };
            let want: Vec<u8> = data[start as usize..end]
                .chunks(block as usize)
                .flat_map(|c| Sha256::digest(c).to_vec())
                .collect();
            let got = hash_file(&f, start, len, block, 1 << 20).unwrap();
            assert_eq!(got, want, "start {start} len {len} block {block}");
        }
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn read_buffer_for_ranges_past_4_gib() {
        // Review V4-01: the range was cast to usize before being clamped
        // to CHUNK. On 32-bit targets (the armv6l and armv7l releases, and
        // the i686 CI job) that wraps modulo 4 GiB: a range of exactly
        // 4 GiB gave a 0-byte buffer, so hash_file stopped at once and
        // returned the hash of nothing; 4 GiB + 1 gave a 1-byte buffer,
        // one pread per byte. On 64-bit targets this test passes either
        // way; the i686 CI job is the one that tells.
        let chunk = CHUNK as u64;
        for (range, want) in [
            (0, 1),
            (1, 1),
            (1000, 1000),
            (chunk, CHUNK),
            (chunk + 1, CHUNK),
            (4 << 30, CHUNK),
            ((4 << 30) + 1, CHUNK),
            ((4 << 30) + 1000, CHUNK),
            (8 << 30, CHUNK),
            (u64::MAX, CHUNK),
        ] {
            assert_eq!(read_buf_len(range), want, "range {range}");
        }
    }

    #[test]
    fn can_be_cancelled() {
        // A sparse 1 TiB file: hashing it all would take many minutes.
        let (_, p) = temp_file(b"sparse");
        let f = File::options().read(true).write(true).open(&p).unwrap();
        f.set_len(1 << 40).unwrap();
        let checks = std::cell::Cell::new(0);
        let r = hash_unless(
            || {
                checks.set(checks.get() + 1);
                checks.get() == 3
            },
            &f,
            (0, 0, 0),
            1024,
        );
        assert!(matches!(r, Err(Error::Cancelled)));
        assert_eq!(checks.get(), 3);
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn refuses_non_regular_files() {
        let dev = File::open("/dev/zero").unwrap();
        assert!(matches!(
            hash_file(&dev, 0, 0, 0, 1024),
            Err(Error::NotRegularFile)
        ));
        let dir = File::open("/").unwrap();
        assert!(matches!(
            hash_file(&dir, 0, 0, 0, 1024),
            Err(Error::NotRegularFile)
        ));
    }
}
