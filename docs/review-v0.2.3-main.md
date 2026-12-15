# Follow-up review of main after v0.2.3

A fourth review of ferrisftp, carried out with Google's Gemini in
December 2026, of `main` at 5397c41: v0.2.3 plus the fixes from the
[v0.2.3 review](review-v0.2.3.md) (PR #34). Gemini delivered it as JSON;
the original follows unchanged at the end. Its line numbers refer to
5397c41.

## Summary

The review confirmed all earlier findings fixed (four from the
[v0.2.0 audit](audit-v0.2.0.md), three each from the
[v0.2.2](review-v0.2.2.md) and [v0.2.3](review-v0.2.3.md) reviews) and
fuzzed 250 more sessions (1,262 sessions and 32,157 packets across all
reviews) with no crashes, panics or descriptor leaks. It raised six new
points in four findings. All were reproduced and are fixed in v0.2.4
([PR #35](https://github.com/isarrider/ferrisftp/pull/35)), each with a
test or a reproduction that fails without its fix.

| | Finding | Review's rating | Our rating | Status |
|---|---|---|---|---|
| V4-01 | `check-file` on 32-bit targets, **including the `armv6l` and `armv7l` release binaries**: a range of exactly 4 GiB, 8 GiB, ... returns the SHA-256 of zero bytes; a range just past one reads a few bytes per call | High | 🔴 High: a wrong integrity result from the release binaries, without an error | ✅ fixed in v0.2.4 |
| V4-02 | `~//etc/passwd` expands to `/etc/passwd` instead of `$HOME/etc/passwd` (`expand-path`, `-d`) | Medium | 🟢 Low: ferrisftp has no jail, so the user could name `/etc/passwd` anyway; a wrong path, not a way out | ✅ fixed in v0.2.4 |
| V4-03 | `statvfs` on 32-bit glibc source builds fails on file systems over 16 TiB | Low | 🟢 Low: source builds only, very large file systems only | ✅ fixed in v0.2.4 |
| V4-03 | `install.sh` fails where `/usr/local/bin` does not exist | Low | 🟢 Low: minimal systems (OpenWrt, Buildroot) only | ✅ fixed in v0.2.4 |
| V4-04 | `strerror` is not thread-safe | Hygiene | 🟢 hygiene: the server is single-threaded; only the library's tests run in threads | ✅ fixed in v0.2.4 |
| V4-04 | `copy-data` from a write-only handle reports success when it reads nothing (offset `u64::MAX`) | Hygiene | 🟢 hygiene: nothing is copied, nothing is wrong but the status | ✅ fixed in v0.2.4 |

**V4-01 is the one that matters.** Unlike the 32-bit issues of the
v0.2.2 review, which only affected builds from source on 32-bit glibc,
this one was in the release binaries for 32-bit ARM, the ones for the
Raspberry Pi Zero and 1 and for 32-bit Raspberry Pi OS and DietPi. The
range was cast to a 32-bit `usize` before it was clamped to the 64 KiB
read size, so it wrapped at 4 GiB.

### Fixes

| | Fix | Test |
|---|---|---|
| V4-01 | Clamp the range to 64 KiB while it is still a `u64`, then cast (`read_buf_len`) | `read_buffer_for_ranges_past_4_gib`. On 64-bit it passes either way; the 32-bit (i686) CI job failed with it before the fix (commit fb63daf: buffer length 0 for 4 GiB) and passes after |
| V4-02 | Skip all slashes after `~` or `~user`, as OpenSSH's `tilde_expand` does (`strspn`) | `tilde_with_several_slashes_stays_in_home` (and an `expand-path` request in `expand_path_and_home_directory`) |
| V4-03 | `statvfs64` and `fstatvfs64`, the same calls on 64-bit targets and musl | The existing `statvfs_and_fstatvfs` test, on all CI targets including i686 |
| V4-03 | `mkdir -p` the binary's directory | Reproduced by installing without `/usr/local/bin`: failed before, works after |
| V4-04 | Messages from std's error text (via `strerror_r`) without its " (os error N)" suffix; no more `unsafe` | `os_error_messages_are_plain` (same text as before) |
| V4-04 | Refuse write-only sources up front: "Handle not open for reading" | `copy_data_refuses_write_only_source` |

### Where we differ from the review

- **V4-02 is not Medium for ferrisftp.** Escaping the home directory
  would matter with a jail (chroot), which ferrisftp deliberately does
  not have: every path the user can name is open to them anyway. It is
  fixed because it is wrong and differs from OpenSSH, not because it
  gave access to anything.
- **V4-03's `statvfs` part was known.** The v0.2.2 review listed it as
  a limit left as it was; looking again, the Rust `libc` crate does
  offer `statvfs64` for glibc, so it is now fixed.
- **V4-04's message change keeps the text.** Clients see exactly the
  same messages as before; the test checks that.

---

## Original review

```json
{
  "target": {
    "repository": "https://github.com/isarrider/ferrisftp",
    "latestTag": "v0.2.3",
    "headCommitReviewed": "5397c41 (main, PR #34 fix/v0.2.3-review)",
    "binaryTested": "ferrisftp-x86_64 v0.2.3 (static musl release, SHA256SUMS verified)",
    "serverCodeLoc": 2263,
    "testCodeLoc": 2270,
    "sourceModules": 14,
    "unitAndIntegrationTests": 87,
    "reviewDate": "2026-12-15"
  },
  "summary": {
    "cumulativeFuzzSessions": 1262,
    "cumulativeMutatedPackets": 32157,
    "crashes": 0,
    "panics": 0,
    "fdLeaks": 0,
    "v020FindingsResolved": 4,
    "v022FindingsResolved": 3,
    "v023FindingsResolved": 3,
    "mainFindingsOpen": {
      "high": 1,
      "medium": 1,
      "low": 1,
      "hygiene": 1
    }
  },
  "mainFindings": [
    {
      "id": "V4-01",
      "severity": "High",
      "status": "Open on main",
      "title": "32-bit usize truncation in checkfile::hash_file silently returns SHA-256(\"\") on multiples of 4 GiB (armv6l, armv7l, i686)",
      "files": [
        "src/checkfile.rs:86"
      ],
      "observed": "Line 86 allocates the read buffer with `vec![0u8; CHUNK.min(range.max(1) as usize)]`. On 32-bit architectures (armv6l Raspberry Pi Zero/1, armv7l 32-bit Pi OS/DietPi, and i686-unknown-linux-gnu), `usize` is 32 bits. When `range` is an exact multiple of 4 GiB (0x1_0000_0000, 8 GiB, 12 GiB, ...), `range.max(1) as usize` truncates to 0, so `buf` has length 0, `want = 0`, `file.read_at(&mut buf[..0], pos)` returns `Ok(0)`, and the loop exits immediately on iteration 1—silently returning SHA-256(\"\") (e3b0c442...) with block_size=0 or an empty hash list with block_size>=256. For `4 GiB + k` with small `k` (e.g. 4 GiB + 1), `buf` shrinks to `k` bytes, causing up to 4.3 billion 1-byte pread64 syscalls (~65,536x slowdown).",
      "rootCause": "Casting `u64` (`range.max(1)`) to `usize` before clamping to `CHUNK` (65,536) wraps modulo 2^32 on 32-bit targets.",
      "recommendedFix": "Clamp in `u64` before casting to `usize`: `let mut buf = vec![0u8; range.clamp(1, CHUNK as u64) as usize];` (or extract a tiny `read_buf_len(range: u64) -> usize` helper so unit tests can assert 4 GiB / 4 GiB + 1 / 8 GiB / u64::MAX in 0 ms on i686 CI without hashing 4 GiB under debug sha2).",
      "regressionTests": [
        "Unit test `read_buf_len` for 0, 1, CHUNK, 4 << 30, (4 << 30) + 1, 8 << 30, and u64::MAX—asserting `read_buf_len(4 << 30) == CHUNK` on both 64-bit and i686 32-bit CI."
      ]
    },
    {
      "id": "V4-02",
      "severity": "Medium",
      "status": "Open on main",
      "title": "sys::expand_tilde drops $HOME on double-slash inputs (~//etc/passwd -> /etc/passwd, -d ~//tmp -> /tmp)",
      "files": [
        "src/sys.rs:96-114"
      ],
      "observed": "Live-reproduced on ferrisftp-x86_64 v0.2.3 (code unchanged on main 5397c41): `expand-path(\"~//etc/passwd\")` returns `\"/etc/passwd\"` instead of `\"/root/etc/passwd\"`, `expand-path(\"~//\")` returns `\"/\"`, `expand-path(\"~///\")` returns `\"//\"`, `expand-path(\"~root//etc/hostname\")` returns `\"/etc/hostname\"`, and `ferrisftp -d \"~//tmp\"` enters `\"/tmp\"` instead of `\"$HOME/tmp\"`.",
      "rootCause": "`expand_tilde()` splits at the first `/` and passes `tail` directly to `home.join(OsStr::from_bytes(tail))`. When the input has two or more slashes after `~` or `~user`, `tail` begins with `/` (an absolute path), which causes Rust `Path::join` to discard `home` completely.",
      "recommendedFix": "Strip all leading `/` bytes from `tail` before joining: `let tail = match tail.iter().position(|&b| b != b'/') { Some(i) => &tail[i..], None => &[] };`. Then `~//etc/passwd` resolves to `$HOME/etc/passwd` and `~///` resolves to `$HOME`, matching OpenSSH `tilde_expand_filename`.",
      "regressionTests": [
        "Unit and integration tests for `expand-path` and `expand_start_dir` with `~//`, `~///`, `~//sub`, and `~root//sub` verifying they stay inside the user home directory."
      ]
    },
    {
      "id": "V4-03",
      "severity": "Low",
      "status": "Open on main",
      "title": "32-bit glibc statvfs/fstatvfs EOVERFLOW on large volumes & install.sh missing mkdir -p for $BIN",
      "files": [
        "src/extensions.rs:572-615",
        "scripts/install.sh:135"
      ],
      "observed": "(1) Like V2-01, `libc::statvfs` / `libc::fstatvfs` use 32-bit `fsblkcnt_t` / `fsfilcnt_t` on 32-bit glibc source builds (`i686`, 32-bit Raspberry Pi OS), returning EOVERFLOW on volumes exceeding 2^32 blocks (>16 TiB @ 4 KiB blocks, >2 TiB @ 512 B blocks) or >4 billion inodes. (2) `scripts/install.sh:135` runs `install -m 755 \"$tmp/ferrisftp-$arch\" \"$BIN\"` without `mkdir -p \"$(dirname \"$BIN\")\"` (unlike line 151 for `$path`), failing on minimal OpenWrt/Buildroot systems where `/usr/local/bin` does not exist yet.",
      "rootCause": "Non-64 statvfs FFI on 32-bit glibc; missing parent directory creation before `install` in `scripts/install.sh`.",
      "recommendedFix": "(1) Switch `statvfs`/`fstatvfs` and `statvfs_reply` to `libc::statvfs64` / `libc::fstatvfs64` (aliases identically to `statvfs` on 64-bit and musl). (2) Add `mkdir -p \"$(dirname \"$BIN\")\"` before `install -m 755 \"$tmp/ferrisftp-$arch\" \"$BIN\"` in `scripts/install.sh`.",
      "regressionTests": [
        "Verify `cargo test --target i686-unknown-linux-gnu` and musl cross-targets compile and pass with `statvfs64`/`fstatvfs64`."
      ]
    },
    {
      "id": "V4-04",
      "severity": "Hygiene",
      "status": "Open on main",
      "title": "Non-thread-safe libc::strerror in public library crate & copy-data readable check at u64::MAX",
      "files": [
        "src/server.rs:68-78",
        "src/extensions.rs:322-353"
      ],
      "observed": "(1) `error_message()` calls `libc::strerror(errno)` assuming single-threaded execution, but `ferrisftp::Server` is exported as a public library type and `cargo test` runs unit tests in parallel threads. (2) Live-checked on v0.2.3: `copy-data(O_WRONLY, u64::MAX, 0 -> O_RDONLY, 0)` returns `SSH_FX_OK` because `while *src_pos < end` (`u64::MAX < u64::MAX`) runs 0 iterations without checking `readable: bool`.",
      "rootCause": "Reliance on non-reentrant `strerror` and omitting the `readable: false` guard already stored on `Handle::File`.",
      "recommendedFix": "(1) Strip the `\" (os error N)\"` suffix from `e.to_string()` (zero `unsafe`, thread-safe via std `strerror_r`). (2) Refuse `Handle::File { readable: false, .. }` as `copy_data` source with `SSH_FX_PERMISSION_DENIED` (\"Handle not open for reading\"), consistent with `check-file-handle`.",
      "regressionTests": [
        "Unit test `copy-data` from a write-only handle with `read_offset = u64::MAX, read_len = 0` returning `SSH_FX_PERMISSION_DENIED`."
      ]
    }
  ],
  "resolvedV023Findings": [
    {
      "id": "V3-01",
      "severity": "Medium",
      "status": "Fixed on main (PR #34)",
      "title": "copy-data infinite device spin (/dev/zero) & two-handle same-file self-amplification",
      "files": [
        "src/extensions.rs:326-373",
        "tests/copy_data_limits.rs"
      ],
      "observed": "Fixed in PR #34 (commit fc86142) with dedicated isolated test binary `tests/copy_data_limits.rs` (64 MiB RLIMIT_FSIZE + 10 s timeout). Refuses non-regular sources (\"Not a regular file\") for any length, compares `(st_dev, st_ino)` for same-file copies, blocks `read_len == 0` / `O_APPEND` / overlapping ranges on the same inode, and smartly preserves `/proc` & `/sys` copies and safe non-overlapping same-file copies.",
      "rootCause": "Missing `is_file()` source check and handle-ID-only overlap check.",
      "recommendedFix": "Check `src_meta.is_file()` and `(src_meta.dev(), src_meta.ino()) == (dst_meta.dev(), dst_meta.ino())`.",
      "regressionTests": [
        "refuses_devices_as_source",
        "refuses_copies_that_feed_themselves"
      ]
    },
    {
      "id": "V3-02",
      "severity": "Low",
      "status": "Fixed on main (PR #34)",
      "title": "scripts/install.sh --uninstall restores $path.orig on non-Debian distros + grep -Fxv",
      "files": [
        "scripts/install.sh:57-83",
        ".github/workflows/ci.yml"
      ],
      "observed": "Fixed in PR #34 (commit 1969a89) with a new permanent `install-script-alpine` CI job running `scripts/test-install.sh` on Alpine 3.21 (no `dpkg-divert`).",
      "rootCause": "Missing `$path.orig` rollback in `uninstall()` and regex `grep -v` in `diverted_to()`.",
      "recommendedFix": "Restore `$path.orig` if `$path` is absent and use `grep -Fxv`.",
      "regressionTests": [
        "CI install-script-alpine (alpine:3.21)"
      ]
    },
    {
      "id": "V3-03",
      "severity": "Hygiene",
      "status": "Fixed on main (PR #34)",
      "title": "Saturating mtime arithmetic in longname.rs & %-before-~ order in cli.rs",
      "files": [
        "src/longname.rs:57",
        "src/cli.rs:159-189"
      ],
      "observed": "Fixed in PR #34 (commits 1c3694f, e783535) matching OpenSSH `tilde_expand_filename(percent_expand(...))`, with unit tests `extreme_dates_do_not_panic` and `start_dir_home_containing_percent`.",
      "rootCause": "Unchecked `mtime + SIX_MONTHS` and `~` expanded before `%`.",
      "recommendedFix": "`saturating_add` and `%`-before-`~` expansion.",
      "regressionTests": [
        "extreme_dates_do_not_panic",
        "start_dir_home_containing_percent"
      ]
    }
  ],
  "resolvedV022Findings": [
    {
      "id": "V2-01",
      "severity": "Medium",
      "status": "Fixed in v0.2.3",
      "title": "32-bit glibc source builds truncated >=2 GiB files (open64, pread64, truncate64)",
      "files": [
        "src/server.rs:413,498-518,743-746",
        ".github/workflows/ci.yml"
      ],
      "observed": "Fixed in v0.2.3 and verified live: 5 GiB sparse READ and >4 GiB SETSTAT succeed; CI runs all tests on i686-unknown-linux-gnu.",
      "rootCause": "32-bit Linux glibc uses 32-bit off_t without *64 syscalls.",
      "recommendedFix": "Switched to libc::open64, libc::pread64, and libc::truncate64 with libc::off64_t.",
      "regressionTests": [
        "reads_and_truncates_past_4_gib",
        "CI test-32bit (i686-unknown-linux-gnu)"
      ]
    },
    {
      "id": "V2-02",
      "severity": "Low",
      "status": "Fixed in v0.2.3",
      "title": "0-byte WRITE on O_RDONLY & copy-data close-log byte counters",
      "files": [
        "src/server.rs:550-557",
        "src/extensions.rs:384-390"
      ],
      "observed": "Fixed in v0.2.3 and verified live: 0-byte WRITE on O_RDONLY fails with EBADF; copy-data logs exact bytes read/written on close.",
      "rootCause": "write_all_at skipped empty writes; copy_data did not increment handle byte counters.",
      "recommendedFix": "Empty writes call file.write_at(data, offset)?; copy_data adds copied bytes to both handles.",
      "regressionTests": [
        "empty_write_on_read_only_handle_fails",
        "copy_data_counts_bytes"
      ]
    },
    {
      "id": "V2-03",
      "severity": "Hygiene",
      "status": "Fixed in v0.2.3",
      "title": "README pinned version & readdir dots full-flag handling",
      "files": [
        "README.md",
        "src/server.rs:607-616"
      ],
      "observed": "Fixed in v0.2.3 with regression test readdir_with_a_tiny_budget_keeps_the_dot_entries.",
      "rootCause": "Docs lag and ignored bool in dots loop.",
      "recommendedFix": "Guarded dots loop on `full` and updated README.",
      "regressionTests": [
        "readdir_with_a_tiny_budget_keeps_the_dot_entries"
      ]
    }
  ],
  "resolvedV020Findings": [
    {
      "id": "F-01",
      "severity": "Medium",
      "status": "Fixed in v0.2.1",
      "title": "check-file-name blocked indefinitely on POSIX FIFOs",
      "files": [
        "src/extensions.rs:229-232"
      ],
      "observed": "Verified fixed across v0.2.2–v0.2.3 (including symlink -> FIFO): immediate STATUS 4 (\"Not a regular file\").",
      "rootCause": "Missing O_NONBLOCK before fstat regular-file check.",
      "recommendedFix": "OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).",
      "regressionTests": [
        "check_file_name_refuses_fifo_without_blocking"
      ]
    },
    {
      "id": "F-02",
      "severity": "Medium",
      "status": "Fixed in v0.2.1",
      "title": "users-groups-by-id unbounded NameCache & >256 KiB reply amplification",
      "files": [
        "src/sys.rs:121-142",
        "src/extensions.rs:203-215,286-312"
      ],
      "observed": "Verified fixed across v0.2.2–v0.2.3: 60k UIDs returns \"Reply too large\"; NameCache capped at 1,024 entries.",
      "rootCause": "Uncapped HashMap and unbounded reply encoding.",
      "recommendedFix": "MAX_CACHE_ENTRIES = 1024 + shared byte budget + global enforce_reply_limit().",
      "regressionTests": [
        "users_groups_by_id_reply_stays_within_packet_limit",
        "name_cache_is_bounded"
      ]
    },
    {
      "id": "F-03",
      "severity": "Low",
      "status": "Fixed in v0.2.1",
      "title": "check-file-handle returned empty SHA-256 on 0-byte write-only handles",
      "files": [
        "src/handles.rs:19-22",
        "src/extensions.rs:259-264"
      ],
      "observed": "Verified fixed across v0.2.2–v0.2.3: immediate STATUS 3 (\"Handle not open for reading\").",
      "rootCause": "Lazy EBADF check skipped on 0-byte range.",
      "recommendedFix": "Explicit readable: bool on Handle::File.",
      "regressionTests": [
        "check_file_refuses_write_only_handle_on_empty_file"
      ]
    }
  ]
}
```
