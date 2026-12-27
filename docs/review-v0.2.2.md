# Review of v0.2.2

A follow-up review of ferrisftp v0.2.2, carried out with Google's Gemini
in November 2026 after the v0.2.1 audit fixes and the v0.2.2 performance
work, and what was done about it. The original review follows unchanged
below; its line numbers refer to v0.2.2.

## Summary

The review re-checked the [v0.2.0 audit](audit-v0.2.0.md) findings live
against the published v0.2.2 binary and found all of them fixed, and
the [v0.2.2 performance work](performance-v0.2.0.md) clean. It raised one
portability bug, one consistency gap and two small cleanups. All were
reproduced and are fixed in v0.2.3
([PR #31](https://github.com/isarrider/ferrisftp/pull/31)), each with a
regression test that fails without its fix.

| | Finding | Review's rating | Our rating | Status |
|---|---|---|---|---|
| V2-01 | 32-bit glibc builds from source: files of 2 GiB and more cannot be opened (found while fixing), downloads end at 2 GiB, truncating to 2 GiB or more fails | Medium | 🟡 Medium, only for 32-bit glibc source builds | ✅ fixed in v0.2.3 |
| V2-02 | Zero-byte WRITE on a read-only handle reports success | Low | 🟢 Low | ✅ fixed in v0.2.3 |
| V2-02 | `copy-data` not counted in the close log's byte totals | Low | 🟢 Low | ✅ fixed in v0.2.3 |
| V2-03 | README install example pins v0.2.1 | Hygiene | 🟢 cosmetic | ✅ fixed in v0.2.3 |
| V2-03 | READDIR could drop `..` with a budget too small for both dot entries | Hygiene | 🟢 not reachable with the real budget | ✅ fixed in v0.2.3 |

**The release binaries were never affected by V2-01**: they are built
against musl, whose `off_t` is always 64 bits. A build from source on a
32-bit glibc system, such as 32-bit Raspberry Pi OS, has a 32-bit
`off_t`. There OPEN refused files of 2 GiB and more outright, and once
that was fixed, a download stopped at 2 GiB as if the file ended,
without an error. That is why it rates Medium for those builds even
though no data on the server is at risk.

### Fixes

| | Fix | Regression test |
|---|---|---|
| V2-01 | OPEN uses `open64`, READ `pread64` and SETSTAT `truncate64`, the last two with `off64_t`, as Rust's own file functions do | `reads_and_truncates_past_4_gib` (a sparse 5 GiB file), plus a new CI job running all tests as a 32-bit glibc (i686) build, where this test failed before the fix |
| V2-02 | An empty WRITE makes one zero-length `pwrite`, so the kernel checks the handle: EBADF on a read-only one | `empty_write_on_read_only_handle_fails` |
| V2-02 | `copy-data` adds what it copied to the source's bytes read and the destination's bytes written, also when it stops at an error | `copy_data_counts_bytes` |
| V2-03 | The install example pins v0.2.2 | — |
| V2-03 | The first READDIR ends its batch when `..` does not fit, as it does for every other entry | `readdir_with_a_tiny_budget_keeps_the_dot_entries` (one entry per reply) |

### Where we differ from the review

- **V2-01 is only partly a regression, and went further.** READ moved
  from Rust's `read_at` (which uses `pread64`) to `pread` in v0.2.2, so
  that part is new. The SETSTAT `truncate` with `off_t` has been there
  since v0.1.0. So has a third case the review missed, found by the new
  32-bit CI job: OPEN called plain `open`, which on 32-bit glibc refuses
  files of 2 GiB and more (EOVERFLOW), so such builds could never open
  large files at all. It now calls `open64`, as Rust's own `File::open`
  does.
- **V2-02, zero-byte WRITE: no new `writable` flag.** The review
  suggests tracking whether a handle may be written. Letting the
  zero-length write reach the kernel gives the same answer with no new
  state, and it is what OpenSSH's sftp-server does: it calls `write()`
  with the zero length too, and fails with EBADF in the same way.
- **V2-02, copy-data counters: older than v0.2.2.** `copy-data` has
  never updated the totals, since v0.1.0. They now also include what
  was copied before an error, so the log shows what really happened.
- **Also checked: other 32-bit limits.** Looking for the same class of
  bug turned up two more, left as they are for now:
  - On 32-bit glibc source builds, `statvfs` uses 32-bit block counts,
    so `df` on a file system of more than 16 TiB (with 4 KiB blocks)
    cannot be reported correctly there. musl's counts are 64-bit, so the release binaries are
    not affected. (Fixed in v0.2.4 with `statvfs64`, see the
    [follow-up review](review-v0.2.3-main.md).)
  - On every 32-bit target, including the `armv6l` and `armv7l` release
    binaries, the Rust `libc` crate uses a 32-bit `time_t` by default.
    Timestamps after January 2038 therefore come out wrong there, when
    set with SETSTAT or shown in `ls -l`. This is a limit of Rust's `libc` crate
    for all programs on these targets, not specific to ferrisftp; the
    crate's 64-bit-time option for musl is still unstable. (Since
    v0.2.5 such dates are refused with an error instead of being set
    wrong without one, and `ls -l` shows `?` for them.)

---

## Original review

## ferrisftp v0.2.2 — Post-Release Verification & Follow-Up Brief (`v0.2.2-review.md`)

> Prepared as a concise, verified handoff for Claude / Claude Code working directly in `isarrider/ferrisftp` after v0.2.1 (audit fixes) and v0.2.2 (performance work).

### 1. Live Verification Summary on `v0.2.2`

Re-audited all modified modules (`server.rs`, `extensions.rs`, `checkfile.rs`, `sys.rs`, `handles.rs`, `wire.rs`) and ran targeted live probes against the published `v0.2.2` `ferrisftp-x86_64` static binary:

- **All v0.2.0 audit findings verified FIXED live:**
  - **F-01** (FIFO `check-file-name`): immediate `STATUS 4 ("Not a regular file")`, zero hang.
  - **F-02** (`users-groups-by-id`): 60k UIDs returns `STATUS 4 ("Reply too large")`; exact boundary verified at `n = 32,765` (`262,133 B` reply OK) vs `n = 32,766` (`"Reply too large"`); 50k unique UIDs kept `VmRSS` flat at **1,000 → 1,096 KiB (+96 KiB)** vs `+2,148 KiB` in v0.2.0.
  - **F-03** (0-byte `O_WRONLY` `check-file-handle`): immediate `STATUS 3 ("Handle not open for reading")`.
  - **N-01** (`READDIR` + global reply cap): size-based batching with `pending` carry-over + `enforce_reply_limit()` backstop in `Server::process()`.
- **All v0.2.2 performance hot paths verified clean:**
  - `check-file-name` on a 66,313 B file with unaligned `block_size = 257` crossing the 64 KiB read-ahead boundary → **exact SHA-256 vector match**.
  - `copy-data` 1.5 MiB sliced offset (`src = 7 → dst = 5`) → **exact byte match**; `O_APPEND` destination properly appends; 0-byte `O_WRONLY` source and `O_RDONLY` destination both cleanly rejected with `EBADF`.
  - `READ len = 0` on `O_WRONLY` handle → properly rejected with `EBADF`.

**Verdict:** The 5 official static musl release binaries are rock-solid—no security regressions and no urgent release blockers. Below are **1 real 32-bit glibc portability regression** introduced by P-01, **1 low-severity logging/parity gap**, and **2 minor hygiene cleanups** worth rolling into the next maintenance release (v0.2.3).

---

### 2. Follow-Up Items

#### V2-01 [Medium — 32-bit glibc source builds only]: `libc::pread` / `libc::truncate` with `libc::off_t` caps files at 2 GiB on 32-bit glibc

- **Files:** `src/server.rs:495, 512` (`read_data`) and `src/server.rs:723, 726` (`setstat`)
- **Why this regressed in v0.2.2:**
  - In v0.2.1, `Server::read` called `FileExt::read_at()`, which uses `libc::pread64` (`off64_t`) inside Rust's `std`, supporting >2 GiB files on every Linux target.
  - In v0.2.2 (P-01), `read_data()` calls raw `libc::pread(..., offset)` after `libc::off_t::try_from(offset)`.
  - **Official static musl releases (`armv6l`, `armv7l`) are unaffected** because musl always defines `off_t` as 64-bit (`i64`).
  - **However**, anyone compiling from source (`cargo build --release`) on a **32-bit glibc OS** (e.g. 32-bit Raspberry Pi OS `armv7-unknown-linux-gnueabihf` or `i686-unknown-linux-gnu`) gets a 32-bit signed `libc::off_t` (`i32`, max `2 GiB − 1`). Downloading any file ≥ 2 GiB hits `libc::off_t::try_from(offset)` and returns `SSH_FX_EOF`, **silently truncating the download at 2 GiB**. Similarly, `setstat` `libc::truncate` fails with `"Size out of range"` at ≥ 2 GiB on 32-bit glibc.
- **Recommended Fix:**
  - Switch `read_data()` to `libc::pread64` with `libc::off64_t::try_from(offset)` (matching `std`'s own implementation) and `setstat()` to `libc::truncate64` with `libc::off64_t::try_from(size)`.
  - Note: `libc::pread64`, `libc::truncate64`, and `libc::off64_t` are exposed in `libc 0.2` on both Linux glibc and Linux musl—verify with `cargo check` across all 5 musl release targets plus `armv7-unknown-linux-gnueabihf`.

---

#### V2-02 [Low — Consistency & Audit Logging]: 0-byte `SSH_FXP_WRITE` on `O_RDONLY` returns `OK` + `copy-data` skips byte counters

- **Files:** `src/handles.rs`, `src/server.rs:418-426, 533-547`, `src/extensions.rs:337-387`
- **Observed Live on `v0.2.2`:**
  1. **0-byte `WRITE` on `O_RDONLY` handle (symmetric to F-03):**
     - Sending `SSH_FXP_WRITE` with `data = b""` on a file opened with `SSH_FXF_READ` only returned `SSH_FX_OK (code 0, "Success")`.
     - Root cause: `FileExt::write_all_at(&self, mut buf: &[u8], ...)` loops `while !buf.is_empty()`, so an empty write never invokes `pwrite(2)`.
  2. **`copy-data` audit log counters:**
     - `Handle::File` tracks `bytes_read` and `bytes_written` for the `close "..." bytes read X written Y` log line at `-l INFO`.
     - `Server::copy_data()` clones `src` and borrows `dst` without adding `copied = src_pos - read_offset` to `bytes_read` / `bytes_written`, so `sftp cp` of a 1 GiB file logs `bytes read 0 written 0` on close.
- **Recommended Fix:**
  1. Add `writable: bool` to `Handle::File` (set to `write` in `Server::open`, matching `O_WRONLY | O_RDWR` vs `O_RDONLY`) and reject `SSH_FXP_WRITE` with `SSH_FX_PERMISSION_DENIED` (or `EBADF` for OpenSSH parity) when `!writable`.
  2. In `Server::copy_data()`, compute `let copied = src_pos - read_offset;` right before returning `Ok(())`, increment `dst`'s `bytes_written += copied`, and look up `read_handle` to increment `src`'s `bytes_read += copied` (even when `copy_file_range` handled the copy).
- **Regression Tests:**
  - Open a file with `SSH_FXF_READ` only, send a 0-byte `SSH_FXP_WRITE`, and assert an error status.
  - Copy `N` bytes with `copy-data` and assert handle byte counters (or `close` log output) record `N` bytes read/written.

---

#### V2-03 [Minor Hygiene — Optional]: Two tiny cleanups noticed during review

1. **`README.md` pinned version example:** Still shows `--version v0.2.1` in the `install.sh` snippet—bump to `v0.2.2` (or `v0.2.3`).
2. **`src/server.rs:594` (`readdir` dots loop):** `add_entry(&mut out, &mut count, budget, encoded, pending)` discards its `bool` return value when emitting `"."` and `".."`. Unreachable with real `READDIR_BUDGET = 262_135`, but capturing `full = !add_entry(...)` (and guarding the second dot on `!full`) makes the invariant hold even for tiny synthetic test budgets.

---

### 3. Suggested Prompt for Claude

> Review `v0.2.2-review.md` against the current repository. Fix **V2-01** (switch `libc::pread` / `libc::truncate` to `libc::pread64` / `libc::truncate64` with `libc::off64_t` so 32-bit glibc source builds handle >2 GiB files without truncating), evaluate and implement **V2-02** (reject 0-byte `SSH_FXP_WRITE` on read-only handles and update `bytes_read` / `bytes_written` in `copy_data`), and apply the two tiny **V2-03** cleanups if you agree. Keep runtime dependencies strictly `libc` and `sha2`, add regression tests, verify `cargo test`, `cargo clippy`, and cross-target compilation checks across the musl targets.
