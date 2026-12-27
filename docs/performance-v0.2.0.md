# Performance review of v0.2.0

A performance brief for ferrisftp v0.2.0, prepared with Google's Gemini in
November 2026, and what was done about it. The original brief follows
unchanged below; its line numbers and baseline figures refer to v0.2.0.

## Summary

The brief proposed five optimisations. Four were implemented in v0.2.2,
each in its own commit and measured before and after on its own
([PR #26](https://github.com/isarrider/ferrisftp/pull/26),
[PR #27](https://github.com/isarrider/ferrisftp/pull/27)); one was
declined.

| | Proposal | Brief's rating | Our rating | Status | Measured (before → after) |
|---|---|---|---|---|---|
| P-01 | Read straight into the reply buffer | High | 🟢 worth it | ✅ v0.2.2 | Server CPU per 1 GiB download 118 → 95 ms; static release binary on CI: download 1,573 → 1,863 MiB/s, peak RSS 1,324 → 752 KiB |
| P-02 | Build `sha2` with `opt-level = 3` | High for SBCs | 🟢 worth it | ✅ v0.2.2 | SHA-256 with SHA-NI 454 → 1,221 MiB/s, portable code 132 → 256 MiB/s; +6.6 KB binary |
| P-03 | Read 64 KiB chunks when hashing blocks | High for block hashing | 🟢 worth it | ✅ v0.2.2 | 2 MB in 256-byte blocks: 7,815 → 33 `pread` calls, 352 → 708 MiB/s |
| P-04 | Allocation-free `ls -l` long names | Medium | 🔴 not worth it | ❌ declined | — |
| P-05 | `copy_file_range(2)` for `copy-data` | Medium | 🟡 small here, large on Btrfs/XFS | ✅ v0.2.2 | 1 GiB `cp` on ext4: 0.125 → 0.102 s, server CPU 100 → 77 ms |

Local figures are glibc builds on a 2-CPU x86_64 VM (Intel Xeon, 2.1 GHz,
with SHA-NI); CI figures are from the Xeon 6975P-C runner that also
measured v0.2.1. Methods and full tables:
[footprint.md, Performance work in v0.2.2](footprint.md#performance-work-in-v022)
and [Server-side copy](footprint.md#server-side-copy). How each version
compares on one machine: [footprint.md, Over time](footprint.md#over-time).

Behind an SSH server, encryption limits transfer speed long before the
SFTP server does, so none of this makes downloads through Dropbear
faster. What it does: less CPU spent in the SFTP server (which leaves
more for encryption on a small board), less memory per download, and
much faster server-side hashing and copying, which do not go through
the encryption at all.

### Where we differ from the brief

- **P-01: the musl gap was the copies.** The brief put the slower
  downloads of the static binary down to musl's `malloc` and `memcpy`
  in the three copies per read. Removing the copies closed the gap: on
  the CI runner the static binary now downloads as fast as the glibc
  build (1,863 against 1,882 MiB/s).
- **P-01: the write-buffer bypass hardly matters for OpenSSH.** The brief
  assumed OpenSSH's `sftp` reads 32 KiB at a time. OpenSSH 9.6 asks for
  261,120 bytes per read, the 255 KiB ferrisftp advertises in
  `limits@openssh.com` (checked with strace). Replies that size are
  larger than the 64 KiB write buffer, which already passes them
  straight through, so the bypass only saves a copy for clients that
  read in smaller pieces. It is kept because it is three lines and
  costs nothing.
- **P-02: more binary than expected, and a wrong answer on hardware.** The
  brief expected 2–4 KB more binary; it is 6.6 KB. It also suggested
  evaluating a hardware-accelerated `sha2` backend separately. We
  answered that `sha2` 0.10 already detects SHA-NI (x86_64) and the ARMv8
  SHA-2 instructions at run time. **Correction (December 2026): that was
  only true for x86_64.** On ARM it needed a feature we had not enabled,
  so the brief was right to ask. v0.2.6 fixes it with `sha2` 0.11, see
  [footprint.md](footprint.md#sha-256-on-arm-v026).
- **P-03: no `posix_fadvise`.** The optional readahead hint for cold SD
  cards was left out: the case cannot be measured here, and Linux
  already widens readahead for sequential reads. It can be revisited
  with a measurement on a board.
- **P-04: declined.** `ls -l` of 10,000 files already takes 0.06 to
  0.09 s, faster than Green End and level with OpenSSH, and behind SSH a
  listing is dominated by encryption and round trips. The change would
  rework the long-name formatting, which has to match OpenSSH's output
  exactly, for no gain a user could see.
- **P-05: two cases the brief missed.** `copy_file_range` refuses
  destinations opened for appending (`SSH_FXF_APPEND`), so those are
  copied by hand, which keeps the append semantics. And Linux 5.3 to
  5.11 report 0 bytes copied, without an error, for `/proc` and `/sys`
  files copied to another file system, which would silently produce an
  empty copy; a first call that copies nothing is therefore redone by
  hand. This matters for the vendor 5.10 kernels common on RK3588
  boards. The call is made as a raw system call, so it does not depend
  on the C library's version. Reflinks on overlayfs, which the brief
  mentions, only happen if the file system underneath supports them.

---

## Original report

## ferrisftp v0.2.0 — Performance Optimization Brief (`performance.md`)

> Prepared as a self-contained technical handoff for Claude / Claude Code working directly in `isarrider/ferrisftp`.

### 1. Context & Engineering Constraints

- **Target:** `isarrider/ferrisftp` v0.2.0 (Rust 2024, MSRV 1.85, static musl releases for `armv6l`, `armv7l`, `aarch64`, `x86_64`, `riscv64`)
- **Baseline Numbers (`docs/footprint.md`, v0.2.0, AMD EPYC 7763, `sftp -D`, 1 GiB median of 5):**
  - Download: **1,075 MiB/s (static musl)** vs **1,629 MiB/s (glibc)** vs 1,565 MiB/s (OpenSSH)
  - Upload: **2,008 MiB/s (static musl)** vs **1,933 MiB/s (glibc)** vs 1,602 MiB/s (OpenSSH)
  - `ls -l` 10,000 files: **0.13 s (static musl)** vs **0.11 s (glibc)** vs 0.14 s (OpenSSH)
  - Peak RSS (static musl): **276 KiB idle**, **544 KiB `ls -l` 10k**, **1,352 KiB 1 GiB download**, **864 KiB 1 GiB upload**
- **Constraints to Preserve:**
  - Keep runtime dependencies strictly `libc` + `sha2` (no new crates, no async runtime, remain single-threaded).
  - Preserve `MAX_PACKET_LEN = 262_144` and bounded memory per session (~60 KiB `RssAnon`).
  - Keep static musl binary size small and preserve compatibility with oldest CI QEMU CPUs (ARM1176, Cortex-A7, Cortex-A53, x86_64, RV64GC).
  - Measure before/after every change with `scripts/footprint.sh` (both glibc and static musl builds) and watch binary size delta.

---

### 2. Prioritized Performance Optimizations

#### P-01 [High Impact]: Zero-copy `SSH_FXP_READ` into a reusable reply buffer + `BufWriter` bypass

- **Files:** `src/server.rs:146-179, 453-475`, `src/wire.rs:70-129`
- **Bottleneck:** Every `SSH_FXP_READ` currently performs 3 user-space copies + 1 heap allocation/free on musl:
  1. `file.read_at(&mut self.read_buf, offset)` (kernel → `self.read_buf`)
  2. `Writer::with_capacity(SSH_FXP_DATA, 8 + n)` allocates a fresh `Vec<u8>` via musl `malloc` and copies `self.read_buf[..n]` into it
  3. `out.extend_from_slice(&reply)` copies the packet a second time into `run()`'s `reply` `Vec`, then drops/frees `Writer`'s `Vec`
  4. `output.write_all(&reply)` copies 32 KiB OpenSSH read chunks into the 64 KiB `BufWriter` and immediately flushes when `input.buffer().is_empty()`
- **Why it matters:** Directly addresses the musl `malloc`/`memcpy` overhead that accounts for the **1,075 vs 1,629 MiB/s** static-vs-glibc download gap, and removes `self.read_buf` altogether (cutting download Peak RSS by ~256 KiB).
- **Recommended Implementation:**
  1. Refactor `Writer` (or add a dedicated path for `SSH_FXP_READ`) so replies write directly into `run()`'s reusable `out: &mut Vec<u8>` without allocating a temporary `Vec<u8>` per packet.
  2. In `Server::read`, reserve the 13-byte `SSH_FXP_DATA` header (`[packet_len:4][SSH_FXP_DATA:1][id:4][data_len:4]`) directly at the start of `out`, resize `out` to `13 + len`, call `file.read_at(&mut out[13..13 + len], offset)`, truncate to `13 + n`, and patch `packet_len = (9 + n) as u32` and `data_len = n as u32` in place. Remove `Server::read_buf`.
  3. In `Server::run`, when `output.buffer().is_empty() && input.buffer().is_empty()`, write `reply` straight to `output.get_mut().write_all(&reply)` to avoid copying 32 KiB replies through `BufWriter` right before flushing.
- **Verification:** Re-run `scripts/footprint.sh` on the static musl build and check both Download MiB/s and Peak RSS (1 GiB download).

---

#### P-02 [High Impact for SBCs]: Un-throttle `sha2` from `opt-level = "z"` (+ evaluate hardware crypto)

- **File:** `Cargo.toml`
- **Bottleneck:** `[profile.release]` sets `opt-level = "z"` globally, which suppresses loop unrolling inside `sha2`'s 64-round SHA-256 compression function (often 2–3× slower software hashing). Unlike network transfers behind Dropbear, `check-file` runs locally and is **not** bottlenecked by SSH encryption.
- **Recommended Implementation:**
  1. Add a per-crate release profile override in `Cargo.toml`:
     ```toml
     [profile.release.package.sha2]
     opt-level = 3
     ```
     Expect only ~2–4 KB binary growth while substantially speeding up SHA-256 across all 5 architectures (including ARMv6, ARMv7, and RISC-V).
  2. Separately benchmark enabling `sha2`'s hardware-accelerated backend (e.g., `sha2` runtime `cpufeatures` / `asm` feature where available for `aarch64` ARMv8 Crypto Extensions and `x86_64` SHA-NI). **Guardrail:** verify the resulting static binaries still pass every oldest-CPU QEMU CI target (especially `ARM1176`, `Cortex-A7`, `Cortex-A53` without crypto, and `RV64GC`) via runtime detection + safe software fallback, and inspect binary size delta before deciding whether to keep it.
- **Verification:** Time `check-file-name` on a 256 MiB file before and after, and check `ls -l target/*/release/ferrisftp`.

---

#### P-03 [High Impact for Block Hashing]: Eliminate small-block `pread` syscall storm in `checkfile.rs`

- **File:** `src/checkfile.rs:85-114`
- **Bottleneck:** Lines 91–95 clamp `want` to `block - in_block` **before** calling `file.read_at()`:
  ```rust
  let mut want = (end - pos).min(buf.len() as u64);
  if block != 0 {
      want = want.min(block - in_block);
  }
  let n = match file.read_at(&mut buf[..want as usize], pos) { ... }
  ```
  When a client requests `block_size = 256` on a 2 MiB file, this issues **8,192 `pread64` syscalls** of 256 bytes instead of **32 syscalls** of 64 KiB.
- **Recommended Implementation:**
  1. Always read up to `(end - pos).min(buf.len() as u64)` bytes per `file.read_at()` call.
  2. Process `&buf[..n]` in an inner memory loop slicing `take = (block - in_block).min(slice.len() as u64)` bytes into `hasher.update()`.
  3. Replace `std::mem::take(&mut hasher).finalize()` with `hasher.finalize_reset()` (from `sha2::Digest`) to reuse hasher state cleanly between blocks.
  4. Optional: call `unsafe { libc::posix_fadvise(file.as_raw_fd(), start as libc::off_t, range as libc::off_t, libc::POSIX_FADV_SEQUENTIAL) }` once before the loop (ignoring errors) to double Linux kernel readahead on cold-cache SD cards.
- **Verification:** Benchmark `check-file-name` with `block_size = 256` on a 1.5 MiB file and verify all existing `checkfile` unit & integration tests still match exact SHA-256 vectors.

---

#### P-04 [Medium Impact]: Zero-allocation `longname` formatting & `readdir` batching

- **Files:** `src/longname.rs:14-94`, `src/server.rs:516-544`
- **Bottleneck:** Listing 10,000 files (`ls -l`) currently performs ~6 heap allocations + 1 `SystemTime::now()` call **per entry** (~60,000 small musl allocations):
  - `mode_string()` allocates a `String` (line 33)
  - `date_string()` calls `SystemTime::now()` on every entry (line 50) and allocates a `String` (line 70)
  - `names.user()` and `names.group()` clone `String`s via `str::to_owned` (lines 78, 81)
  - `format!(...)` allocates another `String` and converts to `Vec<u8>` (lines 82–93)
  - `server.rs:530` clones every `entry.file_name().as_bytes().to_vec()` into `batch`
- **Recommended Implementation:**
  1. Change `mode_string(mode: u32) -> [u8; 10]` (stack array, zero alloc).
  2. Compute `now: i64` once per `readdir` call and pass it into `write_date(buf: &mut Vec<u8>, mtime: i64, now: i64)` writing directly from the stack `[u8; 64]` `strftime` output.
  3. Format `longname` directly into a reusable scratch `Vec<u8>` (`write_longname(&mut scratch, name, meta, &mut self.names, now)`), borrowing `&str` from `NameCache` (or formatting numeric UID/GID without cloning).
  4. Write `SSH_FXP_NAME` entries directly into the reusable `out` buffer (patching the entry count at the end of the batch) instead of materializing an intermediate `Vec<(Vec<u8>, Metadata)>` of cloned filenames.
- **Verification:** Re-run the 10,000-file `ls -l` benchmark in `scripts/footprint.sh` on static musl (baseline: `0.13 s`, `544 KiB` peak RSS).

---

#### P-05 [Medium Impact for Server-Side Copies]: Use `copy_file_range(2)` in `copy-data`

- **File:** `src/extensions.rs:304-319`
- **Bottleneck:** `copy_data()` allocates a fresh `vec![0u8; 65536]` on every request and copies bytes kernel → userspace → kernel via `read_at` / `write_all_at`.
- **Recommended Implementation:**
  1. On Linux, attempt `libc::copy_file_range(src.as_raw_fd(), &mut off_in, dst.as_raw_fd(), &mut off_out, want, 0)` in a loop first.
  2. If it returns `EXDEV`, `ENOSYS`, `EOPNOTSUPP`, or `EINVAL`, fall back cleanly to the existing `read_at` / `write_all_at` loop (using a stack or reusable buffer rather than allocating per request).
  3. **Benefit:** Eliminates userspace copies on same-filesystem server-side copies and automatically enables **instant zero-copy reflinks** on Btrfs, XFS, and overlayfs (common on NAS / DietPi setups).
- **Verification:** Test `copy-data` (byte ranges, `length = 0` to EOF, overlapping self-copy refusal, and cross-filesystem fallback) via `cargo test`.

---

### 3. Suggested Prompt for Claude

> Review `performance.md` against the current repository. Implement these optimizations incrementally—starting with **P-01** (zero-copy `SSH_FXP_READ` + `BufWriter` bypass), **P-02** (`sha2` `opt-level = 3` override), **P-03** (64 KiB read chunking + `finalize_reset()` in `checkfile.rs`), **P-04** (zero-alloc `longname` / `readdir`), and **P-05** (`copy_file_range(2)` with fallback in `copy-data`). Preserve zero new runtime dependencies, bounded 256 KiB packets, and all 70+ tests. After implementing, run `cargo test`, `cargo clippy`, and `scripts/footprint.sh` (comparing static musl vs baseline binary size, RSS, download/upload MiB/s, 10k `ls -l`, and `check-file` speed) and summarize the measured delta.
