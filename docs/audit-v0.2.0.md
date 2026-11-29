# Audit of v0.2.0

An external audit of ferrisftp v0.2.0, carried out with Google's Gemini in
November 2026, and what was done about it. The original report follows
unchanged below; its line numbers refer to v0.2.0.

## Summary

The audit covered a manual review of all modules, about 16,000 fuzzed
packets in 712 sessions and 35 targeted probes against the static
`ferrisftp-x86_64` release binary. It found **no crashes, panics,
memory-safety bugs or file descriptor leaks**, and three robustness
issues plus one defensive note. All four were reproduced on v0.2.0 and
are fixed in v0.2.1 ([PR #25](https://github.com/isarrider/ferrisftp/pull/25)).

| | Finding | Audit rating | Our rating | Status |
|---|---|---|---|---|
| F-01 | `check-file-name` hangs on a FIFO | Medium | 🟡 Low | ✅ fixed in v0.2.1 |
| F-02 | `users-groups-by-id`: unbounded name cache, reply past 256 KiB | Medium | 🟡 Low | ✅ fixed in v0.2.1 |
| F-03 | `check-file-handle` hashes an empty write-only file | Low | 🟢 Low | ✅ fixed in v0.2.1 |
| N-01 | READDIR batch size not checked against the packet limit | Informational | 🟡 Low | ✅ fixed in v0.2.1 |

### Why "Low"

ferrisftp runs as the logged-in user, one process per session. Each
issue only affects the session of the user who triggers it, and that
user can always disconnect; no privilege boundary is crossed and no other
user's session or data is affected. OpenSSH's own sftp-server behaves
the same way in the two closest cases: opening a FIFO with `OPEN` waits
for a writer, and the 60,000-id `users-groups-by-id` request also yields
a 480 KB reply.

They were still worth fixing: F-01 broke a promise in the README ("FIFOs
are refused"), F-02 and N-01 broke the 256 KiB reply limit that
`limits@openssh.com` advertises, and F-03 returned a hash where the draft
requires an error.

### Fixes

| | Fix | Commit | Regression test |
|---|---|---|---|
| F-01 | `check-file-name` opens with `O_NONBLOCK`, so a FIFO opens at once and is refused as "Not a regular file"; regular files ignore the flag | `87c387c` | `check_file_name_refuses_fifo_without_blocking` |
| F-02 | Name cache capped at 1,024 entries per kind (emptied when full); both name lists built against one byte budget, "Reply too large" once it runs out | `adb567c` | `users_groups_by_id_reply_stays_within_packet_limit`, `name_cache_is_bounded` |
| F-03 | File handles record whether they are readable; write-only handles get `PERMISSION_DENIED` before any hashing | `7002b7a` | `check_file_refuses_write_only_handle_on_empty_file` |
| N-01 | READDIR stops a batch before the next entry would pass the packet limit and carries that entry over; `process()` replaces any reply over `MAX_PACKET_LEN` with an error | `1818c3f` | `readdir_splits_batches_by_size_without_losing_entries`, `oversized_replies_are_replaced_by_an_error` |

Every regression test fails on v0.2.0 and passes on v0.2.1. The
reproducer script in section 4 of the report prints `OK` for all three
findings on v0.2.1 (on v0.2.0: `FAIL (HUNG)`, `FAIL (reply=480013B >
262144)`, `FAIL (type=201, code=-1)`).

### Where we differ from the report

- **N-01 is reachable.** The report assumes Linux's 255-byte file name
  limit, under which 100 entries stay around 60 KiB. FUSE file systems
  (sshfs, rclone mount and others) allow names of up to 1,024 bytes, so
  a listing could exceed 256 KiB. The fix therefore splits batches by
  size instead of only checking.
- **SFTP `OPEN` of a FIFO stays as it is.** The report asks whether
  `SSH_FXP_OPEN` should also guard FIFOs. It keeps OpenSSH's behaviour
  and waits for the other end, because reading from a FIFO that way can
  be intentional; only hashing, which never wants to wait, refuses them.

---

## Original report

## ferrisftp v0.2.0 — Deep Security Audit, Fuzzing Report & Patch Brief

> Prepared as a self-contained technical handoff for Claude / Claude Code working directly in `isarrider/ferrisftp`.

### 1. Executive Summary & Constraints

- **Target:** `isarrider/ferrisftp` v0.2.0 (`ferrisftp-x86_64` static musl release, `SHA256SUMS` verified)
- **Audit Scope:** Full manual source review of all 14 Rust modules (2,895 total lines) + black-box wire fuzzing (**712 sessions / 16,339 mutated packets**) + **35 adversarial protocol, security, overflow, and resource-leak probes** executed live over stdin/stdout.
- **Overall Assessment:** Very strong systems Rust hygiene. **0 crashes, 0 panics, 0 memory-safety bugs, 0 FD leaks.** Every `unsafe` block is minimal, reentrant, and well-commented.
- **Actionable Findings:** **3 concrete, reproducible issues** (2 Medium, 1 Low) + 1 minor defensive note.
- **Project Design Invariants to Preserve When Patching:**
  - Rust edition 2024 (MSRV 1.85), runtime dependencies strictly `libc` + `sha2` (add zero new crates).
  - Single-threaded, synchronous stdin/stdout loop, no async runtime.
  - Bounded memory & strictly capped `256 KiB` (`MAX_PACKET_LEN = 262_144`) framing.
  - Keep static musl binary size minimal (`opt-level = "z"`, `lto = true`, `panic = "abort"`).

---

### 2. Actionable Findings (Fix Specifications)

#### Finding F-01 [Medium]: `check-file-name` hangs indefinitely on POSIX FIFOs

- **Files:** `src/extensions.rs:206` (related: `src/server.rs:402`)
- **Observed Live Behavior:**
  - Sending `SSH_FXP_EXTENDED` `"check-file-name"` against a named pipe (`mkfifo`) with no writer hung the single-threaded `ferrisftp` session indefinitely (>1.5 s timeout until killed).
  - By contrast, `/dev/null` and a symlink pointing to `/dev/zero` were properly refused with `SSH_FX_FAILURE: "Not a regular file"`.
- **Root Cause:**
  - `src/extensions.rs:206` calls `File::open(path_from(path))` without `O_NONBLOCK`.
  - On Linux, `open(2)` on a FIFO without `O_NONBLOCK` blocks in the kernel until a writer opens the other end—so `checkfile::hash_file()` never reaches its `file.metadata()?.file_type().is_file()` check.
- **Recommended Fix:**
  - In `src/extensions.rs` (`b"check-file-name"` arm), open the file with `O_NONBLOCK | O_CLOEXEC` via `std::os::unix::fs::OpenOptionsExt::custom_flags`:
    ```rust
    use std::os::unix::fs::OpenOptionsExt;

    let open_res = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path_from(path));
    ```
  - Regular files ignore `O_NONBLOCK`, so subsequent `read_at()` calls work identically, while FIFOs open without blocking and are immediately rejected by `is_file()` with `"Not a regular file"`.
  - *(Note on `SSH_FXP_OPEN` in `src/server.rs:402`: OpenSSH's `sftp-server` also passes `O_NONBLOCK` or rejects non-blocking opens depending on mode; evaluate whether `SSH_FXP_OPEN` should keep POSIX parity with OpenSSH or also guard FIFOs.)*
- **Regression Tests to Add:**
  - Create a FIFO with `libc::mkfifo` in a temp dir, send `check-file-name` (`sha256`), and assert it returns `SSH_FX_FAILURE` (`"Not a regular file"`) promptly without blocking.
  - Verify `check-file-name` still hashes regular files and symlinks to regular files normally.

---

#### Finding F-02 [Medium]: `users-groups-by-id@openssh.com` unbounded `NameCache` growth & `>256 KiB` reply amplification

- **Files:** `src/sys.rs:118-137` (`NameCache`), `src/extensions.rs:191-200`, `src/extensions.rs:245-261` (`packed_names`)
- **Observed Live Behavior:**
  1. **Unbounded memory growth:** Sending 50 `users-groups-by-id@openssh.com` requests containing 50,000 synthetic nonexistent UIDs grew process `VmRSS` from **1,008 KiB → 3,156 KiB (+2,148 KiB)** in one session.
  2. **Outgoing frame exceeds `MAX_PACKET_LEN` (256 KiB):** Sending a single valid **240,050 B** request (60,000 × UID `0`) produced a **480,013 B** `SSH_FXP_EXTENDED_REPLY`—nearly **2× the `262,144 B` limit** advertised in `limits@openssh.com`. With 32-byte usernames, a single 256 KiB request amplifies to **~2.3 MiB**, breaking strict SFTP clients and violating the bounded-packet guarantee.
- **Root Cause:**
  1. `NameCache` caches every queried `u32` UID/GID—including `None` misses—in an uncapped `HashMap<u32, Option<String>>` for the entire session.
  2. `packed_names()` translates each 4-byte ID into `4 + name.len()` bytes with no upper bound on total encoded reply size.
- **Recommended Fix:**
  1. Cap `NameCache` in `src/sys.rs` (e.g., `const MAX_CACHE_ENTRIES: usize = 1024;` — when `len() >= MAX_CACHE_ENTRIES`, clear the map before inserting, or avoid caching `None` misses once full). That keeps per-session memory strictly bounded while still accelerating real `readdir` listings.
  2. Enforce `MAX_PACKET_LEN` in `src/extensions.rs` inside `users-groups-by-id@openssh.com` / `packed_names()`: track remaining reply budget (`MAX_PACKET_LEN - overhead`) and return `Err(Status::new(SSH_FX_FAILURE, "Reply too large"))` if exceeded before allocating unbounded memory or emitting an oversized frame.
- **Regression Tests to Add:**
  - Unit test on `NameCache`: look up 2,048 distinct UIDs and assert `users.len() <= MAX_CACHE_ENTRIES`.
  - Integration test: send `users-groups-by-id@openssh.com` with 60,000 × UID `0` and assert `SSH_FX_FAILURE` (and never a reply packet `> MAX_PACKET_LEN`).

---

#### Finding F-03 [Low]: `check-file-handle` returns empty SHA-256 on 0-byte write-only handles

- **Files:** `src/handles.rs`, `src/server.rs:408-416`, `src/extensions.rs:218-238, 352`
- **Observed Live Behavior:**
  - On a **non-empty** `O_WRONLY` handle, `read_at()` failed with `EBADF` and `ferrisftp` properly returned `SSH_FX_PERMISSION_DENIED: "Handle not open for reading"`.
  - On a **0-byte** `O_WRONLY` handle (e.g., `SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC` without `SSH_FXF_READ`), `checkfile::hash_file()` saw `remaining == 0`, skipped `read_at()`, and returned `SSH_FXP_EXTENDED_REPLY` with the empty-string SHA-256 digest instead of `SSH_FX_PERMISSION_DENIED`.
- **Root Cause:**
  - Handle readability is inferred lazily from `EBADF` during `read_at()` rather than checked explicitly from the open mode.
- **Recommended Fix:**
  - Store `readable: bool` on `Handle::File` (computed in `Server::open` as `read || !write`, matching the `O_RDONLY` / `O_RDWR` vs `O_WRONLY` logic at `src/server.rs:372-376`).
  - In `src/extensions.rs` (`b"check-file-handle" | b"check-file"`), if `!*readable`, immediately return `Err(Status::new(SSH_FX_PERMISSION_DENIED, "Handle not open for reading"))`.
- **Regression Tests to Add:**
  - Open a 0-byte file with `SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC`, call `check-file-handle` and legacy `check-file`, and assert `SSH_FX_PERMISSION_DENIED`.

---

#### Defensive Note N-01 [Informational]: `READDIR` batch size invariant

- **File:** `src/server.rs:516-544`
- **Observation:** `READDIR_BATCH` packs up to 100 entries without checking `w.len()` against `MAX_PACKET_LEN`. With standard 255-byte `NAME_MAX` filenames, 100 entries are ~61 KiB (well under 256 KiB), so this is not currently triggerable on standard Linux filesystems. Adding a guard while assembling entries (stopping the batch before `MAX_PACKET_LEN`) would make the 256 KiB outgoing frame invariant unconditional across all request handlers.

---

### 3. Complete Verification & Fuzzing Log (What Already Passed)

Every test below passed cleanly on `ferrisftp-x86_64` v0.2.0 and must remain green after patching:

1. **Multi-Strategy Wire Fuzzing (712 sessions / 16,339 mutated packets):**
   - 200 pure random byte streams (0–4,096 B)
   - 500 structured mutation sessions (valid `SSH_FXP_INIT` + 15–50 mutated frames across all SFTP v3 types, all 14 extension names, corrupted lengths, edge `u32`/`u64` values, NUL-embedded names)
   - 12 frame-length boundary probes (`0, 1, 2, 3, 4, 5, 262143, 262144, 262145, 0x100000, 0x7fffffff, 0xffffffff`)
   - **Result:** 0 crashes, 0 panics, 0 hangs.
2. **DoS & Integer-Overflow Probes:**
   - `ATTRS` `SSH_FILEXFER_ATTR_EXTENDED` with `count = 0xffffffff` → rejected cleanly with `SSH_FX_BAD_MESSAGE` (zero allocation thanks to `Reader::string()` bounds-checking before slicing).
   - `READ len = u32::MAX` → clamped safely to `261,120 B`; `READ`/`WRITE` `offset = u64::MAX` → clean error.
   - `check-file` `u64::MAX` offset/length, `u64::MAX - 10 + 100` wrap, `block_size = 255` (`"Block size must be 0 or at least 256"`), `block_size = u32::MAX`, 3 MiB file with 256 B blocks (`"Too many blocks for one reply"`).
   - `copy-data` overlapping self-copy (`"Overlapping copy"`) and `u64` `read_offset + read_len` wrap → clean `SSH_FX_FAILURE`.
3. **Read-Only (`-R`) & Policy (`-p`/`-P`/`-u`) Enforcement:**
   - `-R` refused `OPEN` with `READ|TRUNC`, `READ|CREAT`, `READ|APPEND`, `TRUNC`-only, `MKDIR`, `REMOVE`, and `fsync@openssh.com` with `SSH_FX_PERMISSION_DENIED` (code 3), leaving files intact, while still permitting `check-file-name` / `check-file-handle`.
   - `-P symlink,hardlink`, `-p realpath,stat`, and `-u 0077` (`0600` created file mode) all enforced accurately.
4. **Log Injection Resistance (`src/log.rs:144-162`):**
   - Filenames containing `\r`, `\n`, ANSI `\x1b[31m`, `"`, `\\`, and invalid UTF-8 bytes logged at `-e -l DEBUG3` were fully escaped (`\x0d`, `\x0a`, `\x1b`, `\"`, `\\\\`, `\xff`).
5. **Resource & Concurrency Stress:**
   - 16 MiB streaming write + server-side SHA-256 verification + 500 open/fstat/close cycles: **0 FD leaks** (`3 -> 3` open FDs), flat `VmRSS` (`2,284 -> 2,372 KiB`).
   - Exact open-handle cap verified at **512** (513th open handle refused cleanly).
6. **Protocol Conformance:**
   - Handshake v6→v3 downgrade + all 14 advertised extensions (`vendor-id`, `symlink-order@rjk.greenend.org.uk`, `check-file=sha256`, and all 11 OpenSSH extensions).
   - All 18 SFTP v3 requests, all 11 OpenSSH extensions, all 3 `check-file` variants, weak hash refusal (`md5`, `sha1`, `crc32`, `SHA256`, `sha-256`, `""` → `SSH_FX_OP_UNSUPPORTED: "Only sha256 is supported"`), non-UTF-8 POSIX paths, embedded NUL byte rejection, circular symlinks (`ELOOP`), and duplicate `SSH_FXP_INIT`.

---

### 4. Reproducer Script (Run Against `./target/release/ferrisftp`)

Save as `repro_audit.py` and run `python3 repro_audit.py ./target/release/ferrisftp` before and after fixing F-01, F-02, and F-03:

```python
#!/usr/bin/env python3
import os, select, shutil, struct, subprocess, sys, tempfile

BIN = sys.argv[1] if len(sys.argv) > 1 else "./target/release/ferrisftp"
p_u32 = lambda n: struct.pack(">I", n & 0xffffffff)
p_u64 = lambda n: struct.pack(">Q", n & 0xffffffffffffffff)
p_str = lambda b: p_u32(len(b.encode() if isinstance(b, str) else b)) + (b.encode() if isinstance(b, str) else b)

def send(p, pt, pl):
    b = bytes([pt]) + pl
    p.stdin.write(p_u32(len(b)) + b); p.stdin.flush()

def recv(p, timeout=1.5):
    r, _, _ = select.select([p.stdout], [], [], timeout)
    if not r: return "TIMEOUT", b""
    h = p.stdout.read(4)
    if len(h) < 4: return None, b""
    ln = struct.unpack(">I", h)[0]
    b = p.stdout.read(ln)
    return b[0], b[1:]

tmp = tempfile.mkdtemp(prefix="ferrisftp_repro_")
try:
    # F-01: FIFO hang in check-file-name
    fifo = os.path.join(tmp, "pipe.fifo"); os.mkfifo(fifo)
    p = subprocess.Popen([BIN, "-d", tmp], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    send(p, 1, p_u32(3)); recv(p)
    send(p, 200, p_u32(1) + p_str("check-file-name") + p_str(fifo) + p_str("sha256") + p_u64(0) + p_u64(0) + p_u32(0))
    t, b = recv(p, timeout=1.5)
    print("F-01 FIFO check-file-name:", "FAIL (HUNG)" if t == "TIMEOUT" else f"OK (type={t}, code={struct.unpack('>I', b[4:8])[0]})")
    p.kill(); p.wait()

    # F-02: users-groups-by-id >256 KiB reply amplification
    p = subprocess.Popen([BIN, "-d", tmp], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    send(p, 1, p_u32(3)); recv(p)
    send(p, 200, p_u32(1) + p_str("users-groups-by-id@openssh.com") + p_str(p_u32(0) * 60000) + p_str(b""))
    t, b = recv(p, timeout=2.0)
    print("F-02 60k UIDs reply:", f"FAIL (reply={len(b)+1}B > 262144)" if (t == 201 and len(b)+1 > 262144) else f"OK (type={t}, len={len(b)+1}B)")

    # F-03: 0-byte O_WRONLY check-file-handle
    wf = os.path.join(tmp, "wonly_empty.bin")
    send(p, 3, p_u32(2) + p_str(wf) + p_u32(0x02 | 0x08 | 0x10) + p_u32(0))
    _, hb = recv(p); h = hb[8:]
    send(p, 200, p_u32(3) + p_str("check-file-handle") + p_str(h) + p_str("sha256") + p_u64(0) + p_u64(0) + p_u32(0))
    t, b = recv(p)
    code = struct.unpack(">I", b[4:8])[0] if t == 101 else -1
    print("F-03 0-byte WRONLY check-file-handle:", "OK (PERMISSION_DENIED)" if (t == 101 and code == 3) else f"FAIL (type={t}, code={code})")
    p.stdin.close(); p.wait()
finally:
    shutil.rmtree(tmp, ignore_errors=True)
```

---

### 5. Suggested Prompt for Claude

> Review this audit report against the current repository. Implement minimal, idiomatic fixes for **F-01** (`O_NONBLOCK` on `check-file-name`), **F-02** (bounded `NameCache` + `MAX_PACKET_LEN` guard on `users-groups-by-id@openssh.com`), and **F-03** (track `readable` on `Handle::File` for `check-file-handle`/`check-file`), plus optional **N-01** (`READDIR` packet size guard). Keep runtime dependencies limited to `libc` and `sha2`, add unit/integration regression tests for each finding, run `cargo test` and `cargo clippy`, and verify all 3 checks pass with `repro_audit.py`.
