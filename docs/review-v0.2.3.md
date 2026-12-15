# Review of v0.2.3

A third review of ferrisftp, of v0.2.3, carried out with Google's Gemini
in December 2026, and what was done about it. Gemini delivered it as
JSON; the original follows unchanged at the end. Its line numbers refer
to v0.2.3.

## Summary

The review confirmed all earlier findings fixed, live against the
published v0.2.3 binary: the four from the [v0.2.0 audit](audit-v0.2.0.md)
and the three from the [v0.2.2 review](review-v0.2.2.md). It fuzzed 300
more sessions (8,120 packets; 1,012 sessions and 24,459 packets across
all reviews) with no crashes, panics, hangs or descriptor leaks. It
raised five new points. All were reproduced and are fixed in v0.2.4
([PR #34](https://github.com/isarrider/ferrisftp/pull/34)), each with a
test that fails without its fix.

| | Finding | Review's rating | Our rating | Status |
|---|---|---|---|---|
| V3-01 | `copy-data` from a device "until end of file" never ends; a copy into its own source through a second handle grows the file until the disk is full | Medium | 🟡 Medium: needs a logged-in user, but a full disk affects everyone, and the spinning process outlives the session | ✅ fixed in v0.2.4 |
| V3-02 | `install.sh --uninstall` leaves `sftp-server.orig` behind on systems without `dpkg-divert` | Low | 🟡 Low, but leaves Dropbear without SFTP | ✅ fixed in v0.2.4 |
| V3-02 | `diverted_to()` matches the path as a regular expression | (part of V3-02) | 🟢 cosmetic: at worst a missing message | ✅ fixed in v0.2.4 |
| V3-03 | `date_string` overflows for mtimes near `i64::MAX` | Hygiene | 🟢 debug builds only; no common file system stores such times | ✅ fixed in v0.2.4 |
| V3-03 | `~` expanded before `%` escapes in the start directory | Hygiene | 🟢 only for home directories containing `%` | ✅ fixed in v0.2.4 |

### Fixes

| | Fix | Test |
|---|---|---|
| V3-01 | The source must be a regular file ("Not a regular file"). A copy within one file is recognised by device and inode, not by handle, and allowed only between explicit, non-overlapping ranges and never into an append handle ("Overlapping copy") | `refuses_devices_as_source`, `refuses_copies_that_feed_themselves`, in their own test binary with a 64 MiB file size limit and a 10 s timeout per copy: without the fix they fail with "File too large" and a timeout instead of filling the disk or hanging CI |
| V3-02 | `--uninstall` moves `sftp-server.orig` back unless something else has taken its place; `grep -Fxv` | A new CI job runs the install test on Alpine, which has no `dpkg-divert`; reproduced locally before and after |
| V3-03 | `saturating_add` | `extreme_dates_do_not_panic` |
| V3-03 | `%` escapes first, `~` last, as OpenSSH does | `start_dir_home_containing_percent` |

### Where we differ from the review

- **V3-01: no "copy up to the size at the start" cap.** The review
  suggests limiting a copy "until end of file" to the source's size
  when the copy starts. Files in `/proc` and `/sys` are regular files
  that report size 0, so that would silently copy nothing from them,
  a case v0.2.2 handles on purpose. The two other checks already make
  every copy end: a regular file has an end, and no copy can write into
  what it still has to read.
- **V3-01: one-file copies stay possible.** OpenSSH refuses every copy
  within one file. ferrisftp keeps allowing explicit ranges that cannot
  overlap, as it did for one handle before, now by file and safely.
- **V3-01: OpenSSH has the same device loop.** The review presents the
  regular-file check as matching OpenSSH. OpenSSH's current
  `process_extended_copy_data` does compare device and inode, but it
  has no regular-file check: its loop
  `while (read_len > 0 || copy_until_eof)` spins on `/dev/zero` as
  ferrisftp did.
- **V3-01: an explicit length is no bound either.** A copy from
  `/dev/zero` with a length near 2^64 would take practically forever
  too, which is why devices are refused as a source whatever the
  length, and not only for "until end of file". A device stays allowed
  as the destination (e.g. `/dev/null`), since a regular source bounds
  the copy.
- **V3-03: the expansion order now matches OpenSSH**
  (`tilde_expand_filename(percent_expand(...))`). One side effect: `~%u`
  now expands to the user's own home, as it does in OpenSSH, where it
  used to fail.

---

## Original review

```json
{
  "target": {
    "repository": "https://github.com/isarrider/ferrisftp",
    "latestVersionReviewed": "0.2.3",
    "binaryTested": "ferrisftp-x86_64 v0.2.3 (static musl release, SHA256SUMS verified)",
    "sourceAuditedLines": 3619,
    "serverCodeLoc": 2251,
    "sourceModules": 14,
    "unitAndIntegrationTests": 83,
    "reviewDate": "2026-12-15"
  },
  "summary": {
    "cumulativeFuzzSessions": 1012,
    "cumulativeMutatedPackets": 24459,
    "crashes": 0,
    "panics": 0,
    "fdLeaks": 0,
    "v020FindingsResolved": 4,
    "v022FindingsResolved": 3,
    "v023FindingsOpen": {
      "medium": 1,
      "low": 1,
      "minorNotes": 1
    }
  },
  "v023Findings": [
    {
      "id": "V3-01",
      "severity": "Medium",
      "status": "Open in v0.2.3",
      "title": "copy-data allows infinite orphan CPU spin (/dev/zero -> /dev/null) and two-handle same-file disk-fill loop",
      "files": [
        "src/extensions.rs:314-370"
      ],
      "observed": "Verified live against ferrisftp-x86_64 v0.2.3: (1) Opening /dev/zero (O_RDONLY) and /dev/null (O_WRONLY) and sending one copy-data request with read_len = 0 locks the server in an unbounded 0..u64::MAX copy loop that stays alive spinning at 100% CPU even after the SSH client disconnects (stdin/stdout closed). (2) Opening the same 4 KiB regular file under two separate handles (O_RDONLY + O_APPEND, or O_RDONLY + O_WRONLY at write_offset = 4096) and calling copy-data(..., read_len = 0) bypassed the read_handle == write_handle check and grew the 4 KiB file to 52.5 MiB (O_APPEND) / 28.1 MiB (offset 4096) in 0.25 s, looping until ENOSPC.",
      "rootCause": "Server::copy_data() sets read_end = u64::MAX when read_len == 0 without checking src.metadata().file_type().is_file() (allowing infinite character devices like /dev/zero), and checks overlap using handle-ID equality (read_handle == write_handle) rather than underlying inode identity (st_dev, st_ino).",
      "recommendedFix": "Call src.metadata()? and dst.metadata()? before copying (matching OpenSSH sftp-server process_extended_copy_data): (1) require src_meta.file_type().is_file() (and optionally dst_meta.file_type().is_file() or regular file; refusing non-regular sources with SSH_FX_FAILURE \"Not a regular file\"); (2) check same-inode overlap via (src_meta.dev(), src_meta.ino()) == (dst_meta.dev(), dst_meta.ino())—and if destination is O_APPEND on the same inode with read_len == 0, either refuse as overlapping or snapshot read_end = src_meta.len() so the loop always terminates at the initial EOF.",
      "regressionTests": [
        "Open /dev/zero and /dev/null, send copy-data with read_len = 0, and assert an immediate SSH_FX_FAILURE without hanging.",
        "Open the same regular file under two separate handles (O_RDONLY + O_APPEND, and O_RDONLY + O_WRONLY at offset 4096), send copy-data with read_len = 0, and assert SSH_FX_FAILURE (\"Overlapping copy\") or bounded single-pass termination."
      ]
    },
    {
      "id": "V3-02",
      "severity": "Low",
      "status": "Open in v0.2.3",
      "title": "scripts/install.sh --uninstall does not restore $path.orig on non-Debian distros without dpkg-divert",
      "files": [
        "scripts/install.sh:55-79,137-140"
      ],
      "observed": "On Linux systems without dpkg-divert (e.g. Alpine, Arch, OpenWrt, Buildroot), install.sh backs up an existing sftp-server via mv \"$path\" \"$path.orig\" (line 138). Running --uninstall removes the symlink $path and /usr/local/bin/ferrisftp, but only checks dpkg-divert for restoration—leaving $path.orig stranded and Dropbear without an SFTP server.",
      "rootCause": "uninstall() handles dpkg-divert rollback (lines 65-73) but has no matching rollback branch for the \"$path.orig\" fallback created at line 138.",
      "recommendedFix": "In uninstall(), after removing the symlink $path, if [ ! -e \"$path\" ] && [ ! -L \"$path\" ] && { [ -e \"$path.orig\" ] || [ -L \"$path.orig\" ]; }, move \"$path.orig\" back to \"$path\". Also replace `grep -v \"^$1\\$\"` in diverted_to() (line 56) with `grep -Fxv \"$1\"` so literal dots in paths are not regex wildcards.",
      "regressionTests": [
        "Extend scripts/test-install.sh (or a unit check) simulating a system without dpkg-divert to confirm install -> --uninstall restores the original binary from $path.orig."
      ]
    },
    {
      "id": "V3-03",
      "severity": "Hygiene",
      "status": "Open in v0.2.3",
      "title": "Unchecked i64 addition in longname::date_string & tilde-before-percent order in cli::expand_start_dir",
      "files": [
        "src/longname.rs:54",
        "src/cli.rs:149-158"
      ],
      "observed": "(1) src/longname.rs:54 computes `mtime + SIX_MONTHS > now` with unchecked i64 addition; an extreme filesystem mtime near i64::MAX would overflow/panic in debug builds. (2) src/cli.rs:149 expands `~` before scanning `%` escapes, so a user home directory containing a literal `%` would trigger an \"unknown escape\" error.",
      "rootCause": "Minor arithmetic and expansion-ordering edge cases.",
      "recommendedFix": "Use `mtime.saturating_add(SIX_MONTHS) > now` in src/longname.rs:54. In cli::expand_start_dir, expand `%` escapes in the template before (or separately from) `~` expansion so literal `%` inside a passwd home directory is never re-parsed.",
      "regressionTests": [
        "Unit test date_string(i64::MAX) and date_string(i64::MIN) without panicking."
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
      "observed": "Fixed in v0.2.3 (commits 8a27fcd, 007ebd1, 822425c, 2d25ec7) and verified live on v0.2.3: 5 GiB sparse READ and >4 GiB SETSTAT succeed; CI now runs the full 83-test suite on i686-unknown-linux-gnu (which also caught open -> open64!).",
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
        "src/extensions.rs:357-366"
      ],
      "observed": "Fixed in v0.2.3 (commits 450c12f, 94f43f1) and verified live on v0.2.3: 0-byte WRITE on O_RDONLY fails with EBADF (\"Bad file descriptor\"), matching OpenSSH without adding handle state; copy-data logs exact bytes read/written on close.",
      "rootCause": "write_all_at skipped empty writes; copy_data did not increment handle byte counters.",
      "recommendedFix": "Empty writes call file.write_at(data, offset)?; copy_data adds copied bytes (even on partial error) to both handles.",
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
      "observed": "Fixed in v0.2.3 (commits a5b57de, 815f4bf) with regression test readdir_with_a_tiny_budget_keeps_the_dot_entries.",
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
      "observed": "Verified fixed on v0.2.2 and v0.2.3 (including symlink -> FIFO): immediate STATUS 4 (\"Not a regular file\").",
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
      "observed": "Verified fixed on v0.2.2 and v0.2.3: 60k UIDs returns \"Reply too large\"; NameCache capped at 1,024 entries.",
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
      "observed": "Verified fixed on v0.2.2 and v0.2.3: immediate STATUS 3 (\"Handle not open for reading\").",
      "rootCause": "Lazy EBADF check skipped on 0-byte range.",
      "recommendedFix": "Explicit readable: bool on Handle::File.",
      "regressionTests": [
        "check_file_refuses_write_only_handle_on_empty_file"
      ]
    }
  ]
}
```
