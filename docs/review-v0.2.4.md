# Review of v0.2.4

A review of the whole code of ferrisftp v0.2.4 (source, `install.sh`,
CI workflows and fuzz targets), done by Claude in December 2026, and what
was done about it. The four reviews before it were done with Google's
Gemini.

Every finding was reproduced on a release build before it was reported,
and every fix has a test that was checked against the behaviour it
fixes. None of the findings let a user get past their own permissions.

## Summary

| | Finding | Rating | Fixed in v0.2.5 |
|---|---|---|---|
| V5-01 | A copy within one file could still fill the disk | 🟡 Medium | [PR #37](https://github.com/isarrider/ferrisftp/pull/37) |
| V5-02 | Did not build with Rust 1.85, which `Cargo.toml` promises | 🟡 Medium, source builds only | [PR #38](https://github.com/isarrider/ferrisftp/pull/38) |
| V5-03 | Hashing and copying went on after the client had disconnected | 🟡 Medium | [PR #39](https://github.com/isarrider/ferrisftp/pull/39) |
| V5-04 | Wrong hash for files that report size 0, such as those in `/proc` | 🟢 Low | [PR #40](https://github.com/isarrider/ferrisftp/pull/40) |
| V5-05 | 32-bit: dates after 2038 were set wrong while reporting success | 🟢 Low | [PR #41](https://github.com/isarrider/ferrisftp/pull/41) |
| V5-06 | OpenSSH's `-c` option, needed as a login shell, was missing | 🟢 Low | [PR #42](https://github.com/isarrider/ferrisftp/pull/42) |
| V5-07 | Very large groups were shown as a number | 🟢 Low | [PR #43](https://github.com/isarrider/ferrisftp/pull/43) |
| V5-08 | The advertised handle limit ignored the system's limit | 🟢 Low | [PR #44](https://github.com/isarrider/ferrisftp/pull/44) |

## Findings and fixes

**V5-01: a gap in the V3-01 fix.** v0.2.4 allows a copy within one file
if both ranges are explicit and do not overlap. That was not enough: if
the source range reaches past the end of the file, the first bytes
written move that end, and the copy continues through the zeros in
between. A 4 KiB file copied with a 1 TiB range to offset 1 TiB filled a
64 MiB test disk completely. The source range now ends where the file
ended when the copy started.
Test: `same_file_copy_stops_at_the_original_end`.

**V5-02: Rust 1.85.** One `if let ... &&` chain (Rust 1.88) and, in a
test, `std::io::pipe` (1.87) had slipped in, because CI only used the
latest stable Rust. Debian 13 (Trixie), and so DietPi, ships 1.85. A CI
job now builds and tests with exactly that version. The release binaries
are still built with the latest stable Rust.

**V5-03: working for nobody.** The server notices a disconnect when it
reads or writes. Hashing or copying a large file does neither for a long
time, so cancelling the hash of a 4 TB file left the server reading the
disk to the end. Hashing now checks every 4 MiB and copying every 64 MiB
whether the reading end of stdout still exists. Only stdout counts: a
client that closes just its sending side still gets its replies.

| | v0.2.4 | v0.2.5 |
|---|---|---|
| Hashing a 1 TiB sparse file after a disconnect | still running after 10 s | stops, and logs it |
| Copying after a disconnect at about 800 MiB | went on to the 6 GiB limit set for the test | ended after 0.03 s, within one 64 MiB step |
| SHA-256 of 1 GiB, median of 7 | 1,504 MiB/s | 1,510 MiB/s |
| `cp` of 1 GiB, median of 7 | 2,907 MiB/s | 2,939 MiB/s |

Tests: `hashing_stops_when_the_client_disconnects`,
`closing_only_the_input_does_not_stop_hashing`,
`notices_when_the_peer_is_gone`, `can_be_cancelled`.

**V5-04: files without a size.** `/proc` files have content but report
size 0, and `check-file` returned the SHA-256 of an empty file for them.
They are now refused ("File does not report its size"). They are not
read to the end instead, because some have none, such as the kernel's
`trace_pipe`. Files that really are empty still have a hash.
Test: `check_file_refuses_files_of_unknown_size`.

**V5-05: 2038.** The [v0.2.2 review](review-v0.2.2.md) had documented
that 32-bit targets cannot hold later dates. It missed that SETSTAT and
`lsetstat` reported success while setting a wrong one: 1928 instead of
2065 with the `armv7l` binary. They now fail before changing anything.
The limit itself comes from Rust's `libc` crate and stays.
Test: `dates_after_2038_are_set_or_refused`, which tests the error on the
32-bit CI jobs and the correct date on the others.

**V5-06: login shell.** An SSH server starts a login shell as
`SHELL -c "command"`. ferrisftp now ignores the command and serves SFTP,
as OpenSSH's sftp-server does. This allows
[SFTP-only accounts](../README.md#sftp-only-accounts). Checked with a
real Dropbear: SFTP works, the command is not run.
Test: `as_a_login_shell_the_command_is_ignored`.

**V5-07: large groups.** A group entry holds the names of all members,
and the lookup buffer was a fixed 16 KiB, enough for about 1,500. It now
grows as needed, up to 16 MiB. Checked with a group of 2,000 members.
Test: `lookup_buffer_grows_until_the_entry_fits`.

**V5-08: handle limit.** `limits@openssh.com` always promised 512
handles. With `ulimit -n 64`, 61 could be opened, and hashing a file
failed after that. It now promises 56 there, and all of them work.
Test: `advertised_handles_respect_the_fd_limit`.

## Performance

The review also looked for speed-ups and found none worth making.
Behind a real Dropbear, on a 2-CPU x86_64 VM, ferrisftp used only about
6 to 17 % of the CPU time the server side spent on a 1 GiB transfer. The
rest is Dropbear, mostly encryption, so even an infinitely fast SFTP
server would change little.

| Idea | Result | Worth it |
|---|---|---|
| 1 MiB pipe buffers instead of 64 KiB | no measurable change over 5 runs | 🔴 no |
| Compiling for speed (`opt-level` 2 or 3) | no clear gain for listings, 38 to 45 KB larger | 🔴 no |
| Fewer allocations when listing folders | not tried. The static binary needs about 50 ms of CPU for 10,000 files, the glibc build about 20 ms | 🟡 maybe, saves milliseconds |
