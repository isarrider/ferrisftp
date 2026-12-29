# Footprint

Size and resource use of ferrisftp [v0.2.6](https://github.com/isarrider/ferrisftp/releases/tag/v0.2.6), compared with Green End SFTP
Server (Ubuntu's `gesftpserver` 2) and OpenSSH's `sftp-server` 9.6p1.

## Test setup

- All four servers measured in the same CI run (the "Footprint" step of
  the x86_64 job in `.github/workflows/release.yml`), on a GitHub Actions
  runner: Ubuntu 24.04, x86_64, Intel Xeon 6975P-C, 4 CPUs. Files are in
  the page cache. That run was of the v0.2.2 code before the
  [server-side copy](#server-side-copy) change, which none of the
  measured operations use. v0.2.3 to v0.2.6 do not change them measurably
  (they bring fixes from the [reviews](review-v0.2.4.md), for 32-bit
  builds and special cases, and [faster hashing on ARM](#sha-256-on-arm-v026)), so the tables are of v0.2.2; the binary
  sizes and code size are those of v0.2.6.
- GitHub assigns different runner hardware from run to run, so absolute
  speeds are only comparable within one table. Earlier versions were
  measured on an AMD EPYC 7763 runner, which explains most of the
  difference to the figures published with v0.2.0.
- The OpenSSH `sftp` client starts each server directly (`sftp -D`), so
  there is no SSH connection and no encryption. That isolates the server
  itself; in real use the SSH server's encryption is the bottleneck long
  before any of these servers is (see [Throughput](#throughput)).
- "ferrisftp release" is the static musl binary published in releases;
  "ferrisftp from source" is a plain `cargo build --release` (glibc,
  dynamically linked).

Every number can be reproduced with
[`scripts/footprint.sh`](../scripts/footprint.sh), which takes any number
of server binaries:

```sh
cargo build --release
scripts/footprint.sh target/release/ferrisftp /usr/libexec/gesftpserver /usr/lib/openssh/sftp-server
```

To compare versions of ferrisftp (or any servers) with each other on a
machine whose speed drifts, use
[`scripts/compare_versions.py`](../scripts/compare_versions.py), which
interleaves them (see [Over time](#over-time)).

## Code size

| | Lines of code |
|---|---|
| ferrisftp server (no comments, blanks or tests) | 2,407 |
| Unit tests inside `src/` | 846 |
| Integration tests (`tests/`) | 1,754 |
| Fuzz targets (`fuzz/`) | 49 |

101 tests in total, plus two fuzz targets. Runtime dependencies are the
`libc` crate and RustCrypto's `sha2` (for server-side hashing).

| Version | Server code | Tests | Change |
|---|---|---|---|
| v0.1.0 | 1,873 | 63 | first release |
| v0.2.0 | 2,047 | 70 | server-side hashing (`check-file`) |
| v0.2.1 | 2,125 | 76 | robustness fixes from the [audit](audit-v0.2.0.md) |
| v0.2.2 | 2,230 | 79 | faster SHA-256, reads and server-side copy ([below](#performance-work-in-v022)) |
| v0.2.3 | 2,251 | 83 | fixes from the [v0.2.2 review](review-v0.2.2.md): large files on 32-bit glibc, empty WRITE, copy-data counters |
| v0.2.4 | 2,276 | 91 | fixes from the [v0.2.3 review](review-v0.2.3.md) and its [follow-up](review-v0.2.3-main.md): copy-data limits, check-file past 4 GiB on 32-bit, `~//` paths, install.sh |
| v0.2.5 | 2,407 | 101 | fixes from the [v0.2.4 review](review-v0.2.4.md): same-file copies, stopping when the client is gone, Rust 1.85, `-c` option, `/proc` files, dates after 2038, large groups, handle limit |
| v0.2.6 | 2,407 | 101 | SHA-256 with the CPU's instructions on 64-bit ARM ([below](#sha-256-on-arm-v026)); `measure-board.sh` for measuring a real board |

For comparison, Green End's repository has about 8,000 lines of C,
though that also includes its own SFTP client used for testing.

Largest modules: `server.rs` (723 lines, all v3 requests),
`extensions.rs` (553, the OpenSSH extensions and `check-file`), `cli.rs`
(157) and `log.rs` (130).

## Binary size

The release binaries are statically linked against musl. Sizes of the
[v0.2.6](https://github.com/isarrider/ferrisftp/releases/tag/v0.2.6) release binaries, and the change from v0.2.5
(`sha2` 0.11, about 1 KB more on ARM) and from v0.1.0:

| Release binary | Size | vs. v0.2.5 | vs. v0.1.0 |
|---|---|---|---|
| `ferrisftp-armv6l` | 465 KB (465,136 bytes) | +1,048 bytes | +19 KB |
| `ferrisftp-armv7l` | 426 KB (425,972 bytes) | +680 bytes | +18 KB |
| `ferrisftp-aarch64` | 457 KB (457,352 bytes) | +952 bytes | +16 KB |
| `ferrisftp-x86_64` | 521 KB (520,936 bytes) | ±0 | +25 KB |
| `ferrisftp-riscv64` | 446 KB (446,384 bytes) | −176 bytes | +20 KB |

On x86_64, compared with the dynamically linked servers:

| | Size | Links against |
|---|---|---|
| ferrisftp v0.2.6 release (static) | 521 KB | nothing |
| ferrisftp v0.2.6 from source (glibc) | 405 KB | libc, libgcc_s |
| Green End | **<ins>84 KB</ins>** | libc |
| OpenSSH sftp-server | 88 KB | libc |

The smallest is in bold and underlined.

The static binary includes its C library (musl) and Rust's standard
library. The C servers use the system's shared C library instead.

## Memory

Two different measures matter:

- **Memory per extra session** is what each additional SFTP client
  really costs: the anonymous memory of an idle session (heap, stack,
  written data), read from `RssAnon` in `/proc/PID/status`. Code and
  shared libraries are not included, because all sessions share them.
- **RSS** (resident set size) is all memory a process has in physical
  RAM, the RES column in `top`/`htop`. It includes shared memory: a
  dynamically linked server counts the system's C library, of which one
  copy in RAM serves every program. Peak RSS is the highest value during
  the session, measured with GNU `time`.

| | ferrisftp v0.2.2 release (static) | ferrisftp v0.2.2 from source (glibc) | Green End | OpenSSH |
|---|---|---|---|---|
| Memory per extra session | **<ins>60 KiB</ins>** | 168 KiB | 120 KiB | 128 KiB |
| Peak RSS, idle | **<ins>496 KiB</ins>** | 2,584 KiB | 2,300 KiB | 2,088 KiB |
| Peak RSS, `ls -l` of 10,000 files | **<ins>416 KiB</ins>** | 2,444 KiB | 2,432 KiB | 2,088 KiB |
| Peak RSS, 1 GiB download | **<ins>752 KiB</ins>** | 2,704 KiB | 2,560 KiB | 2,868 KiB |
| Peak RSS, 1 GiB upload | **<ins>876 KiB</ins>** | 2,756 KiB | 4,200 KiB | 2,680 KiB |

The best value in each row is in bold and underlined.

The static binary's RSS is far lower because it maps only the parts of
musl it uses, rather than all of glibc. Its per-session cost is also the
lowest: a hundred simultaneous sessions take about 6 MiB.

Memory stays flat with transfer size: requests are handled one at a
time, packets are capped at 256 KiB, and there are no unbounded queues.

## Throughput

1 GiB file, median of 5 runs:

| | Download | Upload |
|---|---|---|
| ferrisftp v0.2.2 release (static) | 1,863 MiB/s | **<ins>2,944 MiB/s</ins>** |
| ferrisftp v0.2.2 from source (glibc) | 1,882 MiB/s | 2,919 MiB/s |
| Green End | 1,394 MiB/s | 2,188 MiB/s |
| OpenSSH | **<ins>2,466 MiB/s</ins>** | 2,271 MiB/s |

The best value in each column is in bold and underlined.

`ls -l` of a 10,000-entry directory took 0.09 s with the static
ferrisftp, 0.06 s built from source, 0.15 s with Green End and 0.07 s
with OpenSSH.

Up to v0.2.1 the static binary's downloads were clearly slower than the
glibc build's (1,573 against 1,866 MiB/s on this runner type): every
read was copied three times, and musl's `memcpy` is simpler than
glibc's. v0.2.2 copies it once, and the two are level.

Server-side SHA-256 (`check-file`, which only ferrisftp offers) ran at
1,498 MiB/s for the whole 1 GiB file with the static binary and 1,331
MiB/s for 30 MiB in 4 KiB blocks; the glibc build at 1,506 and 1,385
MiB/s.

Little of this is visible in practice, because the SSH server's
encryption is the limit. Each server installed as Dropbear's `sftp`
subsystem, on a 2-core x86_64 VM (Intel Xeon, 2.1 GHz), cipher
chacha20-poly1305, 256 MiB file, median of 3:

| Behind Dropbear 2022.83 | Download | Upload |
|---|---|---|
| ferrisftp v0.1.0 (glibc) | 162 MiB/s | 110 MiB/s |
| Green End | 158 MiB/s | **<ins>117 MiB/s</ins>** |
| OpenSSH | **<ins>173 MiB/s</ins>** | 111 MiB/s |

The differences are within measurement noise. For a single-board
computer, see [below](#on-a-real-board-rock-5c).

## On a real board (Rock 5C)

Measured in December 2026 with
[`scripts/measure-board.sh`](../scripts/measure-board.sh) on a Radxa
ROCK 5C: 4 cores at up to 1.8 GHz and 2 at 2.4 GHz, Debian 13 (Trixie),
kernel 7.3.8, Dropbear 2025.89, the static ferrisftp v0.2.5. 328 MiB
file in RAM, median of 3. The client, OpenSSH 10.0, ran on the same
board, so this shows what the board can do without a network in between.

CPU time per GiB, with the receive window of 65,536 bytes that Debian
and DietPi set:

| Cipher | Direction | Speed | Dropbear | ferrisftp | ferrisftp's share |
|---|---|---|---|---|---|
| ChaCha20-Poly1305 | download | **<ins>141 MiB/s</ins>** | 6.46 s | 2.56 s | 28 % |
| ChaCha20-Poly1305 | upload | **<ins>113 MiB/s</ins>** | 6.87 s | 4.87 s | 41 % |
| AES-128-CTR | download | 59 MiB/s | 16.89 s | 1.25 s | 7 % |
| AES-128-CTR | upload | 55 MiB/s | 17.01 s | 3.81 s | 18 % |
| AES-256-CTR | download | 53 MiB/s | 18.95 s | 0.94 s | 5 % |
| AES-256-CTR | upload | 50 MiB/s | 18.92 s | 4.84 s | 20 % |

ferrisftp's CPU time varies between rows although its work is the same:
the scheduler moves it between fast and slow cores and changes their
clock. Nearly all of it is the kernel moving data between the pipe and
the file: on an x86_64 VM, a 1 GiB upload took 0.44 s of CPU time in the
kernel and about 0.02 s in ferrisftp's own code, so there is nothing
left to gain there.

Uploads with ChaCha20-Poly1305, by Dropbear's receive window:

| Receive window | Speed | Dropbear | ferrisftp |
|---|---|---|---|
| 24,576 (Dropbear's own default) | 12 MiB/s | 40.68 s | 7.34 s |
| 65,536 (Debian, DietPi) | 108 MiB/s | 7.18 s | 4.56 s |
| 262,144 | **<ins>165 MiB/s</ins>** | 5.96 s | 3.72 s |
| 1,048,576 | **<ins>165 MiB/s</ins>** | 5.96 s | 3.65 s |
| 24,576, Dropbear on the fast cores | 12 MiB/s | 33.28 s | 4.50 s |
| 1,048,576, Dropbear on the fast cores | 134 MiB/s | 6.06 s | 1.16 s |

A small window holds uploads back, whichever cores Dropbear runs on. See
[Faster transfers with Dropbear](../README.md#faster-transfers-with-dropbear)
for how to change it.

Peak RSS of ferrisftp was 796 KiB, its own memory 372 KiB. Server-side
SHA-256 ran at 195 MiB/s, which showed that the CPU's SHA instructions
were not used; [v0.2.6 fixes that](#sha-256-on-arm-v026).

The same measurement with v0.2.6, on the same board and settings:

| | v0.2.5 | v0.2.6 |
|---|---|---|
| Server-side SHA-256 | 195 MiB/s | **<ins>815 MiB/s</ins>** |
| ChaCha20-Poly1305 download | 141 MiB/s | 139 MiB/s |
| ChaCha20-Poly1305 upload, window 65,536 | 108 and 113 MiB/s | 109 and 115 MiB/s |
| ChaCha20-Poly1305 upload, window 1,048,576 | 165 MiB/s | 166 MiB/s |
| Peak RSS | 796 KiB | 796 KiB |

Hashing is 4.2 times as fast. Transfers do not use SHA-256 in ferrisftp,
so they are the same within the spread between runs, and the larger
receive window helps as much as before.

### Receive window and latency

On the board itself there is no latency. To see its effect, transfers on
an x86_64 VM went through a small proxy that delays every byte by half
the round-trip time in each direction. Dropbear 2025.89, OpenSSH client,
100 MB per transfer (30 MB for the slowest ones), connection setup
subtracted, median of 3. ferrisftp v0.2.6 and OpenSSH's `sftp-server`
took turns, in MiB/s.

Uploads, ferrisftp / OpenSSH, by Dropbear's receive window:

| Round trip | 65,536 (Debian, DietPi) | 262,144 | 1,048,576 | 2,097,152 |
|---|---|---|---|---|
| none | 171 / 173 | 191 / 208 | 192 / 199 | 196 / 194 |
| 1 ms | 32 / 33 | 104 / 109 | 193 / 199 | 201 / 192 |
| 5 ms | 10 / 11 | 31 / 32 | 114 / 116 | **<ins>190 / 195</ins>** |
| 20 ms | 3 / 3 | 9 / 9 | 33 / 33 | **<ins>64 / 64</ins>** |

Downloads, where the client's window counts and not Dropbear's:

| Round trip | ferrisftp | OpenSSH |
|---|---|---|
| none | 171 | 177 |
| 1 ms | 179 | 158 |
| 5 ms | 160 | 146 |
| 20 ms | 84 | 83 |

The SFTP server makes no clear difference: at 20 ms both are the same,
and the larger differences go both ways and are mostly within the spread
between runs. The window is what limits uploads. 2 MiB is also the
default window of OpenSSH's server.

A larger window costs memory only once it is used. Own memory of
Dropbear's session process after an upload of 286 MiB (Dropbear 2025.89,
x86_64): 332 KiB with 65,536, 1,320 KiB with 1,048,576 and 2,320 KiB with
2,097,152.

The largest window Dropbear accepts is 1 MiB up to version 2020.81
(Debian 11) and 10 MiB in 2022.83 (Debian 12) and newer. With a larger
value, 2020.81 exits with `Bad recv window` instead of starting, while
newer versions use their maximum.

## Performance work in v0.2.2

Three changes from a [performance review](performance-v0.2.0.md) (a fourth, server-side copy,
has [its own section](#server-side-copy)), each measured before and after
on its own. Local glibc builds on a 2-CPU x86_64 VM (Intel Xeon,
2.1 GHz, with SHA-NI), files in the page cache; check-file figures are
the median of 3 with
[`scripts/checkfile_bench.py`](../scripts/checkfile_bench.py), which
`footprint.sh` now runs too. "Before" is the build just before that
change, so each table shows one change alone.

**SHA-256 built for speed.** The release profile optimises for size
(`opt-level = "z"`), which made the SHA-256 code almost three times
slower. The `sha2` crate alone is now built with `opt-level = 3`, for
6.6 KB more binary. `sha2` picks the CPU's SHA instructions at run time
(SHA-NI on x86_64) and falls back to portable code without them. On ARM
it did not do so yet, see [below](#sha-256-on-arm-v026).

| check-file, 256 MiB, whole file | before | after |
|---|---|---|
| With SHA instructions (SHA-NI) | 454 MiB/s | **<ins>1,221 MiB/s</ins>** |
| Portable code (`sha2/force-soft`) | 132 MiB/s | **<ins>256 MiB/s</ins>** |

**Block hashes read in 64 KiB chunks.** With per-block hashes, the file
was read one block at a time: hashing 2 MB in 256-byte blocks took
7,815 `pread` calls. It is now always read in 64 KiB chunks and split
into blocks in memory, which takes 33.

| check-file, per-block hashes | before | after |
|---|---|---|
| 2 MB in 256-byte blocks | 352 MiB/s | **<ins>708 MiB/s</ins>** |
| 30 MiB in 4 KiB blocks | 1,058 MiB/s | **<ins>1,249 MiB/s</ins>** |

**Reads go straight into the reply.** Each `SSH_FXP_READ` copied the
data three times: into a scratch buffer, into a reply packet, then into
the output buffer. `pread` now writes into the output buffer directly,
behind a header whose lengths are filled in afterwards, and the scratch
buffer is gone.

| 1 GiB download through `sftp -D` | before | after |
|---|---|---|
| Server CPU time (median of 8) | 118 ms | **<ins>95 ms</ins>** |
| Peak RSS | 3.3 MiB | **<ins>2.8 MiB</ins>** |

Download speed itself did not change measurably here: the `sftp` client
on the other end of the pipe is the limit. It did change for the static
release binary, where musl's simpler `memcpy` made each extra copy
expensive: on the CI runner its downloads went from 1,573 to 1,863
MiB/s and its peak RSS during a download from 1,324 to 752 KiB (see
[Throughput](#throughput) and [Memory](#memory)). Behind an SSH server the
limit is encryption anyway (see [Throughput](#throughput)); less CPU
spent in the SFTP server leaves more for it on a small board.

## Server-side copy

`copy-data` (what OpenSSH sftp's `cp` uses) read and wrote the file in
64 KiB chunks through a buffer allocated for each request. It now asks
the kernel to copy with `copy_file_range(2)`, so the data no longer
passes through the server's memory, Btrfs and XFS share the blocks
instead of copying them (a reflink, near-instant whatever the size),
and NFS copies on the file server.

Where the kernel cannot copy, the server copies by hand as before,
continuing from where the kernel stopped:

| Case | Why the kernel copy fails |
|---|---|
| Kernel before 4.5, or a seccomp filter | no `copy_file_range` (ENOSYS, EPERM) |
| Source and destination on different file systems | refused before Linux 5.3 and again from 5.19 (EXDEV) |
| Some FUSE and virtual file systems | not supported (EOPNOTSUPP, EINVAL) |
| Destination opened for appending | refused by the kernel; by hand, the data lands at the end as the client asked |
| `/proc` and `/sys` files on Linux 5.3 to 5.11 | the kernel reports 0 bytes copied without an error, so a first call that copies nothing is redone by hand |

Measured with `sftp`'s `cp` of a 1 GiB file on ext4, which copies in
the kernel without sharing blocks (same 2-CPU VM, glibc, median of 7):

| 1 GiB `cp` on ext4 | before | after |
|---|---|---|
| Time | 0.125 s | **<ins>0.102 s</ins>** |
| Server CPU time | 100 ms | **<ins>77 ms</ins>** |
| Peak RSS | 2,572 KiB | **<ins>2,496 KiB</ins>** |

The binary grew by 704 bytes. Reflinks on Btrfs or XFS were not
measured here; with them the time no longer depends on the file size.

Since the [v0.2.3 review](review-v0.2.3.md), a copy must also end: the
source must be a regular file (a device such as `/dev/zero` never
reaches its end), and a copy within one file, recognised by device and
inode rather than by handle, is allowed only between explicit ranges
that cannot overlap, and only up to the end the file had when the copy
started, so it can never feed its own source. `/proc` and `/sys` files
are regular files and can still be copied. Since v0.2.5 the kernel is
asked for 64 MiB at a time, so that a copy ends soon after the client
has disconnected; that costs no measurable speed.

## SHA-256 on ARM (v0.2.6)

Up to v0.2.5, this documentation said that hashing uses the SHA
instructions of 64-bit ARM CPUs (the ARMv8 crypto extensions). It did
not: `sha2` 0.10 needs its `asm` feature for that, which was not
enabled. A measurement on a Rock 5C showed it, with 195 MiB/s on a CPU
that has these instructions. Since v0.2.6, `sha2` 0.11 detects them at
run time on ARM too. CPUs without them, such as the Raspberry Pi 3 and
4, keep using portable code, as do all 32-bit ARM binaries.

`check-file` of a 512 MiB file on GitHub's runners, median of 3, this
build compared with one told to use portable code:

| | Portable code | SHA instructions |
|---|---|---|
| ARM (`ubuntu-24.04-arm`) | 392 MiB/s | **<ins>1,432 MiB/s</ins>** |
| x86_64 (`ubuntu-24.04`) | 260 MiB/s | **<ins>1,321 MiB/s</ins>** |

The Rock 5C went from 195 MiB/s with v0.2.5 to 815 MiB/s with v0.2.6
(4.2 times as fast), see [above](#on-a-real-board-rock-5c).

A CI job repeats this comparison for every change and fails if the
instructions are not used, since such a build is only slower, not wrong.
The portable code itself is about 15 % faster with `sha2` 0.11 (311 to
357 MiB/s on a 2-CPU x86_64 VM), which helps the boards without SHA
instructions.

## Over time

How ferrisftp's performance changed from release to release. Two views,
because no single machine has measured every release.

**All versions on one machine.** The static release binaries of every
version, and each version built from its tag with `cargo build
--release` (glibc), measured together on a 2-CPU x86_64 VM (Intel Xeon,
2.1 GHz, with SHA-NI): 1 GiB file, the median of 9 interleaved rounds
of [`scripts/compare_versions.py`](../scripts/compare_versions.py),
which measures every binary once per round so that the machine's drift
hits all of them alike. Memory is from a `footprint.sh` run right
after. All eight binaries were measured in the same run.

| Static release binary | v0.1.0 | v0.2.0 | v0.2.1 | v0.2.2 |
|---|---|---|---|---|
| Download | 1,087 MiB/s | 1,196 MiB/s | 1,180 MiB/s | **<ins>1,399 MiB/s</ins>** |
| Server CPU per download | 806 ms | 724 ms | 748 ms | **<ins>374 ms</ins>** |
| Upload | 1,624 MiB/s | **<ins>1,668 MiB/s</ins>** | 1,525 MiB/s | 1,624 MiB/s |
| Server CPU per upload | 462 ms | **<ins>430 ms</ins>** | 463 ms | 436 ms |
| Server-side copy (`cp`) | 2,242 MiB/s | 2,246 MiB/s | 2,326 MiB/s | **<ins>2,459 MiB/s</ins>** |
| Server CPU per copy | 380 ms | 375 ms | 368 ms | **<ins>328 ms</ins>** |
| Server-side SHA-256, whole file | not offered | 707 MiB/s | 827 MiB/s | **<ins>1,283 MiB/s</ins>** |
| Server-side SHA-256, 4 KiB blocks | not offered | 652 MiB/s | 680 MiB/s | **<ins>1,149 MiB/s</ins>** |
| Peak RSS, idle | 440 KiB | **<ins>392 KiB</ins>** | 476 KiB | 396 KiB |
| Peak RSS, 1 GiB download | 1,324 KiB | 1,316 KiB | 1,136 KiB | **<ins>720 KiB</ins>** |
| Memory per extra session | 88 KiB | 88 KiB | **<ins>84 KiB</ins>** | **<ins>84 KiB</ins>** |
| Binary | **<ins>496 KB</ins>** | 509 KB | 513 KB | 521 KB |

| glibc build | v0.1.0 | v0.2.0 | v0.2.1 | v0.2.2 |
|---|---|---|---|---|
| Download | 1,351 MiB/s | **<ins>1,425 MiB/s</ins>** | 1,299 MiB/s | 1,362 MiB/s |
| Server CPU per download | 445 ms | 429 ms | 456 ms | **<ins>381 ms</ins>** |
| Upload | 1,661 MiB/s | **<ins>1,662 MiB/s</ins>** | 1,601 MiB/s | 1,616 MiB/s |
| Server CPU per upload | **<ins>417 ms</ins>** | 440 ms | 435 ms | 457 ms |
| Server-side copy (`cp`) | 2,126 MiB/s | 2,303 MiB/s | 2,199 MiB/s | **<ins>2,568 MiB/s</ins>** |
| Server CPU per copy | 414 ms | 376 ms | 378 ms | **<ins>324 ms</ins>** |
| Server-side SHA-256, whole file | not offered | 484 MiB/s | 455 MiB/s | **<ins>1,292 MiB/s</ins>** |
| Server-side SHA-256, 4 KiB blocks | not offered | 400 MiB/s | 428 MiB/s | **<ins>1,174 MiB/s</ins>** |
| Peak RSS, 1 GiB download | 3,340 KiB | 3,356 KiB | 3,336 KiB | **<ins>2,744 KiB</ins>** |
| Binary | **<ins>381 KB</ins>** | 395 KB | 397 KB | 405 KB |

The best value in each row is in bold and underlined.

What the tables show:

- **Downloads, static binary**: v0.2.2 needs half the server CPU of
  v0.2.1 (374 against 748 ms) and is about a fifth faster. Each read
  used to be copied three times, and musl's `memcpy` made every copy
  expensive; now it is copied once. The glibc build, whose `memcpy` is
  faster, saves less (381 against 456 ms).
- **Downloads and uploads in MiB/s** otherwise stay within the noise
  (differences below about 10 %): through `sftp -D` the client on the
  other end of the pipe is the limit, not the server.
- **Server-side work** got faster in v0.2.2: SHA-256 about 1.5 times
  (static) and 2.8 times (glibc), copying by 6 % (static) and 17 %
  (glibc). Before
  v0.2.2, the static build happened to hash faster than the glibc build
  despite the same size-optimised code; now both run at the same speed.
- **Memory** during a download dropped by 0.4 to 0.6 MiB with v0.2.2,
  as the read buffer is gone. This is a different machine from the CI
  runner, so compare the memory figures within the table, not with
  CI's.

**The static release binary, as published.** The figures measured by
CI for each release, on whatever runner GitHub assigned. The runner
changed between v0.2.0 and v0.2.1, so absolute speeds only compare
within a pair; the row comparing the static binary with the glibc build
measured in the same run does not depend on the runner.

| Static `ferrisftp-x86_64` | v0.1.0 | v0.2.0 | v0.2.1 | v0.2.2 |
|---|---|---|---|---|
| CI runner | AMD EPYC 7763 | AMD EPYC 7763 | Xeon 6975P-C | Xeon 6975P-C |
| Download | 1,106 MiB/s | 1,075 MiB/s | 1,573 MiB/s | **<ins>1,863 MiB/s</ins>** |
| Download, compared with the glibc build | 68 % | 66 % | 84 % | **<ins>99 %</ins>** |
| Upload | 2,054 MiB/s | 2,008 MiB/s | 2,892 MiB/s | **<ins>2,944 MiB/s</ins>** |
| Peak RSS, idle | 396 KiB | **<ins>276 KiB</ins>** | 408 KiB | 496 KiB |
| Peak RSS, 1 GiB download | 1,328 KiB | 1,352 KiB | 1,324 KiB | **<ins>752 KiB</ins>** |
| Memory per extra session | 60 KiB | 60 KiB | **<ins>56 KiB</ins>** | 60 KiB |
| `ls -l` of 10,000 files | 0.13 s | 0.13 s | **<ins>0.09 s</ins>** | **<ins>0.09 s</ins>** |
| Binary | **<ins>496 KB</ins>** | 509 KB | 513 KB | 521 KB |

The best value in each row is in bold and underlined.

The static binary used to download about a third slower than the glibc
build, because every read was copied three times and musl's `memcpy` is
simpler than glibc's; v0.2.2 copies once, and the gap is gone. What
the releases brought, briefly: v0.2.0 server-side hashing, v0.2.1
robustness fixes, v0.2.2 the [performance work](#performance-work-in-v022)
from the [performance review](performance-v0.2.0.md), v0.2.3 to v0.2.5
the fixes from the [later reviews](review-v0.2.4.md), v0.2.6 [faster
hashing on 64-bit ARM](#sha-256-on-arm-v026). These four have no columns
of their own: none of their changes affect what these tables, measured
on x86_64, show.

## Why it is single-threaded

A threaded version (reader, executor and writer threads) was built and
measured. It added about 10% to cold-cache downloads but made uploads
roughly 40% slower on two cores and almost tripled memory use, so it was
not merged. See the `feature/threaded-pipeline` branch for the prototype.
