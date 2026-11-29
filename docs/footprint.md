# Footprint

Size and resource use of ferrisftp [v0.2.1](https://github.com/isarrider/ferrisftp/releases/tag/v0.2.1), compared with Green End SFTP
Server (Ubuntu's `gesftpserver` 2) and OpenSSH's `sftp-server` 9.6p1.

## Test setup

- All four servers measured in the same CI run (the "Footprint" step of
  the x86_64 job in `.github/workflows/release.yml`), on a GitHub Actions
  runner: Ubuntu 24.04, x86_64, Intel Xeon 6975P-C, 4 CPUs. Files are in
  the page cache.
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

## Code size

| | Lines of code |
|---|---|
| ferrisftp server (no comments, blanks or tests) | 2,125 |
| Unit tests inside `src/` | 453 |
| Integration tests (`tests/`) | 1,400 |
| Fuzz targets (`fuzz/`) | 49 |

76 tests in total, plus two fuzz targets. Runtime dependencies are the
`libc` crate and RustCrypto's `sha2` (for server-side hashing).

| Version | Server code | Tests | Change |
|---|---|---|---|
| v0.1.0 | 1,873 | 63 | first release |
| v0.2.0 | 2,047 | 70 | server-side hashing (`check-file`) |
| v0.2.1 | 2,125 | 76 | robustness fixes from the [audit](audit-v0.2.0.md) |

For comparison, Green End's repository has about 8,000 lines of C,
though that also includes its own SFTP client used for testing.

Largest modules: `server.rs` (663 lines, all v3 requests),
`extensions.rs` (428, the OpenSSH extensions and `check-file`), `cli.rs`
(152) and `log.rs` (130).

## Binary size

The release binaries are statically linked against musl. Sizes of the
[v0.2.1](https://github.com/isarrider/ferrisftp/releases/tag/v0.2.1) release binaries, and the change from v0.2.0 (the
robustness fixes) and from v0.1.0:

| Release binary | Size | vs. v0.2.0 | vs. v0.1.0 |
|---|---|---|---|
| `ferrisftp-armv6l` | 456 KB (456,248 bytes) | +2 KB | +10 KB |
| `ferrisftp-armv7l` | 417 KB (417,420 bytes) | +1 KB | +10 KB |
| `ferrisftp-aarch64` | 451 KB (450,720 bytes) | +2 KB | +9 KB |
| `ferrisftp-x86_64` | 513 KB (512,744 bytes) | +4 KB | +16 KB |
| `ferrisftp-riscv64` | 435 KB (435,400 bytes) | +1 KB | +9 KB |

On x86_64, compared with the dynamically linked servers:

| | Size | Links against |
|---|---|---|
| ferrisftp v0.2.1 release (static) | 513 KB | nothing |
| ferrisftp v0.2.1 from source (glibc) | 395 KB | libc, libgcc_s |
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

| | ferrisftp v0.2.1 release (static) | ferrisftp v0.2.1 from source (glibc) | Green End | OpenSSH |
|---|---|---|---|---|
| Memory per extra session | **<ins>56 KiB</ins>** | 164 KiB | 120 KiB | 128 KiB |
| Peak RSS, idle | **<ins>408 KiB</ins>** | 2,504 KiB | 2,176 KiB | 2,088 KiB |
| Peak RSS, `ls -l` of 10,000 files | **<ins>552 KiB</ins>** | 2,768 KiB | 2,428 KiB | 2,088 KiB |
| Peak RSS, 1 GiB download | **<ins>1,324 KiB</ins>** | 3,168 KiB | 2,484 KiB | 2,872 KiB |
| Peak RSS, 1 GiB upload | **<ins>784 KiB</ins>** | 2,744 KiB | 2,728 KiB | 2,680 KiB |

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
| ferrisftp v0.2.1 release (static) | 1,573 MiB/s | 2,892 MiB/s |
| ferrisftp v0.2.1 from source (glibc) | 1,866 MiB/s | **<ins>2,909 MiB/s</ins>** |
| Green End | 1,379 MiB/s | 2,217 MiB/s |
| OpenSSH | **<ins>2,460 MiB/s</ins>** | 2,263 MiB/s |

The best value in each column is in bold and underlined.

`ls -l` of a 10,000-entry directory took 0.09 s with the static
ferrisftp, 0.06 s built from source, 0.15 s with Green End and 0.07 s
with OpenSSH.

The static binary's downloads are slower than the glibc build's (about
16 % in this run, about a third on the AMD runner used for v0.2.0),
because musl's `memcpy` and `malloc` are simpler than glibc's.

None of this is visible in practice, because the SSH server's
encryption is the limit. Each server installed as Dropbear's `sftp`
subsystem, on a 2-core x86_64 VM (Intel Xeon, 2.1 GHz), cipher
chacha20-poly1305, 256 MiB file, median of 3:

| Behind Dropbear 2022.83 | Download | Upload |
|---|---|---|
| ferrisftp v0.1.0 (glibc) | 162 MiB/s | 110 MiB/s |
| Green End | 158 MiB/s | **<ins>117 MiB/s</ins>** |
| OpenSSH | **<ins>173 MiB/s</ins>** | 111 MiB/s |

The differences are within measurement noise. On a single-board
computer the encryption limit is lower still, roughly tens of MB/s.

## Why it is single-threaded

A threaded version (reader, executor and writer threads) was built and
measured. It added about 10% to cold-cache downloads but made uploads
roughly 40% slower on two cores and almost tripled memory use, so it was
not merged. See the `feature/threaded-pipeline` branch for the prototype.
