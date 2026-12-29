# ferrisftp

Lightweight SFTP server in Rust — a drop-in `sftp-server` subsystem for
Dropbear and OpenSSH.

ferrisftp does not handle networking, authentication or encryption. The SSH
server authenticates the user, then runs ferrisftp as that user and talks to it
over stdin/stdout. That keeps the code small and the attack surface narrow.

## Goals

- SFTP protocol version 3 plus the OpenSSH extensions real clients use
- Small static binary for embedded and single-board systems (e.g. DietPi)
- Low memory use, bounded buffers, no async runtime
- Clean-room implementation from the protocol specifications

## Status

Ready for use. [v0.2.6](https://github.com/isarrider/ferrisftp/releases/tag/v0.2.6)
implements everything listed below and has passed every test level,
including real hardware.

Implemented:

- All SFTP v3 requests (open/close/read/write, stat family, setstat,
  directories, remove, rename, realpath, readlink, symlink)
- OpenSSH extensions: `posix-rename`, `statvfs`, `fstatvfs`, `hardlink`,
  `fsync`, `lsetstat`, `limits`, `expand-path`, `copy-data`,
  `home-directory`, `users-groups-by-id`
- Server-side copy (`copy-data`, used by OpenSSH sftp's `cp`): the
  file is copied by the kernel without crossing the network, instantly
  on file systems that can share blocks (Btrfs, XFS); from regular
  files only, never into the part of a file it is still reading, and
  within one file never past the end it had when the copy started
- Server-side hashing (`check-file`) with SHA-256, used by WinSCP's
  checksum feature (since v0.2.0, see
  [Server-side hashing](#server-side-hashing))
- Command-line options compatible with OpenSSH's sftp-server: read-only
  mode, start directory, umask, request allow/deny lists
- Logging to syslog or stderr, with OpenSSH's levels and log lines
- Static binaries for armv6l, armv7l, aarch64, x86_64 and riscv64

Tested:

- **Unit and integration tests**: 101 tests covering every request, the
  extensions, the command-line options and logging, plus two fuzz
  targets.
- **Every release binary on its oldest CPU**: CI runs the full test
  suite and an OpenSSH client session for each architecture under QEMU,
  emulating a Raspberry Pi 1 (ARM1176), Pi 2 (Cortex-A7), Pi 3
  (Cortex-A53) and an RV64GC core.
- **Behind Dropbear**: CI installs ferrisftp as Dropbear's `sftp`
  subsystem and tests it over SSH as an unprivileged user with three
  independent clients: OpenSSH `sftp`, rclone and Paramiko (see
  [End-to-end with Dropbear](#end-to-end-with-dropbear)).
- **Real hardware**: the v0.1.0 `aarch64` release binary as Dropbear
  2025.89's SFTP server on a Radxa ROCK 5C (RK3588S), used from a desktop
  SFTP client as root and as an unprivileged user: browsing, large
  uploads and downloads verified with `sha256sum`, rename, permissions,
  creating and deleting files and folders, and "Permission denied" for
  system paths, with every operation showing up in the log. With the
  0.2.0 build, WinSCP's SHA-256 checksum of files on the board was
  checked the same way.
- **Performance review**: a performance brief for v0.2.0 by Gemini proposed five
  optimisations; four are in v0.2.2, one was declined (see the
  [review with our assessment](docs/performance-v0.2.0.md)).
- **External review**: an independent audit of v0.2.0 by Gemini (manual review of
  all modules, about 16,000 fuzzed packets and 35 targeted probes) found
  no crashes, panics, memory-safety bugs or descriptor leaks, and three
  robustness issues, fixed in v0.2.1 (see [Robustness](#robustness)
  and the [audit with our assessment](docs/audit-v0.2.0.md)).
- **Follow-up review**: a second review by Gemini, of v0.2.2, confirmed
  the audit fixes and the performance work live and found one
  portability bug for 32-bit glibc builds from source (the release
  binaries are not affected) and three small issues, all fixed in
  v0.2.3 (see the [review with our assessment](docs/review-v0.2.2.md)).
- **Third review**: Gemini's review of v0.2.3 confirmed all earlier
  fixes live, fuzzed 300 more sessions (1,012 in all) without a crash,
  and found two ways to make `copy-data` run forever, a gap in
  `install.sh --uninstall` on systems without `dpkg`, and two small
  edge cases, all fixed in v0.2.4 (see the
  [review with our assessment](docs/review-v0.2.3.md)).
- **Fourth review**: Gemini's follow-up review of `main` after those
  fixes confirmed them live, fuzzed 250 more sessions (1,262 in all)
  without a crash, and found that the 32-bit release binaries (`armv6l`,
  `armv7l`) returned a wrong SHA-256 from `check-file` for ranges of
  exactly 4 GiB, 8 GiB and so on, plus four smaller issues, all fixed
  in v0.2.4 (see the [review with our assessment](docs/review-v0.2.3-main.md)).
- **Fifth review**: Claude reviewed the whole code of v0.2.4 and found
  eight issues, all fixed in v0.2.5. The most important: a copy within
  one file could still fill the disk, and hashing or copying a large file
  went on after the client had disconnected (see the
  [review](docs/review-v0.2.4.md)).

### Robustness

Each SFTP session runs as the logged-in user, one process per session,
so only a logged-in user could cause the cases below, and they affected
that user's own session, except that a full disk affects everyone on
it. The first four are fixed in v0.2.1, the next three in v0.2.4, the
rest in v0.2.5:

| Finding | Before | Now |
|---|---|---|
| `check-file-name` on a FIFO (named pipe) | session hung until killed | refused at once: "Not a regular file" |
| `users-groups-by-id` with tens of thousands of ids | reply up to 2.3 MiB, past the 256 KiB packet limit; the session's name cache grew without bound | "Reply too large"; cache capped at 1,024 entries |
| `check-file-handle` on an empty file opened write-only | hash of zero bytes | "Handle not open for reading" |
| Directory listings with very long names (FUSE allows 1,024 bytes) | 100 entries per reply regardless of size | replies split by size; entries carried over, none lost |
| `copy-data` from a device such as `/dev/zero` "until end of file" | session busy at 100 % CPU forever, even after the client disconnected | refused at once: "Not a regular file" |
| `copy-data` of a file onto its own end through a second handle, a hard link or appending | file grew until the disk was full | refused: "Overlapping copy" |
| `check-file` on the 32-bit release binaries (`armv6l`, `armv7l`) for a range of exactly 4 GiB, 8 GiB, ... | SHA-256 of zero bytes; just past such a size, one read per byte or so | correct hash, read in 64 KiB pieces |
| `copy-data` within one file, from a range reaching past its end | copy went on through zeros it created itself, until the disk was full | stops at the file's original end |
| Client disconnects while a large file is hashed or copied | server went on to the end of the file | stops within 4 MiB (hashing) or 64 MiB (copying) |
| `check-file` on files that report no size, such as those in `/proc` | hash of zero bytes | "File does not report its size" |
| Dates after 2038 on the 32-bit release binaries | wrong date (1928 instead of 2065), reported as success | refused, nothing is changed |

Details, ratings and the original reports:
[docs/audit-v0.2.0.md](docs/audit-v0.2.0.md),
[docs/review-v0.2.3.md](docs/review-v0.2.3.md),
[docs/review-v0.2.3-main.md](docs/review-v0.2.3-main.md) and
[docs/review-v0.2.4.md](docs/review-v0.2.4.md).

Every reply is now at most 256 KiB, the limit advertised in
`limits@openssh.com`: handlers bound their own replies, and a final
check replaces anything larger with an error.

One case is intentionally unchanged: **opening** a FIFO with a normal
SFTP `OPEN` waits until another process opens its other end, exactly as
with OpenSSH's sftp-server, because reading from a FIFO that way can be
deliberate.

## Footprint

**The release binaries** are static, so they need nothing else on the
system. Each one is tested in CI under QEMU emulating the oldest CPU it
supports. Sizes of the [v0.2.6](https://github.com/isarrider/ferrisftp/releases/tag/v0.2.6) release binaries:

| Binary | Size (v0.2.6) | Tested on |
|---|---|---|
| `ferrisftp-armv6l` | 465 KB (465,136 bytes) | ARM1176 (Raspberry Pi 1, Zero) |
| `ferrisftp-armv7l` | 426 KB (425,972 bytes) | Cortex-A7 (Raspberry Pi 2) |
| `ferrisftp-aarch64` | 457 KB (457,352 bytes) | Cortex-A53 (Raspberry Pi 3) |
| `ferrisftp-x86_64` | 521 KB (520,936 bytes) | x86_64 |
| `ferrisftp-riscv64` | 446 KB (446,384 bytes) | RV64GC |

**Compared with Green End and OpenSSH's sftp-server**, all four measured
on the v0.2.2 code in the same CI run on x86_64 (Intel Xeon 6975P-C,
4 CPUs). v0.2.3 to v0.2.6 do not change these figures measurably (they
bring fixes for 32-bit builds and special cases, and faster hashing on
ARM), and their binaries are within 2 KB of v0.2.2's. The OpenSSH `sftp` client starts each server directly, without
an SSH connection, so the server itself is measured; transfers use a
1 GiB file, median of 5 runs.

| | ferrisftp v0.2.2 release (static) | ferrisftp v0.2.2 from source (glibc) | Green End | OpenSSH |
|---|---|---|---|---|
| Binary | 521 KB | 405 KB | **<ins>84 KB</ins>** | 88 KB |
| Memory per extra session | **<ins>60 KiB</ins>** | 168 KiB | 120 KiB | 128 KiB |
| Peak RSS, idle | **<ins>0.5 MiB</ins>** | 2.5 MiB | 2.2 MiB | 2.0 MiB |
| Peak RSS, download / upload | **<ins>0.7 / 0.9 MiB</ins>** | 2.6 / 2.7 MiB | 2.5 / 4.1 MiB | 2.8 / 2.6 MiB |
| Download / upload | 1,863 / **<ins>2,944 MiB/s</ins>** | 1,882 / 2,919 MiB/s | 1,394 / 2,188 MiB/s | **<ins>2,466</ins>** / 2,271 MiB/s |
| `ls -l` of 10,000 files | 0.09 s | **<ins>0.06 s</ins>** | 0.15 s | 0.07 s |
| Server-side SHA-256 | 1,498 MiB/s | **<ins>1,506 MiB/s</ins>** | not offered | not offered |

The best value in each row is in bold and underlined.

**Over time**: the static release binary as measured by CI for each
release, and all release binaries measured together on one machine:

| Static release binary | v0.1.0 | v0.2.0 | v0.2.1 | v0.2.2 |
|---|---|---|---|---|
| Download, compared with the glibc build (CI) | 68 % | 66 % | 84 % | **<ins>99 %</ins>** |
| Peak RSS, 1 GiB download (CI) | 1.3 MiB | 1.3 MiB | 1.3 MiB | **<ins>0.7 MiB</ins>** |
| Server CPU per 1 GiB download (one machine) | 806 ms | 724 ms | 748 ms | **<ins>374 ms</ins>** |
| Server-side SHA-256 (one machine) | not offered | 707 MiB/s | 827 MiB/s | **<ins>1,283 MiB/s</ins>** |
| Server-side copy (one machine) | 2,242 MiB/s | 2,246 MiB/s | 2,326 MiB/s | **<ins>2,459 MiB/s</ins>** |

All figures, and why there are two views:
[docs/footprint.md, Over time](docs/footprint.md#over-time).

In v0.2.6 the server is 2,407 lines of Rust (without comments, blanks
and tests). Its dependencies are `libc` and RustCrypto's `sha2`, which
server-side hashing brought in with v0.2.0.

What the numbers mean:

- **Memory per extra session** is what each additional SFTP client
  really costs: the memory the session allocates for itself (heap,
  stack, written data). Code and shared libraries are not counted,
  because all sessions share them. The static release binary needs the
  least of the four: a hundred simultaneous sessions take about 6 MiB.
- **RSS** (resident set size) is the memory a process has in physical
  RAM, the RES column in `top`/`htop`. It includes *shared* memory: a
  dynamically linked server counts the system's C library, of which one
  copy in RAM serves every program. That is why the glibc builds show
  around 2 MiB idle while the static binary, which carries only the
  parts of musl it uses, shows 0.5 MiB. Peak RSS is the highest value
  during the session.
- **Binary size**: the static binary includes its C library (musl) and
  Rust's standard library; the C servers use the system's shared C
  library instead.
- **Speed**: behind Dropbear, encryption is the limit. Measured through
  Dropbear on a 2-core x86_64 VM, all three servers reached the same
  ~160 MiB/s down and ~110 MiB/s up. A Rock 5C reached 50 to 165 MiB/s,
  depending on the cipher and Dropbear's receive window, see
  [Faster transfers with Dropbear](#faster-transfers-with-dropbear).
  Since v0.2.2 a download copies the data once instead of three
  times, which mostly helps the static binary (musl's `memcpy` is
  simpler than glibc's): without SSH it now downloads as fast as the
  glibc build.

Methodology, code size details and the measuring script:
[docs/footprint.md](docs/footprint.md).

## Installing

### With Dropbear (DietPi, Debian, Raspberry Pi OS)

As root, one command installs the latest release and makes Dropbear use
it for SFTP:

```sh
curl -fsSL https://raw.githubusercontent.com/isarrider/ferrisftp/main/scripts/install.sh | sh
```

[`scripts/install.sh`](scripts/install.sh) picks the binary for this
machine, verifies it against the release's `SHA256SUMS`, installs it as
`/usr/local/bin/ferrisftp` and links Dropbear's SFTP path (usually
`/usr/lib/sftp-server`) to it. No restart is needed. If a package owns
that path (such as `openssh-sftp-server`), its file is moved aside with
`dpkg-divert`, so package updates cannot overwrite the link. Running the
script again updates ferrisftp.

```sh
curl -fsSL https://raw.githubusercontent.com/isarrider/ferrisftp/main/scripts/install.sh | sh -s -- --version v0.2.6  # a specific release
curl -fsSL https://raw.githubusercontent.com/isarrider/ferrisftp/main/scripts/install.sh | sh -s -- --uninstall       # undo everything
```

With OpenSSH, the script installs the binary and prints the
`Subsystem` line to put into `sshd_config`.

### Faster transfers with Dropbear

ferrisftp is rarely what limits a transfer; these two settings can be.
Measured on a Rock 5C with
[`scripts/measure-board.sh`](scripts/measure-board.sh)
([all results](docs/footprint.md#on-a-real-board-rock-5c)):

- **Receive window, for uploads.** It is how much data a client may send
  before it has to wait for Dropbear. Debian and DietPi set 64 KB. With
  1 MB, uploads went from 108 to 165 MiB/s on the board itself. The
  longer the way to the client, the more it matters, since at most one
  window fits into each round trip. Uploads with simulated latency
  ([measurements](docs/footprint.md#receive-window-and-latency)):

  | Round trip | 64 KB | 1 MB | 2 MB |
  |---|---|---|---|
  | 5 ms | 10 MiB/s | 114 MiB/s | 190 MiB/s |
  | 20 ms (VPN, internet) | 3 MiB/s | 33 MiB/s | 64 MiB/s |

  2 MB is also what OpenSSH's server uses. To set it, as root, on
  Debian 12 (Bookworm) or newer:

  ```sh
  dropbear -V   # must be v2022.83 or newer, see below
  echo 'DROPBEAR_RECEIVE_WINDOW=2097152' >> /etc/default/dropbear
  systemctl restart dropbear
  ```

  **On Debian 11 (Dropbear 2020.81) and older, use at most `1048576`
  (1 MB):** with a larger value, Dropbear does not start, and you could
  no longer log in. In any case, keep your session open until a second
  login works.

  Dropbear may then use up to about 2 MB more memory per upload. Its own
  default without that setting is 24 KB, which made uploads on the board
  crawl at 12 MiB/s.
- **Cipher.** ChaCha20-Poly1305 was more than twice as fast as AES there
  (downloads 141 against 53 to 59 MiB/s), since Dropbear does not use the
  CPU's AES instructions. OpenSSH clients choose it by themselves; in
  WinSCP, move it to the top of the list of encryption ciphers.

### Manually

Each [release](https://github.com/isarrider/ferrisftp/releases) has a
static binary per architecture, named after `uname -m`. They have no
dependencies, so they run on any Linux distribution:

```sh
arch=$(uname -m)   # armv6l, armv7l, aarch64, x86_64 or riscv64
curl -fLO "https://github.com/isarrider/ferrisftp/releases/latest/download/ferrisftp-$arch"
curl -fLO "https://github.com/isarrider/ferrisftp/releases/latest/download/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
install -m 755 "ferrisftp-$arch" /usr/local/bin/ferrisftp
```

| Binary | Runs on |
|---|---|
| `armv6l` | Raspberry Pi 1 and Zero, and every newer 32-bit ARM board |
| `armv7l` | ARMv7 boards with a 32-bit kernel, e.g. Raspberry Pi 2 and 3 |
| `aarch64` | 64-bit ARM kernels (Raspberry Pi 3 and newer), even with 32-bit userland |
| `x86_64` | 64-bit PCs and VMs |
| `riscv64` | 64-bit RISC-V boards (RV64GC) |

Each binary is tested in CI under QEMU emulating the oldest CPU it
supports, with the full test suite and an OpenSSH client session.

The two 32-bit binaries (`armv6l`, `armv7l`) cannot set file dates after
January 2038, a limit of 32-bit time values on these systems. Such a
request gets an error, and nothing is changed.

## Building

```sh
cargo build --release
```

This needs Rust 1.85 or later, the version Debian 13 (Trixie) ships; CI
builds and tests with exactly that version too.

Static binaries for other architectures need only the Rust target, since
Rust ships musl and links with its own `rust-lld`:

```sh
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl
```

The targets for the other release binaries are
`arm-unknown-linux-musleabihf`, `armv7-unknown-linux-musleabihf`,
`x86_64-unknown-linux-musl` and `riscv64gc-unknown-linux-musl`.

### Releasing

Set the version in `Cargo.toml` and merge. Then publish it, either:

- **in the browser:** *Actions* → *Release builds* → *Run workflow*,
  tick *Publish a release*, *Run workflow*. The workflow creates the tag
  `vX.Y.Z` itself.
- **from a terminal:** push a matching tag:

  ```sh
  git tag v0.1.0 && git push origin v0.1.0
  ```

CI builds and tests all architectures and publishes them with
`SHA256SUMS` as a GitHub release. It refuses to publish a version that
already has a release. Every pull request rehearses the release job
without publishing.

## Usage

ferrisftp is started by the SSH server, not by hand.

**Dropbear** looks for the SFTP server at a fixed path (usually
`/usr/libexec/sftp-server`); point that at ferrisftp:

```sh
ln -sf /usr/local/bin/ferrisftp /usr/libexec/sftp-server
```

**OpenSSH** — in `sshd_config`:

```
Subsystem sftp /usr/local/bin/ferrisftp
```

### Options

The options match OpenSSH's sftp-server, so existing `Subsystem` lines
keep working.

| Option | Effect |
|---|---|
| `-R` | Read-only: refuse every request that modifies files |
| `-d dir` | Start in `dir` instead of the home directory. `%d` is the home directory, `%u` the user name, and `~` / `~user` expand too |
| `-u umask` | Explicit octal umask for new files and directories |
| `-P list` | Refuse the listed requests (comma-separated) |
| `-p list` | Allow only the listed requests |
| `-Q requests` | Print the request names usable with `-p` / `-P` |
| `-l level` | Log level: `QUIET`, `FATAL`, `ERROR` (default), `INFO`, `VERBOSE`, `DEBUG1`–`DEBUG3` |
| `-f facility` | Syslog facility: `AUTH` (default), `AUTHPRIV`, `DAEMON`, `USER`, `LOCAL0`–`LOCAL7` |
| `-e` | Log to stderr instead of syslog |
| `-c command` | Ignore the command and serve SFTP, for use [as a login shell](#sftp-only-accounts) |
| `-h`, `-V` | Help, version |

Example — a read-only server that starts in a shared directory:

```
Subsystem sftp /usr/local/bin/ferrisftp -R -d /srv/share
```

Refused requests get a "Permission denied" status.

### SFTP-only accounts

With ferrisftp as its login shell, an account can use SFTP but cannot
run commands or get a shell, with Dropbear as well as OpenSSH:

```sh
echo /usr/local/bin/ferrisftp >> /etc/shells
usermod -s /usr/local/bin/ferrisftp alice
```

The SSH server then runs `ferrisftp -c "command"`. ferrisftp ignores the
command, whatever it is, and serves SFTP. The account can still see and
change every file its user may (ferrisftp has no jail), and port
forwarding is up to the SSH server's own settings.

### Logging

By default only errors are logged, to syslog as `ferrisftp[pid]`. With
`-l INFO` every session and file operation is logged in the same format
as OpenSSH's sftp-server:

```
session opened for local user alex from [192.0.2.7]
open "/home/alex/notes.txt" flags WRITE,CREATE,TRUNCATE mode 0644
close "/home/alex/notes.txt" bytes read 0 written 1832
remove name "/home/alex/old.txt"
session closed for local user alex from [192.0.2.7]
```

`VERBOSE` adds directory listings and refused requests, `DEBUG` every
request. Control characters in file names are escaped (`\x0a`), so a
crafted name cannot forge log lines.

### Server-side hashing

ferrisftp supports the `check-file` extension: a client asks for the hash
of a file, or a range of it, and gets only the hash back; the file
itself does not cross the network. Use it to check a file on the server
against a local copy without downloading it again, for example after
writing to an SD card.

- Only **SHA-256**. The draft also lists md5, sha1 and crc32; they are
  deliberately not offered, because they cannot detect deliberate
  tampering (collisions can be constructed). A client that asks only
  for those gets "Only sha256 is supported", so it cannot fall back to
  a weak algorithm.
- One hash for the whole range, or one per block (at least 256 bytes),
  up to what fits in one 256 KiB reply.
- Only regular files; directories, devices and FIFOs are refused, and
  a FIFO cannot block the request. So are files that do not report their
  size, such as those in `/proc`, instead of returning the hash of an
  empty file.
- Hashing only reads, so it also works in read-only mode (`-R`). The
  request names for `-p` / `-P` are `check-file-name`,
  `check-file-handle` and `check-file`.

In **WinSCP**, open a remote file's *Properties* and calculate the
checksum there with SHA-256, or use the `checksum` scripting command
with `sha-256`.

<img width="400" height="456" alt="image" src="https://github.com/user-attachments/assets/11b84a82-108e-4d24-8f8a-ac9734ffce9d" />

Paramiko's `SFTPFile.check()` works too.

Hashing uses the CPU's SHA instructions where it has them (SHA-NI on
x86_64, the ARMv8 crypto extensions on 64-bit ARM, there since v0.2.6)
and portable code otherwise. On the CI machines that is 1,321 instead of
260 MiB/s (x86_64) and 1,432 instead of 392 MiB/s (ARM), and on a Rock
5C 815 instead of 195 MiB/s, so hashing a file on an SD card is limited
by the card, not the CPU.

Requests are handled one at a time per session, so while a large file
is being hashed, that session's other requests wait. Other sessions are
not affected. If the client disconnects, hashing stops within a few
megabytes (a server-side copy within 64 MiB).

Two request formats are understood: `check-file-name` and
`check-file-handle` from the current draft
([draft-ietf-secsh-filexfer-extensions-00](https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-extensions-00),
used by WinSCP), and `check-file` with a handle from the older drafts
(used by Paramiko), whose reply starts with the extension name.

### Testing locally

For local testing without any SSH server, the OpenSSH client can run it
directly:

```sh
sftp -D ./target/release/ferrisftp
```

### End-to-end with Dropbear

[`scripts/dropbear-e2e.sh`](scripts/dropbear-e2e.sh) runs ferrisftp as
Dropbear's real `sftp` subsystem, logged in as an unprivileged user over
an encrypted SSH connection, and tests it with three independent SFTP
clients:

- **OpenSSH `sftp`**: transfers, rename, chmod, links, server-side copy,
  `df`, and that `/root`, `/etc` and `/etc/shadow` are refused
- **rclone** (Go): a tree of 100+ files including spaces and umlauts in
  names, byte-for-byte compare, move, `about`, download, delete
- **Paramiko** (Python): random-access reads and writes, append,
  truncate, timestamps, both rename variants, error codes

It also checks that the session process really is ferrisftp running as
the logged-in user. CI runs it against the static release binary on
every pull request. The script changes the system (Dropbear's SFTP path
is fixed at build time, so it is temporarily pointed at ferrisftp), so
it is meant for CI and throwaway machines:

```sh
sudo scripts/dropbear-e2e.sh target/release/ferrisftp --yes
```

## Fuzzing

Two [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets live
in `fuzz/` (nightly toolchain required):

- `decode` — the wire primitives and ATTRS decoding, including an
  encode/decode round-trip check
- `session` — whole sessions on arbitrary input: framing, handshake,
  every request parser and the extension dispatcher. The server runs
  read-only, so random requests cannot change files on the fuzzing
  machine.

```sh
cd fuzz
cargo +nightly fuzz run session
```

CI runs both briefly on every pull request.

## License

MIT — see [LICENSE](LICENSE).
