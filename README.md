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

Ready for use. [v0.2.0](https://github.com/isarrider/ferrisftp/releases/tag/v0.2.0)
implements everything listed below and has passed every test level,
including real hardware.

Implemented:

- All SFTP v3 requests (open/close/read/write, stat family, setstat,
  directories, remove, rename, realpath, readlink, symlink)
- OpenSSH extensions: `posix-rename`, `statvfs`, `fstatvfs`, `hardlink`,
  `fsync`, `lsetstat`, `limits`, `expand-path`, `copy-data`,
  `home-directory`, `users-groups-by-id`
- Server-side hashing (`check-file`) with SHA-256, used by WinSCP's
  checksum feature (since v0.2.0, see
  [Server-side hashing](#server-side-hashing))
- Command-line options compatible with OpenSSH's sftp-server: read-only
  mode, start directory, umask, request allow/deny lists
- Logging to syslog or stderr, with OpenSSH's levels and log lines
- Static binaries for armv6l, armv7l, aarch64, x86_64 and riscv64

Tested:

- **Unit and integration tests**: 76 tests covering every request, the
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
- **External review**: an independent audit of v0.2.0 by Gemini (manual review of
  all modules, about 16,000 fuzzed packets and 35 targeted probes) found
  no crashes, panics, memory-safety bugs or descriptor leaks, and three
  robustness issues, fixed after v0.2.0 (see [Robustness](#robustness)
  and the [audit with our assessment](docs/audit-v0.2.0.md)).

### Robustness

Each SFTP session runs as the logged-in user, one process per session,
so the cases below only ever affected the session of the user causing
them. They are fixed after v0.2.0:

| Finding | Before | Now |
|---|---|---|
| `check-file-name` on a FIFO (named pipe) | session hung until killed | refused at once: "Not a regular file" |
| `users-groups-by-id` with tens of thousands of ids | reply up to 2.3 MiB, past the 256 KiB packet limit; the session's name cache grew without bound | "Reply too large"; cache capped at 1,024 entries |
| `check-file-handle` on an empty file opened write-only | hash of zero bytes | "Handle not open for reading" |
| Directory listings with very long names (FUSE allows 1,024 bytes) | 100 entries per reply regardless of size | replies split by size; entries carried over, none lost |

Details, ratings and the original report:
[docs/audit-v0.2.0.md](docs/audit-v0.2.0.md).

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
supports. Sizes are those of the files published in the
[v0.2.0 release](https://github.com/isarrider/ferrisftp/releases/tag/v0.2.0):

| Binary | Size (v0.2.0) | Tested on |
|---|---|---|
| `ferrisftp-armv6l` | 454 KB (454,288 bytes) | ARM1176 (Raspberry Pi 1, Zero) |
| `ferrisftp-armv7l` | 417 KB (416,516 bytes) | Cortex-A7 (Raspberry Pi 2) |
| `ferrisftp-aarch64` | 449 KB (449,072 bytes) | Cortex-A53 (Raspberry Pi 3) |
| `ferrisftp-x86_64` | 509 KB (508,648 bytes) | x86_64 |
| `ferrisftp-riscv64` | 435 KB (434,632 bytes) | RV64GC |

**Compared with Green End and OpenSSH's sftp-server**, all four measured
on the v0.2.0 code in the same CI run on x86_64 (AMD EPYC 7763,
4 CPUs). The OpenSSH `sftp` client starts each server directly, without
an SSH connection, so the server itself is measured; transfers use a
1 GiB file, median of 5 runs.

| | ferrisftp v0.2.0 release (static) | ferrisftp v0.2.0 from source (glibc) | Green End | OpenSSH |
|---|---|---|---|---|
| Binary | 509 KB | 393 KB | **<ins>84 KB</ins>** | 88 KB |
| Memory per extra session | **<ins>60 KiB</ins>** | 164 KiB | 124 KiB | 128 KiB |
| Peak RSS, idle | **<ins>0.3 MiB</ins>** | 2.3 MiB | 2.1 MiB | 1.9 MiB |
| Peak RSS, download / upload | **<ins>1.3 / 0.8 MiB</ins>** | 3.0 / 2.5 MiB | 2.4 / 4.2 MiB | 2.5 / 2.5 MiB |
| Download / upload | 1,075 / **<ins>2,008 MiB/s</ins>** | **<ins>1,629</ins>** / 1,933 MiB/s | 821 / 1,534 MiB/s | 1,565 / 1,602 MiB/s |
| `ls -l` of 10,000 files | 0.13 s | **<ins>0.11 s</ins>** | 0.31 s | 0.14 s |

The best value in each row is in bold and underlined.

In v0.2.0 the server is 2,047 lines of Rust (without comments, blanks and tests).
Its dependencies are `libc` and RustCrypto's `sha2`, which server-side
hashing brought in with v0.2.0, adding 7–12 KB to the release binaries.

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
  parts of musl it uses, shows 0.3 MiB. Peak RSS is the highest value
  during the session.
- **Binary size**: the static binary includes its C library (musl) and
  Rust's standard library; the C servers use the system's shared C
  library instead.
- **Speed**: behind Dropbear, encryption is the limit. Measured through
  Dropbear on a 2-core x86_64 VM, all three servers reached the same
  ~160 MiB/s down and ~110 MiB/s up; on a single-board computer it is
  tens of MB/s. The SFTP server makes no visible difference to transfer
  speed. (Without SSH, the static binary's downloads are slower than the
  glibc build's because of musl's simpler `memcpy` and `malloc`.)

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
curl -fsSL https://raw.githubusercontent.com/isarrider/ferrisftp/main/scripts/install.sh | sh -s -- --version v0.2.0  # a specific release
curl -fsSL https://raw.githubusercontent.com/isarrider/ferrisftp/main/scripts/install.sh | sh -s -- --uninstall       # undo everything
```

With OpenSSH, the script installs the binary and prints the
`Subsystem` line to put into `sshd_config`.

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

## Building

```sh
cargo build --release
```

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
| `-h`, `-V` | Help, version |

Example — a read-only server that starts in a shared directory:

```
Subsystem sftp /usr/local/bin/ferrisftp -R -d /srv/share
```

Refused requests get a "Permission denied" status.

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
  a FIFO cannot block the request.
- Hashing only reads, so it also works in read-only mode (`-R`). The
  request names for `-p` / `-P` are `check-file-name`,
  `check-file-handle` and `check-file`.

In **WinSCP**, open a remote file's *Properties* and calculate the
checksum there with SHA-256, or use the `checksum` scripting command
with `sha-256`.

<img width="400" height="456" alt="image" src="https://github.com/user-attachments/assets/11b84a82-108e-4d24-8f8a-ac9734ffce9d" />

Paramiko's `SFTPFile.check()` works too.

Requests are handled one at a time per session, so while a large file
is being hashed, that session's other requests wait. Other sessions are
not affected.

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
