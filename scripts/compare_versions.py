#!/usr/bin/env python3
"""Compare several SFTP server binaries (e.g. ferrisftp releases) fairly.

usage: python3 compare_versions.py [-r ROUNDS] [-s SIZE_MIB] SERVER [SERVER...]

Measures, for each server, a download, an upload and a server-side copy
(`cp`, the copy-data extension) of one test file through the OpenSSH
`sftp` client in -D mode (no SSH, no encryption), plus server-side
SHA-256 (check-file) of the whole file and of 30 MiB in 4 KiB blocks.

Unlike footprint.sh, which measures one server after the other, every
round here measures every server once, in alternating order. On a
machine whose speed drifts (a shared VM, a CI runner), drift then hits
all servers alike instead of showing up as a difference between them.
The median over all rounds is printed.

Besides the speed, it reports the CPU time the server process itself
used (user + system, from wait4), which depends much less on the client
and the pipe than the speed does.

Needs: sftp (OpenSSH 9.0 or later for `cp`), python3. Servers without
copy-data or check-file show n/a for those.
"""

import argparse
import os
import runpy
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def wrapper_mode() -> None:
    """Run as `compare_versions.py --wrap OUT SERVER`: start SERVER on our
    stdin/stdout and write its CPU time in milliseconds to OUT."""
    out, server = sys.argv[2], sys.argv[3]
    pid = os.fork()
    if pid == 0:
        os.execv(server, [server])
    _, status, ru = os.wait4(pid, 0)
    with open(out, "w") as f:
        f.write(f"{(ru.ru_utime + ru.ru_stime) * 1000:.1f}\n")
    sys.exit(os.waitstatus_to_exitcode(status))


def session(work: str, server: str, command: str) -> tuple[float, float] | None:
    """Run one sftp batch command; return (seconds, server CPU ms), or None
    if sftp failed (e.g. the server lacks the extension `cp` needs)."""
    wrap, batch, cpu = f"{work}/wrap.sh", f"{work}/batch", f"{work}/cpu"
    with open(wrap, "w") as f:
        f.write(f'#!/bin/sh\nexec python3 -I "{__file__}" --wrap "{cpu}" "{server}"\n')
    os.chmod(wrap, 0o755)
    with open(batch, "w") as f:
        f.write(command + "\n")
    start = time.perf_counter()
    done = subprocess.run(
        ["sftp", "-q", "-b", batch, "-D", wrap],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    elapsed = time.perf_counter() - start
    if done.returncode != 0:
        return None
    with open(cpu) as f:
        return elapsed, float(f.read())


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "--wrap":
        wrapper_mode()
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("-r", "--rounds", type=int, default=9)
    p.add_argument("-s", "--size", type=int, default=1024, help="test file size in MiB")
    p.add_argument("servers", nargs="+")
    args = p.parse_args()
    servers = [os.path.abspath(s) for s in args.servers]
    bench = runpy.run_path(f"{HERE}/checkfile_bench.py")

    with tempfile.TemporaryDirectory() as work:
        src, blocks, out = f"{work}/src.bin", f"{work}/blocks.bin", f"{work}/out.bin"
        with open("/dev/urandom", "rb") as r, open(src, "wb") as w:
            for _ in range(args.size):
                w.write(r.read(1 << 20))
        with open(src, "rb") as r, open(blocks, "wb") as w:
            w.write(r.read(30 << 20))
        size_mib = os.path.getsize(src) / (1 << 20)
        blocks_mib = os.path.getsize(blocks) / (1 << 20)

        keys = ("get", "get_cpu", "put", "put_cpu", "cp", "cp_cpu", "sha", "sha_blocks")
        results = {s: {k: [] for k in keys} for s in servers}
        for n in range(args.rounds):
            for server in servers if n % 2 == 0 else servers[::-1]:
                r = results[server]
                for op in ("get", "put", "cp"):
                    if os.path.exists(out):
                        os.remove(out)
                    got = session(work, server, f"{op} {src} {out}")
                    if got is None:
                        continue
                    if subprocess.run(["cmp", "-s", src, out]).returncode != 0:
                        sys.exit(f"{op}: data mismatch with {server}")
                    r[op].append(size_mib / got[0])
                    r[op + "_cpu"].append(got[1])
                t = bench["run_once"](server, src.encode(), 0)
                if t is not None:
                    r["sha"].append(size_mib / t)
                    r["sha_blocks"].append(blocks_mib / bench["run_once"](server, blocks.encode(), 4096))
            print(f"round {n + 1} of {args.rounds} done", file=sys.stderr, flush=True)

    def med(values: list[float], unit: str) -> str:
        return f"{statistics.median(values):,.0f} {unit}" if values else "n/a"

    print(f"{args.size} MiB file, median of {args.rounds} interleaved rounds")
    for server in servers:
        r = results[server]
        print(f"== {server}")
        for op, name in (("get", "download"), ("put", "upload"), ("cp", "copy (cp)")):
            print(f"{name + ':':18} {med(r[op], 'MiB/s')}, server CPU {med(r[op + '_cpu'], 'ms')}")
        print(f"{'sha256:':18} {med(r['sha'], 'MiB/s')} (whole file)")
        print(f"{'sha256 blocks:':18} {med(r['sha_blocks'], 'MiB/s')} (30 MiB, 4 KiB blocks)")


if __name__ == "__main__":
    main()
