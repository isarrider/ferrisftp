#!/usr/bin/env python3
"""Time server-side hashing (the check-file extension) of an SFTP server.

usage: python3 checkfile_bench.py SERVER FILE [BLOCK_SIZE]

Starts SERVER as an SFTP server on a pipe (no SSH, like `sftp -D`), asks
it for the SHA-256 of FILE with check-file-name, and prints the speed in
MiB/s, the median of 3 runs. With BLOCK_SIZE, one hash per block is
requested instead of one for the whole file. The result is checked
against Python's hashlib, so a wrong hash fails the benchmark.

Prints "n/a" if the server does not support check-file (only ferrisftp
of the common servers does).
"""

import hashlib
import os
import statistics
import struct
import subprocess
import sys
import time


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def string(b: bytes) -> bytes:
    return u32(len(b)) + b


def send(proc: subprocess.Popen, kind: int, body: bytes) -> None:
    packet = bytes([kind]) + body
    proc.stdin.write(u32(len(packet)) + packet)
    proc.stdin.flush()


def recv(proc: subprocess.Popen) -> tuple[int, bytes]:
    (length,) = struct.unpack(">I", proc.stdout.read(4))
    packet = proc.stdout.read(length)
    return packet[0], packet[1:]


def run_once(server: str, path: bytes, block: int) -> float | None:
    proc = subprocess.Popen(
        [server], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    )
    try:
        send(proc, 1, u32(3))  # SSH_FXP_INIT, version 3
        recv(proc)
        request = (
            u32(1)
            + string(b"check-file-name")
            + string(path)
            + string(b"sha256")
            + u64(0)
            + u64(0)
            + u32(block)
        )
        start = time.perf_counter()
        send(proc, 200, request)  # SSH_FXP_EXTENDED
        kind, body = recv(proc)
        elapsed = time.perf_counter() - start
        if kind != 201:  # not SSH_FXP_EXTENDED_REPLY
            return None
        # id, algorithm name, then the hashes
        (alg_len,) = struct.unpack(">I", body[4:8])
        hashes = body[8 + alg_len :]
        with open(path, "rb") as f:
            data = f.read()
        if block == 0:
            want = hashlib.sha256(data).digest()
        else:
            want = b"".join(
                hashlib.sha256(data[i : i + block]).digest() for i in range(0, len(data), block)
            )
        if hashes != want:
            sys.exit("wrong hash from the server")
        return elapsed
    finally:
        proc.stdin.close()
        proc.wait()


def main() -> None:
    server, path = sys.argv[1], os.fsencode(sys.argv[2])
    block = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    times = []
    for _ in range(3):
        t = run_once(server, path, block)
        if t is None:
            print("n/a")
            return
        times.append(t)
    mib = os.path.getsize(path) / (1 << 20)
    print(f"{mib / statistics.median(times):.0f} MiB/s")


if __name__ == "__main__":
    main()
