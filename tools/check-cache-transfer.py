#!/usr/bin/env python3
"""Optional, non-root HTTP regression using two pinned, locally prepared iStoreOS samples.

No demo mode: the temporary manager really writes its own private cache. Never call
status, host discovery, download, network, guest or migration routes from this check.
"""

import argparse
import hashlib
import http.client
import json
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

CATALOG = "/api/v1/dependencies"
SLOT = "local-rootfs-x86-64"
MIB = 1 << 20
# Exact derived TEST files in docs/istoreos-offline.zh-CN.md, not upstream signatures.
V25 = (324349453, "2887079195931992968a1588d7f09f236a78d33fad6ec33452aae194c630c6ec")
V24 = (339934505, "bc958805ed17536399d07f9297b1dcdbf13d3b7c94744d42e791e3f4684008df")


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


@contextmanager
def sample(path, expected):
    size, pin = expected
    check(path.is_file() and not path.is_symlink(), "expected a regular sample")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_size == size, "sample length differs")
        digest = hashlib.sha256()
        remaining = size
        while remaining:
            data = source.read(min(remaining, MIB))
            check(data, "sample changed while hashing")
            digest.update(data)
            remaining -= len(data)
        check(not source.read(1) and digest.hexdigest() == pin, "sample digest differs")
        source.seek(0)
        yield source


@contextmanager
def manager(binary, root):
    cmd = [binary, "--runtime", "lxc", "--listen", "127.0.0.1:0", "--data-dir", root]
    env = {"HOME": str(root), "TMPDIR": str(root), "PATH": os.defpath, "GOMAXPROCS": "2"}
    with subprocess.Popen(cmd, cwd=root, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as proc:
        try:
            check(select.select([proc.stderr], [], [], 10)[0], "startup timeout")
            line = os.read(proc.stderr.fileno(), 4096)
            port = re.search(rb"listening at 127\.0\.0\.1:(\d+) \(live=false, demo=false\)", line)
            check(port and proc.poll() is None, "unexpected listener or mode")
            path = root / "management.key"
            info = path.lstat()
            check(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                  and info.st_uid == os.geteuid() and info.st_nlink == 1, "unsafe temporary key")
            key = path.read_text(encoding="ascii").strip()
            check(len(key) >= 32, "invalid temporary key")
            yield Cache(proc, int(port[1]), key, root)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        check(proc.returncode == 0, "manager did not shut down cleanly")


class Cache:
    def __init__(self, proc, port, key, root):
        self.proc, self.port, self.key, self.root = proc, port, key, root
        self.cache = root / "downloads"

    @contextmanager
    def connection(self):
        check(self.proc.poll() is None, "manager exited early")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=120)
        try:
            yield conn
        finally:
            conn.close()

    def response(self, conn, expected):
        result = conn.getresponse()
        check(result.status == expected, f"unexpected HTTP {result.status}, expected {expected}")
        data = result.read(MIB + 1)
        check(len(data) <= MIB and self.key.encode() not in data, "unexpected response body")
        return json.loads(data)

    def record(self):
        with self.connection() as conn:
            conn.request("GET", CATALOG, headers={"Authorization": "Bearer " + self.key})
            row, = [item for item in self.response(conn, 200) if item["id"] == SLOT]
            return row

    def upload(self, source, pin, status=200, interrupt=False, busy=False):
        source.seek(0)
        with self.connection() as conn:
            size = 64 if busy else os.fstat(source.fileno()).st_size
            conn.putrequest("POST", f"{CATALOG}/{SLOT}/import")
            conn.putheader("Authorization", "Bearer " + self.key)
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Content-Length", str(size))
            conn.putheader("X-Artifact-SHA256", pin)
            conn.endheaders()
            remaining = 8 * MIB if interrupt else size
            while remaining:
                block = source.read(min(remaining, MIB))
                check(block, "sample changed during transfer")
                conn.send(block)
                remaining -= len(block)
            if interrupt:
                self.wait_partial(True)
                check(self.record()["sha256"] == V25[1], "partial upload replaced active record")
                self.upload(source, pin, 400, busy=True)
                return  # Close without sending the rest of the declared body.
            result = self.response(conn, status)
            if busy:
                check(result.get("error") == "该依赖正在处理中", "concurrent upload not rejected as busy")
            elif status == 200:
                check(result.get("imported") is True, "missing import receipt")

    def wait_partial(self, present):
        deadline = time.monotonic() + 10
        while any(self.cache.glob("*.part")) != present:
            check(time.monotonic() < deadline, "unexpected partial upload state")
            time.sleep(0.02)

    def verify(self, expected):
        _, pin = expected
        row = self.record()
        check(row["cached"] and (row["size"], row["sha256"]) == expected, "cache record changed")
        stored = self.cache / f"{SLOT}-{pin}.tar.gz"
        index = self.cache / f"{SLOT}.current"
        check(set(self.cache.iterdir()) == {stored, index}, "unexpected cache entries")
        check(not index.is_symlink() and index.read_bytes() == pin.encode(), "unexpected index")
        with sample(stored, expected):
            pass  # Read and hash bytes independently of the API.
        check(all(not any((self.root / name).iterdir()) for name in ("instances", "exports", "jobs")),
              "unexpected instance, export or job files")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manager", type=Path, help="trusted router-manager built from this checkout")
    parser.add_argument("--work-dir", type=Path, required=True, help="existing private 0700 disk directory")
    parser.add_argument("--rootfs-25", type=Path, required=True, help="pinned derived 25.12.6 .tar.gz")
    parser.add_argument("--rootfs-24", type=Path, required=True, help="pinned derived 24.10.8 .tar.gz")
    args = parser.parse_args()
    check(os.geteuid() != 0, "run as a non-root user")
    work = Path(os.path.abspath(args.work_dir))
    info = work.lstat()
    check(args.work_dir.resolve(strict=True) == work and stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
          and stat.S_IMODE(info.st_mode) == 0o700, "work directory must be private, owned and not a symlink")
    check(shutil.disk_usage(work).free >= 1024 * MIB, "at least 1 GiB free required on work disk")
    binary = args.manager.resolve(strict=True)
    check(binary.is_file() and os.access(binary, os.X_OK), "expected a trusted manager binary")
    with sample(args.rootfs_25, V25) as first, sample(args.rootfs_24, V24) as second:
        with tempfile.TemporaryDirectory(prefix="router-cache-", dir=work) as directory:
            root = Path(directory)
            with manager(binary, root) as app:
                check(not app.record()["cached"], "cache not initially empty")
                app.upload(first, V25[1])
                app.verify(V25)
                app.upload(second, V24[1], interrupt=True)
                app.wait_partial(False)
                app.verify(V25)
            with manager(binary, root) as app:
                app.verify(V25)
                app.upload(second, "f" * 64, 400)
                app.verify(V25)
                app.upload(second, V24[1])
                app.verify(V24)
            with manager(binary, root) as app:
                app.verify(V24)
    print("PASS: local cache only; interrupted upload, busy slot, wrong digest, replacement and two restarts")


def stop(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, stop)
    try:
        main()
    except Exception as exc:
        reason = str(exc) if type(exc) is RuntimeError else type(exc).__name__
        sys.exit("FAIL: " + reason)
