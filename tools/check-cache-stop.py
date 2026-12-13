#!/usr/bin/env python3
"""Check SIGTERM on a stalled upload, a browser preconnect and unfinished headers.

Uses only inert fixtures and the local cache API, never a NAS or a user data
directory. SIGKILL or power loss can leave partial files and are not graceful
stops; the manager must not try to erase other uploads during startup.
"""

import argparse
import hashlib
import io
import os
import runpy
import select
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

transfer = runpy.run_path(str(Path(__file__).resolve().with_name("check-cache-transfer.py")))
check, manager = transfer["check"], transfer["manager"]
CATALOG, SLOT, MIB = transfer["CATALOG"], transfer["SLOT"], transfer["MIB"]


def fixture(padding):
    # Same header-only markers as the panel regression. No executable code,
    # no extracted files. Level 0 keeps the replacement larger than 1 MiB.
    marker = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\x3e\x00" + bytes(44)
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz", compresslevel=0) as archive:
        for name, body in (
            ("etc/openwrt_release", b"DISTRIB_ID='OpenWrt'\nDISTRIB_ARCH='x86_64'\nDISTRIB_TARGET='x86/64'\n"),
            ("sbin/init", marker), ("bin/sh", marker), ("etc/fixture", bytes(padding)),
        ):
            entry = tarfile.TarInfo(name)
            entry.mode = 0o644 if name.startswith("etc/") else 0o755
            entry.size = len(body)
            archive.addfile(entry, io.BytesIO(body))
    return data.getvalue()


def identity(path, expected):
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
          and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
          and info.st_size == len(expected) and path.read_bytes() == expected,
          "existing private file changed")
    return info.st_ino, info.st_mtime_ns


def stop_during_upload(app, originals):
    new = fixture(2 * MIB)
    with app.connection() as conn:
        conn.putrequest("POST", f"{CATALOG}/{SLOT}/import")
        conn.putheader("Authorization", "Bearer " + app.key)
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Length", str(len(new)))
        conn.putheader("X-Artifact-SHA256", hashlib.sha256(new).hexdigest())
        conn.endheaders()
        conn.send(new[:MIB])
        deadline = time.monotonic() + 5
        while True:
            added = set(app.cache.iterdir()) - originals
            if len(added) == 1 and next(iter(added)).lstat().st_size == MIB:
                break
            check(time.monotonic() < deadline, "did not stage exactly 1 MiB")
            time.sleep(0.02)
        partial, = added
        check(partial.suffix == ".part", "expected a private staging file")
        identity(partial, new[:MIB])
        # Keep the client open, with a matching declared digest but an unfinished
        # body. Closing it here would test ordinary client disconnect instead.
        stop_once(app, "stalled upload")
        return set(app.cache.iterdir()) == originals


def stop_once(app, phase):
    app.proc.send_signal(signal.SIGTERM)
    try:
        check(app.proc.wait(timeout=8) == 0, f"{phase}: SIGTERM did not exit cleanly")
    except subprocess.TimeoutExpired:
        app.proc.kill()  # Only this disposable child; timeout always fails.
        app.proc.wait()
        raise RuntimeError(f"{phase}: manager did not stop within 8 seconds") from None


def stop_before_handler(app, previous, partial):
    phase = "partial header" if partial else "idle preconnect"
    with app.connection() as pending:
        pending.connect()
        if partial:
            pending.sock.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept:")
        # Complete a later connection on the same loopback listener first.
        # The original socket must still be open and waiting for headers.
        check(app.record() == previous, f"{phase}: cache metadata changed across restart")
        check(not select.select([pending.sock], [], [], 0)[0], f"{phase}: connection ended early")
        stop_once(app, phase)


def exercise(binary, root):
    old = fixture(0)
    digest = hashlib.sha256(old).hexdigest()
    with manager(binary, root) as app:
        with tempfile.TemporaryFile(dir=root) as source:
            source.write(old)
            app.upload(source, digest)
        app.verify((len(old), digest))
        previous = app.record()
        # Simulate an unrelated orphan in this new private directory. Neither
        # shutdown nor restart may sweep all partial files.
        sentinel = app.cache / f".{SLOT}-123456789.part"
        with sentinel.open("xb") as out:
            out.write(b"keep")
        sentinel.chmod(0o600)
        existing = {
            app.cache / f"{SLOT}-{digest}.tar.gz": old,
            app.cache / f"{SLOT}.current": digest.encode("ascii"),
            sentinel: b"keep",
            root / "management.key": (root / "management.key").read_bytes(),
        }
        originals = set(app.cache.iterdir())
        before = {p: identity(p, data) for p, data in existing.items()}
        clean_exit = stop_during_upload(app, originals)
        check(before == {p: identity(p, data) for p, data in existing.items()},
              "SIGTERM replaced an existing file")
    # A fresh manager for each case: the idle connection and the unfinished
    # header must each drain correctly without an active upload to wake them.
    for partial in (False, True):
        with manager(binary, root) as restarted:
            stop_before_handler(restarted, previous, partial)
        check(before == {p: identity(p, data) for p, data in existing.items()},
              "restart replaced an existing file")
        check(clean_exit, "SIGTERM left a new staging file before restart")
        check(set(restarted.cache.iterdir()) == originals, "cache inventory changed across restart")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manager", type=Path, help="trusted Linux manager built from this checkout")
    args = parser.parse_args()
    check(os.geteuid() != 0, "run as a non-root user")
    binary = args.manager.resolve(strict=True)
    check(binary.is_file() and os.access(binary, os.X_OK), "expected a trusted manager binary")
    with tempfile.TemporaryDirectory(prefix="router-cache-stop-") as directory:
        exercise(binary, Path(directory))
    print("PASS: one SIGTERM per manager during 1 MiB upload, idle preconnect and partial header;"
          " original cache, key and unrelated partial retained")


def stop(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, stop)
    try:
        main()
    except Exception as exc:
        sys.exit("FAIL: " + (str(exc) if type(exc) is RuntimeError else type(exc).__name__))
