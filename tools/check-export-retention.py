#!/usr/bin/env python3
"""Opt-in KVM demo regression. Keeps all synthetic exports and the private demo directory.

Use an ordinary account and a trusted local manager build. No real VM, customer
archive, NAS, host probe, external address or existing manager state is accepted.
"""

import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
import re
import runpy
import shutil
import signal
import stat
import sys
import tarfile
import tempfile
from pathlib import Path

preview = runpy.run_path(str(Path(__file__).resolve().with_name("check-preview.py")))
demo, check, sample = preview["demo"], preview["check"], preview["sample"]
LIMIT = 80


def private_file(path, size):
    info = path.lstat()
    check(path.resolve() == path and stat.S_ISREG(info.st_mode)
          and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
          and info.st_uid == os.geteuid() and info.st_size == size,
          "expected a private, complete demo file")
    return info


def modified_at(nanoseconds):
    # Match the manager's UTC file mtime, including sub-microsecond precision.
    seconds, nanos = divmod(nanoseconds, 1_000_000_000)
    stamp = datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc)
    fraction = f".{nanos:09d}".rstrip("0").rstrip(".")
    return stamp.strftime("%Y-%m-%dT%H:%M:%S") + fraction + "Z"


def verify_payload(data, source, marker):
    # A fresh timestamp alone changes the compressed bytes. Independently read
    # this 4 KiB fixture in memory, never extract files or accept user archives.
    check(len(data) <= 65536, "unexpected demo archive size")
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as stream:
        raw = stream.read(32769)
    check(len(raw) <= 32768, "unexpected expanded demo archive size")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        members = archive.getmembers()
        check([m.name for m in members] == ["manifest.json", "SHA256SUMS", "disk0.raw"]
              and all(m.isfile() and not m.issparse() and 0 < m.size <= len(raw) for m in members),
              "unexpected demo archive members")
        manifest, sums, disk = (archive.extractfile(m).read() for m in members)
    check(disk == marker, "demo archive contains the wrong disk bytes")
    disk_sha = hashlib.sha256(marker).hexdigest()
    manifest_sha = hashlib.sha256(manifest).hexdigest()
    check(sums == f"{manifest_sha}  manifest.json\n{disk_sha}  disk0.raw\n".encode("ascii"),
          "demo archive checksum mismatch")
    meta = json.loads(manifest)
    check(meta["sourceId"] == source and meta["requiresNetworkReview"] is True
          and meta["version"] == 1 and meta["arch"] == "x86_64"
          and meta["files"] == [{"name": "disk0.raw", "size": len(marker), "sha256": disk_sha}],
          "unexpected demo manifest or restore policy")


def verify_archives(app, originals):
    directory = app.root / "exports"
    check(set(directory.glob("*.fnrb")) == {directory / (key + ".fnrb") for key in originals}
          and not any(directory.glob("*.partial")),
          "unexpected export set or unfinished write")
    first = next(iter(originals))
    app.api("exports/" + first, status=401, key="")
    app.api("exports", status=401, key="")
    expected = []
    for key, data in originals.items():
        path = directory / (key + ".fnrb")
        info = private_file(path, len(data))
        check(path.read_bytes() == data, "export file changed")
        check(app.api("exports/" + key) == data, "download differs from original")
        expected.append((-info.st_mtime_ns, key, len(data)))
    rows = [{"id": key, "sizeBytes": size, "modifiedAt": modified_at(-mtime)}
            for mtime, key, size in sorted(expected)]
    listing = app.api("exports")
    check(listing == {"exports": rows, "limit": LIMIT, "truncated": False},
          "unexpected export list, fields, order or modification times")
    return listing


def at_capacity(app, endpoint):
    reply = app.api(endpoint, {}, status=409)
    check("导出保留已达上限" in reply.get("error", ""), "missing retention limit notice")


def run(binary, root):
    originals = {}
    with demo(binary, root, "kvm") as app:
        check(app.api("exports") == {"exports": [], "limit": LIMIT, "truncated": False},
              "unexpected initial export list")
        config = dict(sample(app), imageId="istoreos-x86-64")
        app.job("instances", config)
        source = app.only_instance("stopped")["id"]
        check(re.fullmatch(r"router-[a-f0-9]{10}", source), "unexpected demo instance ID")
        endpoint = f"instances/{source}/export"
        disk = root / "instances" / source / "disk0.raw"
        for index in range(LIMIT):
            # Unique synthetic contents catch a response for the wrong saved ID.
            private_file(disk, 4096)
            marker = bytes([index + 1]) * 4096
            disk.write_bytes(marker)
            key = app.job(endpoint, {})
            check(re.fullmatch(r"[a-f0-9]{24}", key) and key not in originals,
                  "invalid or reused export ID")
            data = app.api("exports/" + key)
            verify_payload(data, source, marker)
            originals[key] = data
        at_capacity(app, endpoint)
        # Retained exports must not occupy the work queue indefinitely.
        app.job("instances", dict(config, name="第二个本机演示"))
        views = app.api("instances")["instances"]
        check(len({item["config"]["id"] for item in views}) == len(views) == 2
              and all(item["state"] == "stopped" and not item["connected"] for item in views),
              "unrelated demo creation failed or started a guest")
        before_restart = verify_archives(app, originals)
    with demo(binary, root, "kvm") as restarted:
        check(restarted.key == app.key, "demo key changed on restart")
        at_capacity(restarted, endpoint)
        # Completed job metadata may be gone. Retrieval must work directly by export ID.
        check(verify_archives(restarted, originals) == before_restart, "export list changed on restart")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="trusted router-manager build")
    parser.add_argument("--work-dir", required=True, type=Path,
                        help="existing private 0700 parent; a new demo subdirectory will be retained")
    args = parser.parse_args()
    check(os.geteuid() != 0 and os.geteuid() == os.getuid(), "use an unprivileged account")
    binary = args.binary.resolve(strict=True)
    check(binary.is_file() and os.access(binary, os.X_OK), "expected an executable manager build")
    parent = args.work_dir.absolute()
    info = parent.lstat()
    check(parent.resolve() == parent and stat.S_ISDIR(info.st_mode)
          and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
          "expected an owned 0700 directory without symlinks")
    check(shutil.disk_usage(parent).free >= 16 << 20, "need 16 MiB of free space")
    root = Path(tempfile.mkdtemp(prefix="router-exports-", dir=parent))
    print(f"Keeping {root.name} in --work-dir, including a private demo key. Do not publish.", flush=True)
    run(binary, root)
    print(f"PASS: {LIMIT} synthetic exports retained; list, limit, unrelated work and restart verified")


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
