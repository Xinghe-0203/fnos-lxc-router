#!/usr/bin/env python3
"""Read back a detached manager-only 0.1.8 copy. Never runs an installer or issues a stop receipt."""

from contextlib import ExitStack
import hashlib
import hmac
import json
import os
import re
import stat
import sys


# This is the historical disk layout, not the current downloadable catalog.
SLOTS = {
    "openwrt-rootfs-x86-64": "tar.gz", "local-rootfs-x86-64": "tar.gz",
    "istoreos-x86-64": "img.gz", "istoreos-24-x86-64": "img.gz",
    "local-x86-64": "img.gz", "local-raw-x86-64": "img",
    "openclash-ipk": "ipk", "openclash-apk": "apk",
}
LIMIT_MIB = {"tar.gz": 512, "img.gz": 512, "img": 8192, "ipk": 32, "apk": 32}
EMPTY = ("instances", "jobs", "exports")
MAX_MANIFEST = 4096


class Hold(Exception):
    """Only constant reason codes; never echo paths, keys, or digests."""


def require(ok, reason):
    if not ok:
        raise Hold(reason)


def pin(s):
    return type(s) is str and re.fullmatch("[0-9a-f]{64}", s) and s != "0" * 64


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate_field")
    return obj


def inventory(stream, expected):
    data = stream.read(MAX_MANIFEST + 1)
    require(data and len(data) <= MAX_MANIFEST and stream.read(1) == b""
            and hashlib.sha256(data).hexdigest() == expected,
            "inventory_pin_mismatch")
    try:
        rows = json.loads(data.decode("ascii"), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise Hold("invalid_inventory") from None
    require(type(rows) is list and 1 <= len(rows) <= len(SLOTS), "invalid_inventory")
    seen, blobs, pointers = set(), {}, {}
    for row in rows:
        require(type(row) is dict and set(row) == {"id", "size", "sha256"}, "invalid_inventory")
        slot, size, digest = row["id"], row["size"], row["sha256"]
        require(type(slot) is str and slot in SLOTS and slot not in seen and pin(digest),
                "invalid_inventory")
        suffix = SLOTS[slot]
        require(type(size) is int and 0 < size <= LIMIT_MIB[suffix] << 20, "invalid_inventory")
        seen.add(slot)
        blobs[f"{slot}-{digest}.{suffix}"] = size, digest
        if slot.startswith("local-"):
            pointers[slot + ".current"] = digest.encode("ascii")
    return blobs, pointers


def stamp(st, ancestor=False):
    identity = st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid
    if ancestor:  # Unrelated entries (e.g. under /tmp) need not stay frozen.
        return identity
    return identity + (st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def child(stack, parent, name, kind="file"):
    # Only one component relative to an already pinned directory. Keep each
    # descriptor and recheck both it and its name after hashing all payloads.
    before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    ancestor = kind == "parent"
    flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME
    if ancestor:
        require(stat.S_ISDIR(before.st_mode) and before.st_uid in (0, os.geteuid())
                and (not before.st_mode & 0o022 or before.st_mode & stat.S_ISVTX),
                "unsafe_parent")
        flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_PATH
    else:
        require(before.st_uid == os.geteuid(), "unsafe_owner")
        if kind == "dir":
            require(stat.S_ISDIR(before.st_mode) and stat.S_IMODE(before.st_mode) in (0o500, 0o700),
                    "unsafe_directory")
            flags |= os.O_DIRECTORY
        else:
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and stat.S_IMODE(before.st_mode) in (0o400, 0o600), "unsafe_file")
    if kind == "metadata":
        # Do not open old runtime files, even read-only.
        def recheck_name():
            require(stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) == stamp(before),
                    "changed_during_check")

        stack.callback(recheck_name)
        return
    fd = os.open(name, flags, dir_fd=parent)
    stack.callback(os.close, fd)
    original = stamp(before, ancestor)

    def check():
        require(stamp(os.fstat(fd), ancestor) == original
                and stamp(os.stat(name, dir_fd=parent, follow_symlinks=False), ancestor) == original,
                "changed_during_check")

    check()
    stack.callback(check)
    return fd


def external(stack, path, kind):
    parts = path.split("/")
    require(2 <= len(parts) <= 33 and not parts[0] and all(p not in ("", ".", "..") for p in parts[1:])
            and not any(c in path for c in "\r\n\0"), "invalid_path")
    fd = child(stack, None, "/", "parent")
    for name in parts[1:-1]:
        fd = child(stack, fd, name, "parent")
    return child(stack, fd, parts[-1], kind)


def exact_entries(fd, expected):
    remaining = set(expected)
    with os.scandir(fd) as entries:
        for entry in entries:
            require(entry.name in remaining, "unexpected_entry")
            remaining.remove(entry.name)
    require(not remaining, "missing_entry")


def small(fd, maximum):
    length = os.fstat(fd).st_size
    require(0 < length <= maximum, "invalid_length")
    value = os.read(fd, length + 1)
    require(len(value) == length and not os.read(fd, 1), "short_read")
    return value


def verify(copy, original, blobs, pointers):
    # Reject known installation paths for either argument. This cannot prove
    # where a detached copy came from, or detect arbitrary bind-mount aliases.
    for path in (copy + "/", original):
        require("/@appdata/fnos-router/" not in path and "/fnos-router/var/" not in path,
                "detached_copy_required")
    require(not original.startswith(copy + "/"), "independent_key_required")
    with ExitStack() as stack:
        root = external(stack, copy, "dir")
        exact_entries(root, {*EMPTY, "management.key", ".manager", "downloads"})
        for name in EMPTY:
            exact_entries(child(stack, root, name, "dir"), ())
        # Inspect only the old runtime metadata. Never open the lock or log;
        # a missing PID cannot establish shutdown or drained background work.
        state = child(stack, root, ".manager", "dir")
        exact_entries(state, {"lock", "manager.log"})
        for name in ("lock", "manager.log"):
            child(stack, state, name, "metadata")
        cache = child(stack, root, "downloads", "dir")
        exact_entries(cache, blobs.keys() | pointers.keys())

        saved = external(stack, original, "file")
        restored = child(stack, root, "management.key")
        require(not os.path.samestat(os.fstat(saved), os.fstat(restored)), "independent_key_required")
        key = small(saved, 129)
        require(re.fullmatch(rb"[A-Za-z0-9_-]{32,128}\n?", key)
                and hmac.compare_digest(key, small(restored, 129)), "key_mismatch")
        for name, digest in pointers.items():
            require(small(child(stack, cache, name), 64) == digest, "pointer_mismatch")
        for name, (size, digest) in blobs.items():
            fd = child(stack, cache, name)
            require(os.fstat(fd).st_size == size, "size_mismatch")
            remaining, checksum = size, hashlib.sha256()
            while remaining:
                chunk = os.read(fd, min(remaining, 1 << 20))
                require(chunk, "short_read")
                checksum.update(chunk)
                remaining -= len(chunk)
            require(not os.read(fd, 1) and checksum.hexdigest() == digest, "cache_mismatch")


def main(args, stream):
    if len(args) != 4 or args[0] != "--offline-copy" or not pin(args[3]):
        print("usage: check-legacy-copy.py --offline-copy COPY ORIGINAL_KEY_FILE PINS_SHA256 < pins.json",
              file=sys.stderr)
        return 2
    report = {"upgradeAuthorized": False, "shutdownVerified": False, "restoreVerified": False}
    try:
        require(sys.platform == "linux" and os.getuid() == os.geteuid() != 0
                and os.getgid() == os.getegid() != 0, "ordinary_linux_account_required")
        blobs, pointers = inventory(stream, args[3])
        verify(args[1], args[2], blobs, pointers)
    except (Hold, OSError, ValueError) as exc:
        print(json.dumps(dict(report, status="hold", reason=str(exc) if isinstance(exc, Hold) else "read_error")))
        return 3
    print(json.dumps(dict(report, status="key_and_cache_bytes_match_only", cacheCount=len(blobs))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], sys.stdin.buffer))
