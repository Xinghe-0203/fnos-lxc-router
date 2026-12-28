"""Compare returned FPK payloads with an independently approved signer handoff.

This offline consistency check never signs, installs, unpacks to disk, or decides
whether a certificate, signature, package owner, or target system is trusted.
"""
import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tarfile
import zlib

from verify import (BINARY, CONFIG, INNER, KIT, MANUAL_COMMANDS, OUTER, SCRIPTS, manifest, member_limit,
                    parent_dirs, require, verify_contents)

HANDOFF = OUTER | {"app/" + name for name in INNER}
CERT = "META-INF/developer.crt"
INFO = {"META-INF/checksums.json", "META-INF/signature.json", CERT}
LIMIT = 32 * 1024 * 1024
# The handoff, inner application and manual outer tar have a hard ceiling.
APP_LIMIT = 80 * 1024 * 1024
BLOCK = tarfile.BLOCKSIZE


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def read_pinned(path, expected, label):
    # Do not hash one opening of a path and then parse a different opening.
    limit = APP_LIMIT if label == "handoff" else LIMIT
    before = os.lstat(path)
    require(stat.S_ISREG(before.st_mode), f"{label}: regular file required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and os.path.samestat(before, info)
                and 0 < info.st_size <= limit, f"{label}: changed or oversized input")
        data = source.read(limit + 1)
    require(len(data) == info.st_size and digest(data) == expected, f"{label}: SHA-256 mismatch")
    return data


def gunzip(data, *, app=False, manual_bytes=0):
    # Exactly one bounded gzip stream. No transparent concatenation or other codecs.
    # Only the manual profile has two separately pinned executables in
    # addition to the stock outer payload. Never size from returned headers.
    require(manual_bytes >= 0 and not (manual_bytes and app), "invalid outer size allowance")
    limit = APP_LIMIT if app else min(LIMIT + manual_bytes, APP_LIMIT)
    stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
    body = stream.decompress(data, limit + 1)
    require(len(body) <= limit and stream.eof and not stream.unused_data,
            "gzip size, truncation or trailing bytes")
    return body


def files(body, expected, handoff=False, *, manual=False):
    """Only the short-name USTAR subset emitted by our handoff and fnpack 1.3.4.

    Walk physical headers, not just logical members: no extension, sparse or
    hidden post-EOF records. Reject unknown input before allocating a member.
    """
    require(len(body) % BLOCK == 0, "partial tar block")
    directories = parent_dirs(expected)
    if handoff:
        directories.add(".")
    seen, result = set(), {}
    offset = 0
    while offset < len(body):
        block = body[offset:offset + BLOCK]
        if not any(block):
            break
        require(block[257:265] == b"ustar\x0000" and not any(block[345:500]),
                "unsupported tar dialect or long name")
        entry = tarfile.TarInfo.frombuf(block, "ascii", "strict")
        require(entry.type in (tarfile.REGTYPE, tarfile.DIRTYPE) and not entry.linkname,
                "unsupported tar entry")
        raw = block[:100].rstrip(b"\0").decode("ascii")
        if handoff:
            require(raw.startswith("./"), "noncanonical handoff name")
            raw = raw[2:] or "."
        name = raw.removesuffix("/") if entry.isdir() else raw
        require(name not in seen and name in (directories if entry.isdir() else expected),
                "duplicate or unexpected tar member")
        seen.add(name)
        if entry.isdir():
            modes = {0o700} if name == "." else {0o755}
            if name == "META-INF":
                modes.add(0o700)
            require(entry.size == 0 and entry.mode in modes, "unexpected directory mode or size")
        else:
            executable = (name in SCRIPTS or name in (BINARY, "app/" + BINARY) or
                          (manual and name in MANUAL_COMMANDS))
            modes = {0o755} if executable else {0o644}
            if name in INFO:
                modes.update({0o400, 0o444, 0o600})
            require(entry.mode in modes and 0 < entry.size <= member_limit(name, manual=manual),
                    "unexpected file mode or size")
        start = offset + BLOCK
        end = start + entry.size
        offset = ((end + BLOCK - 1) // BLOCK) * BLOCK
        require(offset <= len(body) and not any(body[end:offset]), "invalid tar length or padding")
        if not entry.isdir():
            result[name] = body[start:end]
    require(len(body) - offset >= BLOCK * 2 and not any(body[offset:]), "invalid tar terminator")
    require(set(result) == expected, "missing required tar members")
    return result


def strict_manifest(raw):
    # fnpack aligns keys with spaces and adds the app.tgz checksum. No other
    # normalization (e.g. invisible separators or stripped control characters).
    require(len(raw) <= 16 * 1024 and raw.endswith(b"\n"), "unexpected manifest syntax")
    for line in raw[:-1].decode("utf-8").split("\n"):
        match = re.fullmatch(r"[a-z][a-z0-9_]{0,63} += ([^\x00-\x1f\x7f-\x9f\u2028\u2029]+)", line)
        require(match and match[1] == match[1].strip(), "unexpected manifest syntax")
    return manifest(raw)


def check_metadata_json(raw):
    # JSON syntax only: reject ambiguous duplicate keys/non-JSON numbers.
    # Do not try to reconstruct an undocumented platform signature schema.
    def keys(pairs):
        require(len(pairs) == len(dict(pairs)), "duplicate platform metadata keys")
        return None

    def invalid_number(_):
        raise ValueError("invalid JSON number")

    require(raw.strip(), "empty platform metadata")
    json.loads(raw.decode("utf-8"), object_pairs_hook=keys, parse_constant=invalid_number)


def compare(reviewed, returned, manager_sha, certificate_sha):
    stage = files(reviewed, HANDOFF, handoff=True)
    expected = {name: stage[name] for name in OUTER}
    app = {name: stage["app/" + name] for name in INNER}
    require(digest(app[BINARY]) == manager_sha, "manager SHA-256 mismatch")
    original = strict_manifest(expected["manifest"])
    require("checksum" not in original, "unexpected handoff checksum")
    verify_contents(expected, app)

    outer = files(gunzip(returned), OUTER | INFO | {"app.tgz"})
    require(digest(outer.pop(CERT)) == certificate_sha, "certificate file SHA-256 mismatch")
    # These are opaque platform records, NOT a signature check. Never rely on
    # their statements to select, skip or validate any application file.
    for name in INFO - {CERT}:
        check_metadata_json(outer.pop(name))

    packed = outer.pop("app.tgz")
    final = strict_manifest(outer.pop("manifest"))
    require(final.pop("checksum", None) == hashlib.md5(packed, usedforsecurity=False).hexdigest(),
            "fnpack format checksum mismatch")
    require(final == original, "returned manifest differs from handoff")
    expected.pop("manifest")
    require(outer == expected, "returned outer payload differs from handoff")
    nested = files(gunzip(packed, app=True), INNER | CONFIG)
    for name in CONFIG:
        require(nested.pop(name) == expected[name], "conflicting packaged configuration")
    require(nested == app, "returned application differs from handoff")
    return original["version"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("handoff", help="approved --prepare-signer tar")
    parser.add_argument("package", help="returned fnpack FPK (not a debug --nosign build)")
    for label in ("handoff", "package", "manager", "certificate"):
        parser.add_argument(f"--{label}-sha256", required=True,
                            help=f"independently recorded {label} file SHA-256, lowercase hex")
    args = parser.parse_args()
    pins = {key: value for key, value in vars(args).items() if key.endswith("_sha256")}
    require(all(re.fullmatch("[0-9a-f]{64}", value) for value in pins.values()),
            "expected four 64-character lowercase SHA-256 values")
    version = compare(read_pinned(args.handoff, args.handoff_sha256, "handoff"),
                      read_pinned(args.package, args.package_sha256, "package"),
                      args.manager_sha256, args.certificate_sha256)
    print(json.dumps({**pins, "app": "fnos-router", "version": version,
                      "result": "payload_match_only", "signature_verified": False,
                      "platform_accepted": False, "release_authorized": False}, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, tarfile.TarError, zlib.error, RecursionError, KeyError, TypeError):
        sys.exit("invalid or unreadable candidate data")
