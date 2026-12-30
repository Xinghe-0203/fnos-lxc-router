"""Check the manual FPK against a reviewed handoff and independent digests.

Only byte correspondence is checked, never signature authenticity, an admin
grant, device compatibility, installation, runtime readiness or release status.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile
import zlib

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import compare_return as gate
import manual_profile
import verify
from verify import require


def stock_source():
    source = {}
    for name in verify.OUTER:
        if name.endswith(".PNG"):
            source[name] = (ROOT / "assets" / (name[:-4] + ".png")).read_bytes()
            continue
        path = ROOT / "src" / name
        source[name] = path.read_bytes() if path.is_file() else b"#!/bin/bash\nexit 0\n"
    return source


def compare(reviewed, returned, pins, *, local):
    # The selected mode never comes from the candidate itself. No stock
    # helper pairing or previous install can approve these two new ELFs.
    files = gate.files(reviewed, gate.HANDOFF | verify.MANUAL_COMMANDS, handoff=True, manual=True)
    app = {n: files["app/" + n] for n in verify.INNER}
    ctl, svc = (files["cmd/router-root-" + n] for n in ("ctl", "service"))
    for name, data in (("manager", app[verify.BINARY]), ("controller", ctl), ("service", svc)):
        require(gate.digest(data) == pins[name], f"{name} SHA-256 mismatch")
    source = stock_source()
    verify.verify_contents(source, app)
    expected = manual_profile.derive(source, ctl, svc)
    require(all(files[n] == expected[n] for n in expected), "manual handoff differs from source")
    names = set(expected) | {"app.tgz"}
    outer = gate.files(gate.gunzip(returned, manual_bytes=len(ctl) + len(svc)),
                       names if local else names | gate.INFO, manual=True)
    if not local:
        require(gate.digest(outer.pop(gate.CERT)) == pins["certificate"], "certificate SHA-256 mismatch")
        for name in gate.INFO - {gate.CERT}:
            gate.check_metadata_json(outer.pop(name))
    blob = outer.pop("app.tgz")
    meta = gate.strict_manifest(outer["manifest"])
    require(meta.get("checksum") == hashlib.md5(blob, usedforsecurity=False).hexdigest(),
            "fnpack checksum mismatch")
    inner = gate.files(gate.gunzip(blob, app=True), verify.INNER | verify.CONFIG)
    for name in verify.CONFIG:
        require(inner.pop(name) == expected[name], "conflicting inner privilege or resource")
    manual_profile.validate((outer, inner), expected, app)
    return meta["version"]


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("handoff")
    cli.add_argument("package")
    for name in ("handoff", "package", "manager", "controller", "service"):
        cli.add_argument(f"--{name}-sha256", required=True)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--certificate-sha256", help="independently approved certificate file hash")
    mode.add_argument("--local-unsigned", action="store_true", help="local debug FPK with NO platform records")
    args = cli.parse_args()
    pins = {k.removesuffix("_sha256"): v for k, v in vars(args).items()
            if k.endswith("_sha256") and v is not None}
    require(all(re.fullmatch("[0-9a-f]{64}", v) for v in pins.values()), "expected lowercase SHA-256 digests")
    version = compare(gate.read_pinned(args.handoff, pins["handoff"], "handoff"),
                      gate.read_pinned(args.package, pins["package"], "package"), pins,
                      local=args.local_unsigned)
    print(json.dumps({"app": "fnos-router", "version": version, "profile": "manual-admin",
                      "sha256": pins, "result": "local_unsigned_match_only" if args.local_unsigned
                      else "manual_payload_match_only", "signature_verified": False,
                      "platform_accepted": False, "lifecycle_verified": False, "gateway_verified": False,
                      "bridge_verified": False, "release_authorized": False}, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, tarfile.TarError, zlib.error, RecursionError, KeyError, TypeError):
        sys.exit("invalid or unreadable manual profile candidate")
