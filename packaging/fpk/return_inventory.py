"""Pin the reviewed build before signing, then diff the returned FPK payload.

No signing, trust decision, evidence ingestion, installation or helper export.
Only work in an independently trusted, read-only checkout and toolchain.
"""
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import helper_pair as hp
from helper_pair import fpk, need

USAGE = """return_inventory.py before TREE TARGET HANDOFF_TAR HANDOFF_SHA256 MANAGER_SHA256
return_inventory.py after  TREE TARGET HANDOFF_TAR HANDOFF_SHA256 MANAGER_SHA256 BEFORE_SHA256 RETURNED_FPK PACKAGE_SHA256 CERTIFICATE_FILE_SHA256"""
NO_TRUST = {"signatureVerified": False, "platformApproved": False, "installationVerified": False,
            "workerEnrollmentVerified": False, "lifecycleVerified": False,
            "bridgeVerified": False, "withdrawalVerified": False, "forwardingVerified": False,
            "releaseAuthorized": False}


def pinned(path, expected, limit=fpk.LIMIT):
    need(Path(path).is_absolute(), "absolute_paths_required")
    raw = hp.read(Path(path), limit, private=False)
    need(fpk.digest(raw) == expected, "file_pin_mismatch")
    return raw


def inventory(work, tree, target, archive, tested_manager):
    stage = fpk.files(archive, fpk.HANDOFF, handoff=True)
    meta = fpk.strict_manifest(stage["manifest"])
    need("checksum" not in meta, "unexpected_handoff_checksum")
    need(hp.version(target) >= hp.version(meta["os_min_version"]), "target_too_old")
    manager = stage["app/" + fpk.BINARY]
    need(fpk.digest(manager) == tested_manager, "untested_manager")
    inputs, go, binaries = hp.rebuild(work, tree, True, inventory=True)
    need(tuple(binaries) == hp.INVENTORY_TOOLS and binaries[hp.MANAGER] == manager, "different_rebuild")
    fpk.verify_contents({name: stage[name] for name in fpk.OUTER},
                        {name: stage["app/" + name] for name in fpk.INNER},
                        rebuilt_tools={k: binaries[k] for k in hp.kit.TOOLS})
    # Alignments are allowed on the fnpack return, never on the initial input.
    need(stage["manifest"] == (hp.HERE / "src/manifest").read_bytes(), "different_source_manifest")
    digests = {name: fpk.digest(raw) for name, raw in binaries.items()}
    kit_sha = fpk.digest(stage["app/" + fpk.KIT])
    need(hp.distinct([fpk.digest(archive), inputs, kit_sha, *digests.values()]), "duplicate_build_digest")
    return {"schema": "fnos-handoff-inventory/v3", "status": "source_bytes_only", **NO_TRUST,
            "tree": tree, "target": target, "go": go, "profile": "linux-amd64-v1-static",
            "app": meta["appname"], "version": meta["version"], "inputsSha256": inputs,
            "handoffSha256": fpk.digest(archive), "managerSha256": digests.pop(hp.MANAGER),
            "operatorKitSha256": kit_sha, "bundledToolSha256": digests}


def check(args):
    action, tree, target, handoff, handoff_sha, manager_sha, *extra = args
    need(0 < os.getuid() == os.geteuid() and 0 < os.getgid() == os.getegid(), "nonroot_required")
    need(hp.pin(tree, 40) and hp.distinct([handoff_sha, manager_sha, *extra[:1], *extra[2:]]),
         "invalid_or_duplicate_pins")
    archive = pinned(handoff, handoff_sha, fpk.APP_LIMIT)
    if action == "after":
        before_sha, package, package_sha, certificate_sha = extra
        returned = pinned(package, package_sha)
    with tempfile.TemporaryDirectory(prefix="fnos-inventory.") as temp:
        before = inventory(Path(temp).resolve(), tree, target, archive, manager_sha)
    if action == "before":
        return before
    # Recompute the entire first report. No caller-submitted JSON and no
    # debug-package attestation is accepted in place of a matching rebuild.
    need(fpk.digest(hp.canonical(before)) == before_sha, "changed_build_or_target")
    need(fpk.compare(archive, returned, manager_sha, certificate_sha) == before["version"],
         "different_package_version")
    return {**before, "schema": "fnos-return-inventory/v3", "status": "returned_payload_only",
            "beforeSha256": before_sha, "packageSha256": package_sha, "certificateFileSha256": certificate_sha}


def main(args):
    if not args or len(args) != {"before": 6, "after": 10}.get(args[0]):
        print(USAGE, file=sys.stderr)
        return 2
    os.umask(0o077)
    try:
        report = check(args)
    except (hp.Hold, SystemExit, OSError, ValueError, KeyError, TypeError, RecursionError,
            subprocess.SubprocessError, tarfile.TarError, zlib.error) as exc:
        # No path, archive field, or foreign stderr should enter logs.
        reason = str(exc) if isinstance(exc, hp.Hold) else "invalid_data_or_build_failed"
        print(hp.canonical({"status": "hold", "reason": reason, **NO_TRUST}).decode("ascii"), end="")
        return 3
    print(hp.canonical(report).decode("ascii"), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
