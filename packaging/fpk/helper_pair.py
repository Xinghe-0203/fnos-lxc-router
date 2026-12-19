"""Offline lab-only pairing for a debug FPK and its separately reviewed helpers.

No installer, listener, host probe, package execution, signing or release decision.
Use only a trusted local checkout/toolchain and independently acquired pins.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import compare_return as fpk
import operator_kit as kit

MANAGER, REVIEW, OBSERVER = "router-manager", "router-lxc-review", "router-lxc-acceptance"
SEED = "router-lxc-seed"
TOOLS = (MANAGER, REVIEW, OBSERVER)
# All first-party operator bytes travel in one inert file. This must not
# expand either debug pair's export scope or enroll the reference OVS worker.
INVENTORY_TOOLS = (MANAGER, *kit.TOOLS)
FILES = {"pair.json", REVIEW, OBSERVER}
FRESH_SCHEMA = "fnos-helper-pair/fresh-v1"
SEED_PROOFS = {"approvedSeedSource", "separateSeedInstall", "seedInspect", "seedPrepare", "seedVerify"}
EVIDENCE = {"launch.json", "trace.jsonl", "witness.json"}
ZERO = "0000000000000000"
PROOFS = {"targetSupport", "appCenterInstall", "approvedHelperSource", "separateRootInstall",
          "webProcess", "ordinaryDenied", "ordinaryWithKeyDenied", "anonymousDenied",
          "adminWithoutKeyDenied", "adminDesktop", "nonRootHelperDenied", "unixPeerChecks",
          "independentTTY", "sourcePreparation", "nativeReadback"}
ACCESS = {"anonymous": "denied", "ordinary": "denied", "ordinaryWithKey": "denied",
          "adminWithoutKey": "denied", "adminWithKey": "desktop", "nonRootHelper": "denied",
          "submission": "fnos-gateway", "confirmation": "separate-tty"}
USAGE = """helper_pair.py inspect-kit TREE TARGET_VERSION FPK FPK_SHA256
helper_pair.py export TREE TARGET_VERSION FPK FPK_SHA256 NEW_PRIVATE_DIR
helper_pair.py check  TREE TARGET_VERSION FPK FPK_SHA256 PRIVATE_DIR APPROVED_PAIR_SHA256
helper_pair.py audit  TREE TARGET_VERSION FPK FPK_SHA256 PRIVATE_DIR APPROVED_PAIR_SHA256 EVIDENCE_DIR LAUNCH_SHA256 WITNESS_SHA256 RECIPE_SHA256
For first disk preparation use export-fresh, check-fresh, audit-fresh with the same arguments."""


class Hold(Exception):
    pass


def need(condition, reason):
    if not condition:
        raise Hold(reason)


def canonical(data):
    return (json.dumps(data, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n").encode()


def pin(value, size=64):
    return type(value) is str and bool(re.fullmatch("[a-f0-9]{" + str(size) + "}", value) and value.strip("0"))


def distinct(values):
    values = list(values)
    return all(pin(v) for v in values) and len(set(values)) == len(values)


def version(text):
    need(re.fullmatch(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}", text), "invalid_version")
    return tuple(map(int, text.split(".")))


def directory(path, names=None):
    info = path.lstat()
    need(path.resolve(strict=True) == path and info.st_uid == os.geteuid() and
         info.st_mode == stat.S_IFDIR | 0o700, "private_directory_required")
    if names is not None:
        need({p.name for p in path.iterdir()} == names, "unexpected_directory_contents")


def read(path, limit, private=True):
    def identity(st):
        return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid, st.st_gid,
                st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= limit and
         not before.st_mode & (0o7000 | 0o111 | 0o022) and path.resolve(strict=True) == path and
         (not private or before.st_mode == stat.S_IFREG | 0o600 and before.st_uid == os.geteuid()),
         "unsafe_artifact")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        need(identity(os.fstat(stream.fileno())) == identity(before), "artifact_changed")
        data = stream.read(limit + 1)
        need(len(data) == before.st_size and identity(os.fstat(stream.fileno())) ==
             identity(before) == identity(path.lstat()), "artifact_changed")
    return data


def command(argv, cwd, env, data=b""):
    return subprocess.run(argv, cwd=cwd, env=env, input=data, timeout=180, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout


def snapshot(tree, dest, env, fresh=False, *, inventory=False):
    """Read exact tracked blobs. No checkout, untracked embeds, filters or project scripts."""
    git = ["/usr/bin/git", "--no-optional-locks", "--no-replace-objects"]
    paths = ["go.mod", "internal", *(f"cmd/{t}" for t in TOOLS), "packaging/fpk/src",
             "packaging/fpk/assets", "packaging/fpk/verify.py", "packaging/fpk/compare_return.py",
             "packaging/fpk/operator_kit.py"]
    if fresh:
        paths.extend(["cmd/" + SEED, "packaging/fpk/helper_pair.py"])
    if inventory:
        need(fresh, "incomplete_inventory")
        paths.extend("cmd/" + name for name in INVENTORY_TOOLS if name not in (*TOOLS, SEED))
        paths.extend("packaging/fpk/" + name for name in ("build.sh", "smoke.sh", "return_inventory.py"))
    need(command(git + ["cat-file", "-t", tree], ROOT, env) == b"tree\n", "expected_tree")
    listing = command(git + ["ls-tree", "-rlz", tree, "--", *paths], ROOT, env)
    entries = {}
    for line in listing.rstrip(b"\0").split(b"\0"):
        meta, name = line.split(b"\t", 1)
        mode, kind, oid, size = meta.split()
        path = name.decode("ascii")
        need(mode in (b"100644", b"100755") and kind == b"blob" and path not in entries and
             re.fullmatch("[a-zA-Z0-9._/-]+", path) and not {"", ".", ".."}.intersection(path.split("/")) and
             any(path == prefix or path.startswith(prefix + "/") for prefix in paths),
             "invalid_source_entry")
        entries[path] = oid, int(size)
    need(1 <= len(entries) <= 4096 and sum(size for _, size in entries.values()) <= 32 << 20,
         "oversized_source")
    ids = b"".join(oid + b"\n" for oid, _ in entries.values())
    contents = io.BytesIO(command(git + ["cat-file", "--batch"], ROOT, env, ids))
    hashes = {}
    for name, (oid, size) in entries.items():
        need(contents.readline() == oid + b" blob %d\n" % size, "unexpected_source_object")
        content = contents.read(size)
        need(len(content) == size and contents.read(1) == b"\n", "incomplete_source")
        hashes[name] = fpk.digest(content)
        if name.startswith("packaging/"):
            local = ROOT / name
            need(local.resolve(strict=True) == local and local.is_file() and
                 local.read_bytes() == content, "packaging_checkout_differs")
        else:
            item = dest / name
            item.parent.mkdir(parents=True, exist_ok=True)
            item.write_bytes(content)
    need(not contents.read(1) and "go.mod" in hashes and
         all(name in hashes for name in ("packaging/fpk/verify.py", "packaging/fpk/compare_return.py",
                                        "packaging/fpk/src/manifest")), "incomplete_source")
    if fresh:
        need("packaging/fpk/helper_pair.py" in hashes and
             any(p.startswith("cmd/" + SEED + "/") and p.endswith(".go") for p in hashes),
             "missing_fresh_source")
    if inventory:
        # The package verifier reads lifecycle files from the local trusted
        # checkout, including the fallback for deliberately absent no-op hooks.
        # Reject extra files there, even when Git itself ignores them.
        need(all(path in hashes for path in paths if path.startswith("packaging/") and
                 path not in ("packaging/fpk/src", "packaging/fpk/assets")), "missing_inventory_source")
        for subdir in ("src", "assets"):
            for item in (HERE / subdir).rglob("*"):
                need(not item.is_symlink() and (item.is_dir() or item.relative_to(ROOT).as_posix() in hashes),
                     "untracked_package_input")
    return fpk.digest(canonical(hashes))


def package(data, binaries):
    """Bounded fnpack 1.3.4 debug subset; signed returns have a different gate."""
    try:
        outer = fpk.files(fpk.gunzip(data), fpk.OUTER | {"app.tgz"})
        nested = outer.pop("app.tgz")
        meta = fpk.strict_manifest(outer["manifest"])
        need(meta.get("checksum") == hashlib.md5(nested, usedforsecurity=False).hexdigest(),
             "invalid_debug_package_checksum")
        inner = fpk.files(fpk.gunzip(nested, app=True), fpk.INNER | fpk.CONFIG)
        for name in fpk.CONFIG:
            need(inner.pop(name) == outer[name], "conflicting_config")
        need(tuple(binaries) == INVENTORY_TOOLS and inner[fpk.BINARY] == binaries[MANAGER],
             "different_manager_or_tool_set")
        fpk.verify_contents(outer, inner, rebuilt_tools={k: binaries[k] for k in kit.TOOLS})
        return meta
    except SystemExit:
        raise Hold("unexpected_debug_package") from None


def verified_inventory(work, tree, target, source, expected):
    need(pin(tree, 40) and pin(expected), "invalid_build_pin")
    data = read(source, fpk.LIMIT, private=False)
    need(fpk.digest(data) == expected, "package_pin_mismatch")
    inputs, toolchain, bins = rebuild(work, tree, True, inventory=True)
    meta = package(data, bins)
    need(version(target) >= version(meta["os_min_version"]), "target_too_old")
    need(distinct([expected, inputs, *(fpk.digest(val) for val in bins.values())]), "duplicate_build_digest")
    return meta, inputs, toolchain, bins


def inspect_kit(work, tree, target, source, expected):
    need(source.is_absolute(), "absolute_paths_required")
    meta, inputs, go, binaries = verified_inventory(work, tree, target, source, expected)
    tools = {k: binaries[k] for k in kit.TOOLS}
    return {"status": "debug_kit_bytes_only", "tree": tree, "target": target,
            "app": meta["appname"], "version": meta["version"], "go": go,
            "inputsSha256": inputs, "packageSha256": expected,
            "managerSha256": fpk.digest(binaries[MANAGER]),
            "operatorKitSha256": fpk.digest(kit.encode(binaries[MANAGER], tools)),
            "bundledToolSha256": {name: fpk.digest(data) for name, data in tools.items()},
            "signatureVerified": False, "workerEnrollmentVerified": False,
            "platformApproved": False, "installationVerified": False, "releaseAuthorized": False}


def build(work, tree, target, source, expected, fresh=False):
    meta, inputs, toolchain, all_bins = verified_inventory(work, tree, target, source, expected)
    selected = (*TOOLS, SEED) if fresh else TOOLS
    bins = {name: all_bins[name] for name in selected}
    pair = {"schema": FRESH_SCHEMA if fresh else "fnos-helper-pair/v1",
            "app": meta["appname"], "version": meta["version"],
            "target": target, "arch": "amd64", "go": toolchain, "tree": tree, "inputsSha256": inputs,
            "packageSha256": expected, "kind": "unsigned-debug-only", "profile": "linux-amd64-v1-static",
            "binaries": {key: fpk.digest(val) for key, val in bins.items()}}
    return pair, {"pair.json": canonical(pair), **{name: val for name, val in bins.items() if name != MANAGER}}


def rebuild(work, tree, fresh, *, inventory=False):
    """Build from exact tracked objects; execute none of the resulting programs."""
    need(pin(tree, 40) and (not inventory or fresh), "invalid_build_pin")
    go = shutil.which("go")
    need(go and os.path.isabs(go), "trusted_go_required")
    env = dict(PATH="/usr/bin:/bin", HOME=str(work), TMPDIR=str(work), LC_ALL="C",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_NO_LAZY_FETCH="1",
               GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0", GOENV="off", GOWORK="off",
               GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off", CGO_ENABLED="0",
               GOOS="linux", GOARCH="amd64", GOAMD64="v1")
    # Avoid stale, injected, or shared cache entries in an independent rebuild.
    env["GOCACHE"] = str(work / "cache")
    src = work / "source"
    src.mkdir()
    inputs = snapshot(tree, src, env, fresh, inventory=inventory)
    toolchain = command([go, "version"], src, env).decode("ascii").strip()
    need(re.fullmatch(r"go version go1\.[0-9]+(?:\.[0-9]+)? linux/amd64", toolchain), "unexpected_go")
    bins = {}
    tools = INVENTORY_TOOLS if inventory else TOOLS + (SEED,) if fresh else TOOLS
    for name in tools:
        exe = work / name
        command([go, "build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w",
                 "-o", str(exe), "./cmd/" + name], src, env)
        elf = command(["/usr/bin/readelf", "-hld", str(exe)], src, env)
        need(b"ELF64" in elf and b"X86-64" in elf and b"INTERP" not in elf and b"(NEEDED)" not in elf,
             "not_static_amd64")
        bins[name] = exe.read_bytes()
    return inputs, toolchain, bins


def artifacts(files):
    # Only the trusted rebuild chooses the profile, never the received directory.
    need(set(files) in (FILES, FILES | {SEED}), "unexpected_rebuild_outputs")
    return (REVIEW, OBSERVER, SEED, "pair.json") if SEED in files else (REVIEW, OBSERVER, "pair.json")


def export(directory_path, files):
    # Never reuse a directory or publish an executable helper. Write the
    # manifest last. Discard any failed export, including a failed sync.
    names = artifacts(files)
    directory(directory_path.parent)
    directory_path.mkdir(mode=0o700)
    for name in names:
        fd = os.open(directory_path / name, os.O_EXCL | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(files[name])
            f.flush()
            os.fsync(f.fileno())
    directory(directory_path, set(names))


def match(directory_path, files, expected):
    need(pin(expected) and fpk.digest(files["pair.json"]) == expected, "unapproved_pair")
    names = artifacts(files)
    directory(directory_path, set(names))
    for name in names:
        need(read(directory_path / name, fpk.LIMIT) == files[name], "pair_artifact_mismatch")


def record(data):
    def unique(pairs):
        need(len(pairs) == len(dict(pairs)), "duplicate_keys")
        return dict(pairs)
    need(data.endswith(b"\n") and data.count(b"\n") == 1 and b"\r" not in data, "invalid_framing")
    obj = json.loads(data.decode("ascii"), object_pairs_hook=unique)
    need(type(obj) is dict, "expected_record")
    return obj


def check_launch(raw, launch, package_sha):
    need(fpk.digest(raw) == launch, "launch_pin_mismatch")
    obj = record(raw)
    ids = {"run", "qemu", "controller", "lease_a", "lease_b", "package_sha256"}
    need(set(obj) == ids | {"format"} and obj["format"] == "fnos-vm-closeout-v1" and
         obj["package_sha256"] == package_sha and distinct(obj[k] for k in ids), "different_launch")


def witness_check(raw, witness_pin, pair, launch, rootfs, trace):
    """The independent witness supplies a bounded private index, never the trust pins."""
    need(fpk.digest(raw) == witness_pin, "witness_pin_mismatch")
    w = record(raw)
    proofs = w.get("proofs")
    uid, gid = w.get("packageUid"), w.get("packageGid")
    need(all(type(n) is int and 0 < n < 2**32 - 1 for n in (uid, gid)), "invalid_package_account")
    fresh = pair.get("schema") == FRESH_SCHEMA
    binaries = pair["binaries"]
    need(set(binaries) == (set(TOOLS) | {SEED} if fresh else set(TOOLS)), "unexpected_tool_set")
    required = PROOFS | SEED_PROOFS if fresh else PROOFS
    need(type(proofs) is dict and set(proofs) == required, "incomplete_install_or_access_proof")
    pair_pin, trace_pin = fpk.digest(canonical(pair)), fpk.digest(trace)
    rows = [record(line) for line in trace.splitlines(keepends=True)]
    need(len(rows) == 9, "incomplete_trace")
    operators = []
    for action, idx in (("create", 2), ("start", 4), ("stop", 7)):
        native = rows[idx]["native"]
        operators.append({"action": action, "receiptSha256": native["receiptSha256"],
                          "observedAtMs": native["receiptAtMs"], "sha256": binaries[REVIEW],
                          "uids": [0]*4, "gids": [0]*4, "capAmb": ZERO})
    need(distinct([launch, rootfs, witness_pin, pair_pin, trace_pin, pair["packageSha256"],
                   pair["inputsSha256"], *binaries.values(), *proofs.values(),
                   *(o["receiptSha256"] for o in operators)]), "missing_or_reused_evidence")
    expected = {
        "schema": "fnos-helper-witness/v1", "target": pair["target"], "arch": pair["arch"],
        "app": pair["app"], "version": pair["version"], "packageSha256": pair["packageSha256"],
        "launchSha256": launch, "pairSha256": pair_pin, "rootfsSha256": rootfs,
        "traceSha256": trace_pin, "observerSha256": binaries[OBSERVER],
        "packageUid": uid, "packageGid": gid,
        "web": {"sha256": binaries[MANAGER], "uids": [uid]*4, "gids": [gid]*4,
                "capAmb": ZERO, "capEff": ZERO, "capPrm": ZERO, "rootGroup": False},
        "helper": {"sha256": binaries[REVIEW], "uid": 0, "gid": 0, "mode": "0700",
                   "origin": "separately-approved", "fileCapabilities": False,
                   "trustedAncestors": True, "links": 1},
        "access": ACCESS, "operators": operators, "proofs": proofs,
    }
    if fresh:
        # Preparation precedes the existing nine observations; it is not a fourth
        # runtime control verb and must not be handed to the package user.
        expected["schema"] = "fnos-helper-witness/fresh-v1"
        expected["seed"] = {**expected["helper"], "sha256": binaries[SEED]}
    # Distinguish booleans and integers; do not accept extra or unbound fields.
    need(canonical(w) == canonical(expected), "different_install_account_or_receipt")


def audit(work, evidence, pair, launch, witness_pin, rootfs):
    directory(evidence, EVIDENCE)
    check_launch(read(evidence / "launch.json", 2048), launch, pair["packageSha256"])
    trace = read(evidence / "trace.jsonl", 9 * 2048)
    witness_check(read(evidence / "witness.json", 8192), witness_pin, pair, launch, rootfs, trace)
    # Execute ONLY the trusted rebuild's pure offline verifier, never anything
    # from the bundle, package, evidence directory or the reviewed root helper.
    argv = [str(work / OBSERVER), "verify", launch, pair["binaries"][MANAGER], rootfs]
    try:
        result = record(command(argv, work, {"LC_ALL": "C"}, trace))
    except subprocess.CalledProcessError:
        raise Hold("trace_rejected") from None
    need(result.get("status") == "offline_records_consistent_only" and
         result.get("operatorRole") == "root" and result.get("webRole") == "package-user" and
         all(result.get(k) is False for k in ("releaseAuthorized", "gatewayVerified", "forwardingVerified")),
         "unexpected_verifier_result")


def main(args):
    mode = args[0].removesuffix("-fresh") if args else ""
    inspect = mode == "inspect-kit"
    if len(args) != {"export": 6, "check": 7, "audit": 11, "inspect-kit": 5}.get(mode, -1) or (
            inspect and args[0] != mode):
        print(USAGE, file=sys.stderr)
        return 2
    action, tree, target, package_path, package_pin, *rest = args
    fresh = action != mode
    os.umask(0o077)
    try:
        need(0 < os.getuid() == os.geteuid() and 0 < os.getgid() == os.getegid(), "nonroot_required")
        version(target)
        if inspect:
            with tempfile.TemporaryDirectory(prefix="fnos-kit.") as temp:
                report = inspect_kit(Path(temp).resolve(), tree, target, Path(package_path), package_pin)
            print(canonical(report).decode("ascii"), end="")
            return 0
        bundle_path, *extra = rest
        need(distinct([package_pin, *extra[:1], *extra[2:]]), "invalid_or_duplicate_pins")
        bundle = Path(bundle_path)
        need(bundle.is_absolute() and Path(package_path).is_absolute() and
             (mode != "audit" or Path(extra[1]).is_absolute()), "absolute_paths_required")
        with tempfile.TemporaryDirectory(prefix="fnos-pair.") as temp:
            work = Path(temp).resolve()
            pair, files = build(work, tree, target, Path(package_path), package_pin, fresh)
            need(fresh == (pair.get("schema") == FRESH_SCHEMA) == (SEED in files),
                 "different_pair_profile")
            if mode == "export":
                export(bundle, files)
            expected = fpk.digest(files["pair.json"]) if mode == "export" else extra[0]
            match(bundle, files, expected)
            if mode == "audit":
                audit(work, Path(extra[1]), pair, *extra[2:])
        state = {"export": "unapproved_export_only", "check": "paired_bytes_only",
                 "audit": "offline_witness_consistent_only"}[mode]
        report = {"status": state, "pairSha256": expected, "witnessAuthenticated": False,
                  "platformApproved": False, "installationVerified": False, "releaseAuthorized": False}
    except (Hold, OSError, KeyError, ValueError, TypeError, RecursionError,
            subprocess.SubprocessError, tarfile.TarError, zlib.error) as e:
        reason = str(e) if isinstance(e, Hold) else "unreadable_invalid_or_build_failed"
        print(json.dumps({"status": "hold", "reason": reason, "releaseAuthorized": False}))
        return 3
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
