"""Verify either our CI staging directory or the actual fnpack archive."""
import hashlib
import io
import json
import re
import stat
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from operator_kit import KIT, KIT_LIMIT, inspect as inspect_kit

SCRIPTS = {"cmd/" + n for n in (
    "main", "install_init", "install_callback", "config_init", "config_callback",
    "upgrade_init", "upgrade_callback", "uninstall_init", "uninstall_callback",
)}
CONFIG = {"config/privilege", "config/resource"}
WIZARDS = {"wizard/install", "wizard/upgrade", "wizard/uninstall"}
OUTER = SCRIPTS | CONFIG | WIZARDS | {"manifest", "ICON.PNG", "ICON_256.PNG"}
BINARY = "server/router-manager"
MANUAL_COMMANDS = frozenset({"cmd/router-root-service", "cmd/router-root-ctl"})
INNER = {BINARY, KIT, "ui/config", "ui/images/icon_64.png", "ui/images/icon_256.png"}


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def manifest(raw):
    result = {}
    for line in raw.decode().splitlines():
        if not line.strip():
            continue
        k, sep, v = line.partition("=")
        k = k.strip()
        require(sep and k and k not in result, f"malformed or duplicate manifest field: {k}")
        result[k] = v.strip()
    return result


def parent_dirs(names):
    return {str(p) for n in names for p in Path(n).parents if str(p) != "."}


def member_limit(name, *, manual=False):
    if manual and name in MANUAL_COMMANDS:
        return 32 << 20
    if name in (KIT, "app/" + KIT):
        return KIT_LIMIT
    return 32 << 20 if name in (BINARY, "app/" + BINARY, "app.tgz") else 256 << 10


def verify_mode(name, mode, *, directory=False, manual=False):
    # Enforce the same canonical modes as the helper-pair and return gates,
    # including too-restrictive modes that can break package-user access.
    require(not mode & 0o7000, f"special permission bits: {name}")
    if directory:
        require(mode == 0o755, f"unexpected directory mode: {name}")
    elif name in SCRIPTS or name in (BINARY, "app/" + BINARY) or (manual and name in MANUAL_COMMANDS):
        require(mode == 0o755, f"unsafe executable: {name}")
    else:
        require(mode == 0o644, f"unexpected file mode: {name}")


def verify_confirmations(wizard, fields):
    controls = [item for step in wizard for item in step["items"] if "field" in item]
    require(len(controls) == len(fields) and {item["field"] for item in controls} == set(fields),
            "unexpected backup-confirmation fields")
    for item in controls:
        expected = fields[item["field"]]
        rules = item["rules"]
        require(item.get("type") == "text" and not item.get("initValue")
                and any(rule.get("required") is True for rule in rules)
                and [rule["pattern"] for rule in rules if "pattern" in rule] == [expected],
                "backup confirmation must be explicit")


def unpack(archive, expected, *, manual=False):
    """Validate names and modes before reading, never extract to the filesystem."""
    allowed_dirs = parent_dirs(expected)
    seen = set()
    result = {}
    for member in archive:
        name = member.name
        require(name not in seen, f"duplicate member: {name}")
        seen.add(name)
        verify_mode(name, member.mode, directory=member.isdir(), manual=manual)
        if member.isdir():
            require(name in allowed_dirs, f"unexpected directory: {name}")
            continue
        require(member.isreg() and name in expected, f"unexpected payload: {name}")
        require(0 < member.size <= member_limit(name, manual=manual), "invalid payload size")
        result[name] = archive.extractfile(member).read()
    require(set(result) == expected, f"missing files: {expected - result.keys()}")
    return result


def payload(path, *, manual=False):
    outer_names = OUTER | MANUAL_COMMANDS if manual else OUTER
    require(not path.is_symlink(), "package input must not be a symbolic link")
    if path.is_dir():
        require(stat.S_IMODE(path.lstat().st_mode) == 0o700, "private stage directory required")
        allowed = outer_names | {"app/" + n for n in INNER}
        directories = parent_dirs(allowed)
        files = set()
        for entry in path.rglob("*"):
            name = entry.relative_to(path).as_posix()
            info = entry.lstat()
            if stat.S_ISDIR(info.st_mode):
                require(name in directories, f"unexpected stage directory: {name}")
                verify_mode(name, stat.S_IMODE(info.st_mode), directory=True)
                continue
            require(name in allowed and stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                    f"unexpected stage file: {name}")
            verify_mode(name, stat.S_IMODE(info.st_mode), manual=manual)
            require(0 < info.st_size <= member_limit(name, manual=manual), "invalid stage size")
            files.add(name)
        require(files == allowed, f"missing stage files: {allowed - files}")
        outer = {n: (path / n).read_bytes() for n in outer_names}
        inner = {n: (path / "app" / n).read_bytes() for n in INNER}
        return outer, inner
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= (48 if manual else 32) << 20, "invalid FPK input")
    with tarfile.open(path) as pkg:
        outer = unpack(pkg, outer_names | {"app.tgz"}, manual=manual)
    # fnpack 1.3.4 includes config twice, and records app.tgz MD5 for format
    # compatibility. This is NOT a substitute for the SHA-256 or a signature.
    blob = outer.pop("app.tgz")
    require(manifest(outer["manifest"]).get("checksum") ==
            hashlib.md5(blob, usedforsecurity=False).hexdigest(), "fnpack checksum mismatch")
    with tarfile.open(fileobj=io.BytesIO(blob)) as app:
        inner = unpack(app, INNER | CONFIG)
    for name in CONFIG:
        require(inner.pop(name) == outer[name], f"conflicting {name} in app.tgz")
    return outer, inner


def verify_ui_config(raw):
    require(raw == (ROOT / "src/app/ui/config").read_bytes(), "ui/config differs from source")
    entries = json.loads(raw)[".url"]
    conf = entries["fnos-router.Application"]
    require(len(entries) == 1 and conf["gatewayPrefix"] == conf["url"] == "/app/fnos-router"
            and conf["gatewaySocket"] == "app.sock" and conf["allUsers"] is False
            and conf["control"]["accessPerm"] == "readonly" and "port" not in conf,
            "admin gateway metadata mismatch")


def verify_contents(outer, inner, *, rebuilt_tools=None):
    meta = manifest(outer["manifest"])
    meta.pop("checksum", None)
    require(meta == manifest((ROOT / "src/manifest").read_bytes()), "manifest differs from source")
    require(meta["appname"] == "fnos-router" and meta["platform"] == "x86"
            and meta["source"] == "thirdparty" and meta["checkport"] == "false"
            and meta["desktop_applaunchname"] == "fnos-router.Application"
            and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", meta["version"])
            and "service_port" not in meta and "install_dep_apps" not in meta,
            "unexpected platform, port, dependency or identity")
    for name in SCRIPTS | CONFIG | WIZARDS:
        src = ROOT / "src" / name
        expected = src.read_bytes() if src.is_file() else b"#!/bin/bash\nexit 0\n"
        require(outer[name] == expected, f"{name} differs from source")
    script = outer["cmd/main"]
    require(b"--runtime lxc --socket" in script and b"--enable-live" not in script
            and b"--listen" not in script, "unexpected runtime or listener")
    require(json.loads(outer["config/privilege"]) == {"defaults": {"run-as": "package"}},
            "privileged process")
    require(json.loads(outer["config/resource"]) == {}, "unexpected resources")
    version = meta["version"]
    suffix = version.replace(".", "_")
    exact_version = re.escape(version)
    for name in WIZARDS:
        wizard = json.loads(outer[name])
        require(isinstance(wizard, list) and wizard, "invalid wizard")
        if name == "wizard/upgrade":
            verify_confirmations(wizard, {
                "wizard_confirm_backup": "^BACKUP$",
                "wizard_confirm_upgrade_" + suffix: "^UPDATE-" + exact_version + "$",
            })
        if name == "wizard/uninstall":
            verify_confirmations(wizard, {
                "wizard_confirm_remove_" + suffix: "^REMOVE-" + exact_version + "$",
            })
    verify_ui_config(inner["ui/config"])
    for icon, size in (("ICON", 64), ("ICON_256", 256)):
        require(outer[f"{icon}.PNG"] == inner[f"ui/images/icon_{size}.png"]
                == (ROOT / f"assets/{icon}.png").read_bytes(), f"unexpected icon: {icon}")
    manager = inner[BINARY]
    inspect_kit(inner[KIT], manager, rebuilt_tools)
    static = ROOT.parents[1] / "internal/panel/static"
    assets = {static / name for name in ("index.html", "style.css", "app.js")}
    assets.update(p for p in static.rglob("*") if p.suffix in (".css", ".html", ".js"))
    for source in sorted(assets):
        require(not source.is_symlink() and source.is_file() and source.stat().st_size
                and source.read_bytes() in manager,
                f"missing or stale embedded UI: {source.relative_to(static)}; rebuild the Go manager")


def verify(path, binary, kit_pin=None):
    outer, inner = payload(path)
    require(inner[BINARY] == binary.read_bytes(), "binary mismatch")
    kit_sha = hashlib.sha256(inner[KIT]).hexdigest()
    require(kit_pin is None or kit_sha == kit_pin, "operator kit differs from build")
    verify_contents(outer, inner)
    # The launcher and gateway files were compared as data, not run on fnOS.
    # An exit status of zero is never a release decision.
    print(json.dumps({"result": "package_structure_only",
                      "manager_sha256": hashlib.sha256(inner[BINARY]).hexdigest(),
                      "operator_kit_sha256": kit_sha, "operator_tools_activated": False,
                      "signature_verified": False, "platform_accepted": False,
                      "lifecycle_verified": False, "gateway_verified": False,
                      "bridge_verified": False, "withdrawal_verified": False,
                      "forwarding_verified": False, "release_authorized": False}, sort_keys=True))


if __name__ == "__main__":
    require(len(sys.argv) in (3, 4), "usage: verify.py STAGE_OR_FPK MANAGER [KIT_SHA256]")
    verify(Path(sys.argv[1]), Path(sys.argv[2]), *sys.argv[3:])
