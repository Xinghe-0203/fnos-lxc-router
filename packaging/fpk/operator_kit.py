"""Canonical, data-only USTAR transport. Never extract or run tools from a package."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

KIT = "server/operator-kit.tar"
INDEX = "operator-kit.json"
TOOLS = ("router-lxc-review", "router-lxc-acceptance", "router-lxc-seed",
         "router-lxc-cold", "router-lxc-ovs-lab", "router-lxc-ovs-worker",
         "router-lxc-pending", "openclash-check")
KIT_LIMIT = 64 << 20
TOOL_LIMIT = 16 << 20
BLOCK = tarfile.BLOCKSIZE


def require(valid):
    if not valid:
        raise SystemExit("invalid or mismatched operator kit")


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def header(name, size):
    entry = tarfile.TarInfo(name)
    entry.size, entry.mode = size, 0o600
    return entry.tobuf(format=tarfile.USTAR_FORMAT, encoding="ascii")


def manifest(manager, tools):
    require(set(tools) == set(TOOLS) and 0 < len(manager) <= 32 << 20)
    require(all(0 < len(tool) <= TOOL_LIMIT for tool in tools.values()))
    hashes = {name: digest(tool) for name, tool in tools.items()}
    require(len({digest(manager), *hashes.values()}) == 1 + len(TOOLS))
    record = {"schema": "fnos-operator-kit/v1", "profile": "linux-amd64-v1-static",
              "managerSha256": digest(manager), "bundledToolSha256": hashes,
              "autoInstall": False, "autoStart": False, "workerEnrolled": False}
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode(), hashes


def encode(manager, tools):
    index, _ = manifest(manager, tools)
    output = io.BytesIO()
    for name in (INDEX, *TOOLS):
        data = index if name == INDEX else tools[name]
        output.write(header(name, len(data)))
        output.write(data)
        output.write(bytes(-len(data) % BLOCK))
    output.write(bytes(2 * BLOCK))
    require(output.tell() <= KIT_LIMIT)
    return output.getvalue()


def inspect(raw, manager, rebuilt=None):
    """Compare every physical byte, not tarfile's normalized view or a claimed digest.

    With no independent rebuild this only checks structure and consistency.
    """
    require(0 < len(raw) <= KIT_LIMIT)
    view, offset, entries = memoryview(raw), 0, {}
    for name in (INDEX, *TOOLS):
        block = view[offset:offset + BLOCK]
        require(re.fullmatch(rb"[0-7]{11}\0", block[124:136]) is not None)
        size = int(bytes(block[124:135]), 8)
        require(0 < size <= (4096 if name == INDEX else TOOL_LIMIT))
        # Canonical headers rule out aliases, duplicates, links, special bits,
        # extension records, hidden names and even nonzero reserved bytes.
        require(block == header(name, size))
        start = offset + BLOCK
        end = start + size
        offset = end + (-size % BLOCK)
        require(offset <= len(view) and not any(view[end:offset]))
        entries[name] = view[start:end]
    require(len(view) - offset == 2 * BLOCK and not any(view[offset:]))
    index = entries.pop(INDEX)
    expected, hashes = manifest(manager, entries)
    require(index == expected)
    if rebuilt is not None:
        require(entries == rebuilt)
    return hashes


def build(manager_path, output):
    """Build a fixed set of first-party commands, never take helper paths as input."""
    root = Path(__file__).resolve().parents[2]
    go = shutil.which("go")
    require(go and os.path.isabs(go))
    env = {key: os.environ[key] for key in ("HOME", "TMPDIR", "GOCACHE", "GOMAXPROCS")
           if key in os.environ}
    env.update(PATH="/usr/bin:/bin", LC_ALL="C", GOENV="off", GOWORK="off",
               GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off", CGO_ENABLED="0",
               GOOS="linux", GOARCH="amd64", GOAMD64="v1")
    manager = manager_path.read_bytes()
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        dest = Path(directory).resolve()
        subprocess.run([go, "build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w",
                        "-o", str(dest) + "/", *("./cmd/" + name for name in TOOLS)],
                       cwd=root, check=True, env=env)
        require({item.name for item in dest.iterdir()} == set(TOOLS))
        tools = {}
        for name in TOOLS:
            item = dest / name
            require(item.is_file() and not item.is_symlink() and item.stat().st_nlink == 1)
            elf = subprocess.check_output(["/usr/bin/readelf", "-hld", str(item)], env=env)
            require(b"ELF64" in elf and b"X86-64" in elf and b"INTERP" not in elf and b"(NEEDED)" not in elf)
            tools[name] = item.read_bytes()
        raw = encode(manager, tools)
        inspect(raw, manager, tools)
    with output.open("xb") as stream:
        stream.write(raw)
    output.chmod(0o644)
    print(digest(raw))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: operator_kit.py TESTED_MANAGER NEW_TAR")
    build(Path(sys.argv[1]), Path(sys.argv[2]))
