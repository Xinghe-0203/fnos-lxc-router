#!/usr/bin/env python3
"""Exercise a self-built manager on a random loopback port. No live mode or NAS."""

import datetime
import http.client
import json
import os
import re
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

MAX_RESPONSE = 1 << 20


def check(ok, message):
    # Keep checks active even with PYTHONOPTIMIZE.
    if not ok:
        raise RuntimeError(message)


class Demo:
    def __init__(self, proc, root, runtime):
        self.proc, self.root = proc, root
        line = b""
        deadline = time.monotonic() + 10
        while b"\n" not in line and len(line) < 4096:
            wait = deadline - time.monotonic()
            check(wait > 0 and select.select([proc.stderr], [], [], wait)[0], "startup timed out")
            chunk = os.read(proc.stderr.fileno(), 4096 - len(line))
            if not chunk:
                break
            line += chunk
        match = re.search(rb"listening at 127\.0\.0\.1:(\d+) \(live=false, demo=true\)", line)
        check(match, "expected a demo listener on 127.0.0.1 (is loopback permitted?)")
        self.port = int(match[1])
        key = root / "management.key"
        info = key.lstat()
        check(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
              and info.st_uid == os.geteuid() and info.st_nlink == 1, "unsafe generated key")
        self.key = key.read_text(encoding="ascii").strip()
        check(len(self.key) >= 32, "short generated key")
        self.api("status", status=401, key="")
        self.api("status", status=401, key="not-a-real-key")
        status = self.api("status")
        check(status["demo"] is True and status["live"] is False
              and status["runtime"] == runtime, "unexpected runtime; no actions attempted")
        observed = status["observedAt"]
        check(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z", observed),
              "expected a UTC observation timestamp")
        datetime.datetime.strptime(observed[:19], "%Y-%m-%dT%H:%M:%S")
        uptime = status["managerUptimeSeconds"]
        check(type(uptime) is int and uptime >= 0, "invalid manager uptime")

    def request(self, path, status, body=None, key=""):
        check(self.proc.poll() is None, "manager exited during test")
        headers = {"Authorization": "Bearer " + key} if key else {}
        if body is not None:
            if isinstance(body, bytes):
                headers["Content-Type"] = "application/octet-stream"
            else:
                body = json.dumps(body).encode()
                headers["Content-Type"] = "application/json"
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET" if body is None else "POST", path, body, headers)
            response = conn.getresponse()
            check(response.status == status, f"{path}: HTTP {response.status}, expected {status}")
            check(response.getheader("Cache-Control") == "no-store", f"{path}: cache policy")
            data = response.read(MAX_RESPONSE + 1)
            check(0 < len(data) <= MAX_RESPONSE, f"{path}: unexpected response length")
            check(self.key.encode() not in data, f"{path}: management key in response")
            return data
        finally:
            conn.close()

    def api(self, path, body=None, status=200, key=None):
        data = self.request("/api/v1/" + path, status, body, self.key if key is None else key)
        if path.startswith("exports/") and status == 200:
            return data
        return json.loads(data)

    def only_instance(self, state, connected=False, trial=False):
        one, = self.api("instances")["instances"]
        check(one["state"] == state and one["connected"] is connected
              and bool(one["config"].get("trialUntil")) is trial, "unexpected instance state")
        return one["config"]

    def job(self, path, body):
        task = self.api(path, body, 202)
        job_id = task["id"]
        check(re.fullmatch("[a-z0-9-]+", job_id), "invalid job ID")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            result = self.api("jobs/" + job_id)
            if result["status"] == "done":
                return job_id
            check(result["status"] == "running", f"{path}: job failed")
            time.sleep(0.05)
        raise RuntimeError(f"{path}: job timed out")


@contextmanager
def demo(binary, root, runtime):
    args = [binary, "--listen", "127.0.0.1:0", "--demo", "--runtime", runtime, "--data-dir", root]
    env = {"HOME": str(root), "TMPDIR": str(root), "PATH": os.defpath, "LC_ALL": "C"}
    with subprocess.Popen(args, cwd=root, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as proc:
        try:
            yield Demo(proc, root, runtime)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=7)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        check(proc.returncode == 0, "manager did not shut down cleanly")


def sample(app):
    return {"name": "本机演示", "bridge": app.api("bridges")[0],
            "addressMode": "dhcp", "vcpus": 1, "memoryMiB": 512}


def check_pins(catalog):
    # Compare release IDs, versions, byte counts and digests, not upstream availability.
    root = Path(__file__).resolve().parents[1]
    doc = root / "internal/downloads/README.md"
    check(doc.resolve() == doc and doc.is_file(), "missing or linked release documentation")
    table = doc.read_text(encoding="utf-8")
    rows = re.findall(
        r"^\| [^|]+ \| `([a-z0-9-]+)` \| ([^| ]+) \| ([0-9]+) \| `([0-9a-f]{64})` \|$",
        table, re.MULTILINE)
    expected = [(row["id"], row["version"], str(row["size"]), row["sha256"])
                for row in catalog if row["url"]]
    check(expected and sorted(rows) == sorted(expected),
          "release pins differ from internal/downloads/README.md")


def check_lxc(app):
    for path in ["/", "/style.css", "/app.js"]:
        app.request(path, 200)
    catalog = app.api("dependencies")
    check_pins(catalog)
    image = next(row["id"] for row in catalog if row["kind"] == "rootfs")
    request = dict(sample(app), imageId=image)
    static = dict(request, addressMode="static", address="192.168.7.10/24",
                  gateway="192.168.7.1", dns=["192.168.7.1"])
    for params in [sample(app), dict(request, imageId=""), request, static]:
        plan = app.api("lxc/plan", params)
        check(plan["bridge"] == request["bridge"] and plan["isolated"] is True
              and plan["unprivileged"] is True and plan["steps"] and plan["warnings"],
              "missing preview boundaries")
    for bad in [dict(request, bridge="missing"), dict(request, address=static["address"]),
                dict(static, gateway="192.168.7.10"), dict(static, dns=["192.168.7.10"])]:
        app.api("lxc/plan", bad, 400)
    # A local-only slot cannot fetch a real artifact, even on a failed guard.
    app.api("dependencies/local-rootfs-x86-64/download", {}, 409)
    app.api("dependencies/local-rootfs-x86-64/import", b"demo", 409)
    app.api("instances", request, 409)
    app.api("import", b"demo", 409)
    check(app.api("instances")["instances"] == [], "preview created an instance")
    for name in ["instances", "downloads", "exports", "jobs"]:
        check(not any((app.root / name).iterdir()), f"preview left data in {name}")


def check_kvm(app):
    # This is a synthetic disk owned by this child process, never a guest or real backup.
    app.job("instances", dict(sample(app), imageId="istoreos-x86-64"))
    old = app.only_instance("stopped")["id"]
    check(re.fullmatch("router-[a-z0-9]+", old), "invalid source ID")
    action = f"instances/{old}/"
    app.api(action + "start", {})
    app.only_instance("running")
    app.api(action + "export", {}, 409)
    app.api(action + "connect", {}, 409)
    app.api(action + "connect", {"dhcpDisabled": True, "addressChecked": True})
    app.only_instance("running", connected=True, trial=True)
    app.api(action + "confirm", {})
    app.only_instance("running", connected=True)
    app.api(action + "disconnect", {})
    app.only_instance("running")
    app.api(action + "stop", {})
    app.only_instance("stopped")
    instances = app.root / "instances"
    disk = instances / old / "disk0.raw"
    info = disk.lstat()
    check(disk.resolve() == disk and stat.S_ISREG(info.st_mode)
          and info.st_nlink == 1 and info.st_size == 4096, "not a demo disk")
    marker = os.urandom(4096)
    disk.write_bytes(marker)
    job_id = app.job(action + "export", {})
    package = app.api("exports/" + job_id)
    before = set(app.root.rglob("*"))
    app.api("import", package[:-1], 400)  # intact disk payload, truncated gzip trailer
    check(set(app.root.rglob("*")) == before and disk.read_bytes() == marker,
          "failed import left files or changed the source disk")
    restored = app.api("import", package, 201)
    new = restored["id"]
    check(re.fullmatch("router-[a-z0-9]+", new) and new != old
          and restored["hold"] == "network", "restore did not enforce a new isolated identity")
    app.api(f"instances/{new}/start", {}, 409)
    check(not app.api(f"instances/{new}/console-plan", {})["script"], "restore offered first-boot setup")
    check((instances / new / "disk0.raw").read_bytes() == disk.read_bytes() == marker,
          "demo disk bytes changed during export/import")
    # Leave a second trial unconfirmed, then actually stop this manager process.
    # The synthetic NIC disappears on exit, so no trial can survive in the next one.
    app.api(action + "start", {})
    app.api(action + "connect", {"dhcpDisabled": True, "addressChecked": True})
    entries = app.api("instances")["instances"]
    source = next(v for v in entries if v["config"]["id"] == old)
    check(source["connected"] and source["config"].get("trialUntil"),
          "expected an outstanding simulated trial before restart")
    return old, new


def check_restart(app, ids):
    views = {v["config"]["id"]: v for v in app.api("instances")["instances"]}
    check(set(views) == set(ids), "instance set changed after restart")
    check(all(v["state"] == "stopped" and not v["connected"] for v in views.values()),
          "unexpected state after restart")
    check(views[ids[1]]["config"]["hold"] == "network", "restore hold lost on restart")
    check(not views[ids[0]]["config"].get("trialUntil"), "stale simulated trial after restart")
    action = f"instances/{ids[0]}/"
    app.api(action + "confirm", {}, 409)
    app.api(action + "disconnect", {})  # must not invent a running state for a stopped demo
    app.job(action + "export", {})
    app.api(action + "start", {})
    app.api(action + "connect", {"dhcpDisabled": True, "addressChecked": True})
    app.api(action + "stop", {})  # pending trial is withdrawn before shutdown
    for view in app.api("instances")["instances"]:
        check(not view["connected"] and view["state"] == "stopped"
              and not view["config"].get("trialUntil"), "trial left an inconsistent demo state")


def main():
    if len(sys.argv) != 2 or os.geteuid() == 0:
        sys.exit("usage (non-root): python3 tools/check-preview.py dist/router-manager")
    binary = Path(sys.argv[1]).resolve(strict=True)
    for runtime, run in [("lxc", check_lxc), ("kvm", check_kvm)]:
        with tempfile.TemporaryDirectory(prefix="router-demo-") as directory:
            root = Path(directory).resolve()
            with demo(binary, root, runtime) as app:
                restored = run(app)
            if restored:
                with demo(binary, root, runtime) as restarted:
                    check(restarted.key == app.key, "key changed after manager restart")
                    check_restart(restarted, restored)
        detail = "access, assets, documented release pins, plans, blocked writes" if runtime == "lxc" else (
            "trial link, damaged backup rejection, restored bytes, restart during trial")
        print(f"PASS: {runtime} demo only (loopback, temporary data): {detail}")


def stop(_signum, _frame):
    raise SystemExit(128 + signal.SIGTERM)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    try:
        main()
    except Exception as exc:
        # Don't print logs, response bodies, credentials or local paths.
        reason = str(exc) if type(exc) is RuntimeError else type(exc).__name__
        sys.exit("FAIL: " + reason)
