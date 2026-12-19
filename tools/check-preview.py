#!/usr/bin/env python3
"""Exercise a self-built manager on a random loopback port. No live mode or NAS."""

import argparse
import datetime
import http.client
import json
import math
import os
import re
import select
import signal
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from html.parser import HTMLParser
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

    def request(self, path, status, body=None, key="", media=("application/json",)):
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
            check(response.getheader("X-Content-Type-Options") == "nosniff", f"{path}: MIME sniffing")
            check(response.headers.get_content_type() in media, f"{path}: wrong content type")
            data = response.read(MAX_RESPONSE + 1)
            check(0 < len(data) <= MAX_RESPONSE, f"{path}: unexpected response length")
            check(self.key.encode() not in data, f"{path}: management key in response")
            return data
        finally:
            conn.close()

    def api(self, path, body=None, status=200, key=None):
        archive = path.startswith("exports/") and status == 200
        media = "application/octet-stream" if archive else "application/json"
        data = self.request("/api/v1/" + path, status, body, self.key if key is None else key, (media,))
        return data if archive else json.loads(data)

    def only_instance(self, state, connected=False, trial=False):
        one, = self.api("instances")["instances"]
        check(one["state"] == state and one["connected"] is connected
              and bool(one["config"].get("trialUntil")) is trial, "unexpected instance state")
        trial_id = one["config"].get("trialId", "")
        check(bool(re.fullmatch(r"[a-f0-9]{24}", trial_id)) if trial else not trial_id,
              "invalid trial ID or ID left after trial")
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


class PanelLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script":
            self.urls.append(attrs.get("src") or "")
        if tag == "link" and "stylesheet" in (attrs.get("rel") or "").split():
            self.urls.append(attrs.get("href") or "")


def check_panel(app):
    # Compare the bytes served to browsers, not just the Go embed payload.
    root = Path(__file__).resolve().parents[1] / "internal/panel/static"
    media = {".css": ("text/css",), ".js": ("text/javascript", "application/javascript")}
    assets = sorted(p for p in root.rglob("*") if p.suffix in media)
    check({p.suffix for p in assets} == set(media), "panel script or stylesheet missing")
    links = PanelLinks()
    for file in [root / "index.html", *assets]:
        check(file.resolve() == file and file.is_file() and file.stat().st_size <= MAX_RESPONSE,
              f"invalid panel source: {file.name}")
        source = file.read_bytes()
        if file.suffix == ".html":
            links.feed(source.decode("utf-8"))
            links.close()
            expected = sorted("./" + p.relative_to(root).as_posix() for p in assets)
            check(sorted(links.urls) == expected, "expected each local panel script and stylesheet once")
            endpoint, types = "/", ("text/html",)
        else:
            endpoint, types = "/" + file.relative_to(root).as_posix(), media[file.suffix]
        check(app.request(endpoint, 200, media=types) == source, f"stale embedded panel: {endpoint}")


def check_lxc(app):
    check_panel(app)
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
    checks = {"dhcpDisabled": True, "addressChecked": True}
    app.api(action + "connect", checks)
    first = app.only_instance("running", connected=True, trial=True)["trialId"]
    app.api(action + "disconnect", {})
    app.only_instance("running")
    app.api(action + "connect", checks)
    second = app.only_instance("running", connected=True, trial=True)["trialId"]
    check(first != second, "trial ID was reused")
    app.api(action + "confirm", {"trialId": first}, 409)
    app.api(action + "confirm", {"trialId": "not-a-trial"}, 409)
    app.api(action + "confirm", {}, 409)
    app.only_instance("running", connected=True, trial=True)
    app.api(action + "confirm", {"trialId": second})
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
    check(not views[ids[0]]["config"].get("trialUntil")
          and not views[ids[0]]["config"].get("trialId"), "stale simulated trial after restart")
    action = f"instances/{ids[0]}/"
    app.api(action + "confirm", {}, 409)
    app.api(action + "disconnect", {})  # must not invent a running state for a stopped demo
    app.job(action + "export", {})
    app.api(action + "start", {})
    app.api(action + "connect", {"dhcpDisabled": True, "addressChecked": True})
    app.api(action + "stop", {})  # pending trial is withdrawn before shutdown
    for view in app.api("instances")["instances"]:
        check(not view["connected"] and view["state"] == "stopped"
              and not view["config"].get("trialUntil") and not view["config"].get("trialId"),
              "trial left an inconsistent demo state")


def manager_sample(app):
    check(app.proc.poll() is None, "manager exited before sampling")
    proc = Path("/proc") / str(app.proc.pid)
    # stat field 3 starts after the last ') '; 14 and 15 are utime and stime.
    fields = (proc / "stat").read_text().rsplit(") ", 1)[1].split()
    ticks = int(fields[11]) + int(fields[12])
    rollup = (proc / "smaps_rollup").read_text()
    rss = re.search(r"^Rss:\s+(\d+) kB$", rollup, re.MULTILINE)
    check(rss, "process RSS unavailable")
    return ticks, int(rss[1])


def measure(app):
    # A small fixed sample, not a stress tool. No external target or workload flags.
    paths = ("status", "bridges", "dependencies", "instances")
    tick_hz = os.sysconf("SC_CLK_TCK")
    for phase, seconds in [("warmup", 10), ("idle", 60), ("polling", 60)]:
        times, memory = [], []
        before, _ = manager_sample(app)
        start = time.monotonic()
        for second in range(seconds):
            if phase != "idle" and second % 2 == 0:
                mark = time.monotonic()
                for path in paths:
                    app.api(path)
                times.append((time.monotonic() - mark) * 1000)
            deadline = start + second + 1
            time.sleep(max(0, deadline - time.monotonic()))
            after, rss = manager_sample(app)
            check(time.monotonic() - deadline < 0.5, "sampling schedule delayed; retry when idle")
            memory.append(rss)
        elapsed = time.monotonic() - start
        if phase == "warmup":
            continue
        check(after >= before, "process CPU counter changed unexpectedly")
        result = {"scope": "lxc-demo-manager-only", "phase": phase, "elapsedSeconds": round(elapsed, 3),
                  "samples": len(memory), "rssMedianKiB": statistics.median(memory),
                  "rssSampleMaxKiB": max(memory), "cpuTicks": after - before, "ticksPerSecond": tick_hz,
                  "cpuOneCorePct": round((after - before) * 100 / tick_hz / elapsed, 3),
                  "successfulRequests": len(times) * len(paths)}
        if times:
            result.update(intervalSeconds=2, cycles=len(times),
                          cycleMedianMs=round(statistics.median(times), 3),
                          cycleP95Ms=round(sorted(times)[math.ceil(0.95 * len(times)) - 1], 3))
        print(json.dumps(result), flush=True)
    for name in ("instances", "downloads", "exports", "jobs"):
        check(not any((app.root / name).iterdir()), f"sampling left data in {name}")


class PreviewParser(argparse.ArgumentParser):
    def error(self, message):
        # Preserve the original failure status and never echo arbitrary arguments.
        self.print_usage(sys.stderr)
        self.exit(1, "invalid arguments; see --help\n")


def main():
    parser = PreviewParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("manager", type=Path, help="trusted router-manager built from this checkout (non-root)")
    parser.add_argument("--measure", action="store_true",
                        help="sample the LXC demo manager for 130 seconds instead of running regressions")
    args = parser.parse_args()
    check(os.geteuid() != 0, "run as a non-root user")
    binary = args.manager.resolve()
    check(binary.is_file() and os.access(binary, os.X_OK), "expected an executable manager build")
    if args.measure:
        with tempfile.TemporaryDirectory(prefix="router-measure-") as directory:
            with demo(binary, Path(directory).resolve(), "lxc") as app:
                measure(app)
        return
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


def stop(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, stop)
    try:
        main()
    except Exception as exc:
        # Don't print logs, response bodies, credentials or local paths.
        reason = str(exc) if type(exc) is RuntimeError else type(exc).__name__
        sys.exit("FAIL: " + reason)
