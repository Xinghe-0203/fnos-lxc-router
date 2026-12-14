"""Optional local, browser-level tests. Python 3 + Playwright + Chromium, not shipped in the FPK.

Run from the repository root:
  go build -o /tmp/router-manager ./cmd/router-manager
  python3 tests/panel_browser.py /tmp/router-manager

Only ephemeral loopback listeners and fresh data directories are used. Guest operations
run in demo mode. Non-demo modes read ordinary host-probe results; --cache-fixture
also exercises a synthetic tar.gz import in the temporary, isolated cache.
"""

import argparse
import gzip
import hashlib
import io
import json
import re
import tarfile
import subprocess
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright

MIGRATION_DOCS = "https://github.com/Xinghe-0203/fnos-lxc-router/blob/main/docs/migration.md"


def guard_docs(page, origin):
    # Never visit the external site during tests, including in new windows.
    visited = []

    def intercept(route):
        req = route.request
        if req.url.startswith(origin + "/"):
            return route.continue_()
        headers = req.all_headers()
        visited.append(req.url == MIGRATION_DOCS and req.method == "GET" and
                       "authorization" not in headers and "referer" not in headers)
        route.fulfill(content_type="text/plain", body="Offline documentation fixture")

    page.context.route("**/*", intercept)
    return visited


@contextmanager
def manager(binary, runtime, demo):
    with TemporaryDirectory(prefix="panel-check-") as root:
        cmd = [str(binary), "--listen", "127.0.0.1:0", "--data-dir", root, "--runtime", runtime]
        if demo:
            cmd.append("--demo")
        process = subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True)
        try:
            line = process.stderr.readline()
            addr = re.search(r"127\.0\.0\.1:\d+", line)
            assert addr and "live=false" in line, line
            yield "http://" + addr.group(), (Path(root) / "management.key").read_text().strip()
        finally:
            process.terminate()
            process.wait(timeout=10)


def navigate(page, tab):
    target = page.locator(f"nav [data-target={tab}]")
    target.click()
    expect(target).to_have_attribute("aria-current", "page")
    expect(page.locator(f"[data-section={tab}]")).to_be_visible()


def capture(page, directory, name, full=True):
    if directory:
        directory.mkdir(parents=True, exist_ok=True)
        # Settle composited glass after viewport changes before capturing below the fold.
        if full:
            page.evaluate("() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
        page.screenshot(path=directory / f"{name}.png", full_page=full)


def check_layout(page, mode, output):
    for width in (1440, 1181, 1024, 1001, 930, 801, 768, 600, 390, 375, 320):
        page.set_viewport_size({"width": width, "height": 900})
        for tab in ("overview", "network", "dependencies", "migration"):
            navigate(page, tab)
            assert page.evaluate("document.documentElement.scrollWidth") == width, (mode, width, tab)
            if tab == "overview" and width in (1440, 390, 320):
                capture(page, output, f"{mode}-{width}")
    page.set_viewport_size({"width": 1440, "height": 900})
    navigate(page, "overview")


def check_display(page, output):
    panel = page.locator(".metrics .pane").first
    assert "blur" in panel.evaluate("(el) => getComputedStyle(el).backdropFilter")
    page.emulate_media(color_scheme="dark")
    expect(page.locator("html")).to_have_attribute("data-theme", "dark")
    capture(page, output, "lxc-dark")
    page.locator("#display").click()
    page.locator("[name=theme][value=light]").check()
    expect(page.locator("html")).to_have_attribute("data-theme", "light")
    page.locator("#opaque").check()
    expect(panel).to_have_css("backdrop-filter", "none")
    page.locator("#opaque").uncheck()
    page.locator("[name=theme][value=auto]").check()
    capture(page, output, "appearance", full=False)
    page.locator("#appearance button").click()
    expect(page.locator("html")).to_have_attribute("data-theme", "dark")
    page.emulate_media(color_scheme="light", contrast="more")
    expect(panel).to_have_css("backdrop-filter", "none")
    expect(page.locator("#opaque")).to_be_disabled()
    page.emulate_media(contrast="no-preference", forced_colors="active")
    expect(panel).to_have_css("backdrop-filter", "none")
    page.emulate_media(forced_colors="none")
    session = page.context.new_cdp_session(page)
    session.send("Emulation.setEmulatedMedia", {"features": [
        {"name": "prefers-reduced-transparency", "value": "reduce"}
    ]})
    expect(panel).to_have_css("backdrop-filter", "none")
    session.send("Emulation.setEmulatedMedia", {"features": []})
    session.detach()


def refresh(page):
    page.locator("#refresh").click()
    expect(page.locator("#refresh")).to_be_enabled(timeout=30000)


def fail_read(route):
    route.fulfill(status=503, json={"error": "模拟暂时离线"})


def unlock(page, secret):
    page.fill("#key", secret)
    page.click("#loginform button")
    expect(page.locator("#workspace")).to_be_visible(timeout=30000)


def check_large_text(browser, origin, secret, output):
    page = browser.new_page(locale="zh-CN", reduced_motion="reduce", has_touch=True,
                            viewport={"width": 320, "height": 880})
    visited = guard_docs(page, origin)
    methods = []
    page.on("request", lambda req: methods.append(req.method))
    # Use the browser font preference, not a screenshot scale or a CSS override.
    cdp = page.context.new_cdp_session(page)
    cdp.send("Page.setFontSizes", {"fontSizes": {"standard": 24, "fixed": 24}})
    page.goto(origin)
    unlock(page, secret)
    assert page.evaluate("getComputedStyle(document.documentElement).fontSize") == "21px"
    assert page.evaluate("""() => {
      const rect = selector => document.querySelector(selector).getBoundingClientRect();
      const buttons = [...document.querySelectorAll('.top button')];
      return document.documentElement.scrollWidth === 320 &&
        Math.abs(rect('#display').y - rect('#signout').y) < 2 &&
        buttons.every(el => el.offsetWidth >= 44 && el.offsetHeight === 44);
    }""")
    capture(page, output, "lxc-demo-large-320", full=False)
    for _ in range(2):
        page.keyboard.press("Tab")
    control = page.locator("#refresh")
    expect(control).to_be_focused()
    page.keyboard.press("Enter")
    expect(control).to_be_enabled()
    expect(control).to_be_focused()

    pending = []
    page.route("**/api/v1/status", lambda route: pending.append(route), times=1)
    with page.expect_request("**/api/v1/status"):
        page.keyboard.press("Enter")
    page.locator("#network-link").focus()
    pending[0].continue_()
    expect(control).to_be_enabled()
    expect(page.locator("#network-link")).to_be_focused()
    page.locator("#display").press("Enter")
    page.keyboard.press("Escape")
    expect(page.locator("#display")).to_be_focused()

    def locked():
        expect(page.locator("#login")).to_be_visible()
        expect(page.locator("#workspace")).to_be_hidden()
        expect(page.locator("#key")).to_have_value("")

    page.reload()
    locked()
    unlock(page, secret)
    page.goto(origin + "/style.css")
    page.go_back(wait_until="commit")
    locked()
    unlock(page, secret)
    # Headless Chromium can skip the back/forward cache; also exercise
    # pagehide directly without claiming that a real cache hit happened.
    page.evaluate("window.dispatchEvent(new PageTransitionEvent('pagehide', {persisted: true}))")
    locked()
    assert not visited and set(methods) == {"GET"}
    page.close()


def check_login(page, output):
    page.set_viewport_size({"width": 320, "height": 568})
    field = page.locator("#key")
    page.keyboard.press("Tab")
    expect(field).to_be_focused()
    page.keyboard.press("Tab")
    expect(page.locator("#loginform button")).to_be_focused()
    page.keyboard.press("Tab")
    expect(page.locator("#key-help summary")).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.locator("#key-help code")).to_have_text("management.key")
    expect(page.locator("#key-help p").first).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth") == 320
    capture(page, output, "login-help-320")
    page.keyboard.press("Enter")
    requests = []

    def record(request):
        requests.append(request.method)

    page.on("request", record)
    for invalid in ["格式错误" * 10, "x" * 257]:
        field.fill(invalid)
        field.press("Enter")
        expect(page.locator("#notice.error")).to_contain_text("格式不正确")
        expect(page.locator("body")).not_to_contain_text(invalid)
        expect(field).to_have_value("")
        expect(field).to_be_focused()
    assert not requests
    pending = []
    title = page.locator("#login-title")
    page.route("**/api/v1/status", lambda route: pending.append(route), times=1)
    field.fill("test-only-transient-disconnection" * 2)
    with page.expect_request("**/api/v1/status"):
        field.press("Enter")
    expect(title).to_have_attribute("aria-live", "polite")
    expect(title).to_have_text("正在读取状态")
    expect(page.locator("#workspace")).to_be_hidden()
    expect(field).to_be_disabled()
    fail_read(pending[0])
    expect(page.locator("#notice.error")).to_contain_text("模拟暂时离线")
    expect(title).to_have_text("打开管理面板")
    expect(field).to_have_value("")
    expect(field).to_be_focused()
    assert requests == ["GET"]
    page.remove_listener("request", record)
    page.set_viewport_size({"width": 1440, "height": 900})


def probe_label(page, report):
    checks = [c for c in report["checks"] if not c.get("optional")]
    bridges = page.locator("#create [name=bridge] option").count() > 1
    passed = sum(c["ok"] and (c["id"] != "ovs" or bridges) for c in checks)
    if passed:
        return f"{passed} / {len(checks)} 项通过"
    if any(not c["ok"] and c.get("status") != "unknown" for c in checks):
        return "未通过"
    return "待核实" if checks else "未上报"


def check_cache_verification(page, ipk):
    # These explicit POSTs never reach a manager. No download or fallback is permitted.
    path = "**/api/v1/dependencies/openclash-ipk/verify"
    controls = page.locator("#artifacts [data-verify]")
    verify = page.locator("#artifacts [data-verify=openclash-ipk]")
    message = page.locator("#notice")
    held = []

    def hold(route):
        request = route.request
        assert request.method == "POST" and not request.post_data
        assert request.headers.get("authorization", "").startswith("Bearer ")
        held.append(route)

    def start():
        with page.expect_request(path):
            verify.click()
        expect(verify).to_be_disabled()
        expect(message).to_be_hidden()
        assert len(held) == 1
        return held.pop()

    page.route(path, hold)
    try:
        expect(controls).to_have_count(2)
        valid = {key: ipk[key] for key in ("id", "size", "sha256")}
        pending = start()
        refresh(page)
        expect(verify).to_be_disabled()
        expect(controls.last).to_be_disabled()
        pending.fulfill(json=valid)
        expect(message).to_contain_text("SHA-256 与清单一致")
        expect(message).to_contain_text("未验证发布者签名")
        expect(message).to_contain_text("不代表已安装")
        expect(page.locator("#file-state")).to_contain_text("插件安装与运行未探测")
        start().fulfill(json=dict(valid, sha256="0" * 64))
        expect(page.locator("#notice.error")).to_contain_text("结果与清单不符")
        start().fulfill(status=404, json={"error": "未找到缓存文件"})
        expect(page.locator("#notice.error")).to_contain_text("未找到缓存文件")
        pending = start()
        page.clock.fast_forward(126000)
        expect(page.locator("#notice.error")).to_contain_text("校验超时")
        pending.abort()
        expect(verify).to_be_disabled()  # Expired catalog cannot re-enable a scan.
        expect(page.locator("#artifacts .good")).to_have_count(0)
        refresh(page)
        expect(verify).to_be_enabled()
    finally:
        page.unroute(path, hold)


def check_package_cache(page, data):
    # Reuse the synthetic dashboard. A file on the host
    # cannot prove guest installation, execution, or even current integrity.
    ipk, apk = packages = [
        {"id": "openclash-" + fmt, "kind": "package", "name": "OpenClash " + fmt,
         "format": fmt, "version": "fixture", "url": "https://fixture.invalid/" + fmt,
         "cached": fmt == "ipk", "sha256": "a" * 64, "size": 2048} for fmt in ("ipk", "apk")
    ]
    data["dependencies"] = packages
    summary = page.locator("#file-state")
    cache = page.locator("#move-cache")
    package_state = summary.locator('dt:has-text("OpenClash 缓存") + dd')
    labels = page.locator("#artifacts [data-cache-state]")
    downloads = page.locator("#artifacts [data-download]")
    refresh(page)
    expect(package_state).to_have_text("仅 IPK")
    expect(summary).to_contain_text("插件安装与运行未探测")
    expect(page.locator("#verdict")).to_have_text("必要项通过")
    expect(cache.locator("dd")).to_have_text(["未上报", "未上报", "已缓存 · 2,048 B", "未见缓存"])
    page.locator(".files button").click()
    expect(labels).to_have_text(["已缓存", "未见缓存"])
    expect(page.locator("#artifacts .good")).to_have_count(0)
    expect(downloads).to_have_count(1)
    expect(downloads).to_have_attribute("data-download", "openclash-apk")
    expect(downloads).to_be_enabled()
    details = page.locator("#artifacts details").first
    details.locator("summary").press("Enter")
    page.clock.fast_forward(121000)
    expect(details.locator("summary")).to_be_focused()
    expect(details.locator("dl")).to_be_visible()
    expect(labels).to_have_text(["待刷新", "待刷新"])
    expect(package_state).to_have_text("待刷新")
    expect(cache.locator("dd")).to_have_text(["待刷新"] * 4)
    expect(downloads).to_be_disabled()
    refresh(page)
    expect(downloads).to_be_enabled()

    apk["cached"] = True
    refresh(page)
    expect(package_state).to_have_text("IPK、APK")
    check_cache_verification(page, ipk)
    expect(downloads).to_have_count(0)
    expect(summary).to_contain_text("插件安装与运行未探测")
    # Only an explicit false supports offering a download.
    del apk["cached"]
    refresh(page)
    expect(package_state).to_have_text("部分未上报")
    expect(labels).to_have_text(["已缓存", "未上报"])
    expect(downloads).to_have_count(0)
    ipk["cached"] = "false"
    refresh(page)
    expect(labels).to_have_text(["未上报", "未上报"])
    expect(package_state).to_have_text("未上报")
    expect(cache.locator("dd")).to_have_text(["未上报"] * 4)
    expect(downloads).to_have_count(0)
    data["dependencies"] = 503
    refresh(page)
    expect(package_state).to_have_text("读取失败")
    expect(cache.locator("dd")).to_have_text(["读取失败"] * 4)
    expect(downloads).to_have_count(0)

    data["dependencies"] = packages
    ipk["cached"], apk["cached"] = False, True
    refresh(page)
    expect(package_state).to_have_text("仅 APK")
    page.route("**/api/v1/status", fail_read, times=1)
    refresh(page)
    expect(labels).to_have_text(["待刷新", "待刷新"])
    expect(package_state).to_have_text("待刷新")
    expect(downloads).to_be_disabled()
    refresh(page)
    expect(downloads).to_be_enabled()
    page.route("**/api/v1/dependencies", lambda r: r.fulfill(status=403, body="fixture-only"), times=1)
    page.locator("#refresh").click()
    expect(page.locator("#notice.error")).to_contain_text("管理员权限")
    expect(page.locator("#workspace")).to_be_hidden()
    for el in (summary, cache, page.locator("#artifacts")):
        expect(el).to_be_empty()
    data["dependencies"] = []
    unlock(page, "synthetic-dashboard-fixture-only-123")


def check_refresh_dialog(page, status, calls):
    # A gateway can expire after the user opens display settings while a
    # keyboard refresh is pending. A valid reply must not steal focus.
    original = page.viewport_size
    page.set_viewport_size({"width": 320, "height": 880})
    settings = page.locator("#appearance")
    refresh_control = page.locator("#refresh")
    for expired in (False, True):
        pending = []
        before = len(calls)
        page.route("**/api/v1/status", lambda route: pending.append(route), times=1)
        with page.expect_request("**/api/v1/status") as request:
            refresh_control.press("Enter")
        expect(refresh_control).to_be_disabled()
        page.locator("#display").press("Enter")
        expect(settings).to_be_visible()
        expect(settings.locator(":focus")).to_have_count(1)
        assert request.value.method == "GET" and len(pending) == 1
        if not expired:
            pending[0].fulfill(json=status)
            expect(refresh_control).to_be_enabled()
            expect(settings).to_be_visible()
            expect(settings.locator(":focus")).to_have_count(1)
            assert calls[before:] == ["GET"] * 3
            page.keyboard.press("Escape")
            expect(page.locator("#display")).to_be_focused()
            continue
        pending[0].fulfill(status=200, content_type="text/plain", body="invalid token")
        expect(page.locator("#notice.error")).to_contain_text("重新登录飞牛")
        expect(page.locator("dialog[open]")).to_have_count(0)
        expect(page.locator("#workspace")).to_be_hidden()
        expect(page.locator("#file-state")).to_be_empty()
        expect(page.locator("#move-cache")).to_be_empty()
        expect(page.locator("#key")).to_have_value("")
        expect(page.locator("#key")).to_be_focused()
        assert len(calls) == before  # No further probes or replay while locked.
        unlock(page, "synthetic-dashboard-fixture-only-123")
        expect(refresh_control).to_be_enabled()
    if original:
        page.set_viewport_size(original)


def check_bridge_evidence(page, data):
    # A visible bridge is still inspectable when no local link is ready for review.
    report = data["status"]["report"]
    issues = page.locator("#issues")
    option = page.locator('#create [name=bridge] option[value="test-lan"]')
    up = {"bridge": "test-lan", "status": "up", "operState": "up", "carrier": "on"}
    down = dict(up, status="down", operState="down", carrier="unknown")
    report["bridgeLinks"] = [down, dict(up, bridge="removed")]
    refresh(page)
    expect(page.locator("#bridge-count")).to_have_text("1 个可见")
    expect(page.locator("#verdict")).to_have_text("必要项通过")
    expect(issues).to_contain_text("网络计划未就绪")
    expect(issues).to_contain_text("1 个不可用")
    expect(issues).to_contain_text("未验证来宾转发")
    expect(option).to_contain_text("链路不可用")
    expect(option).to_be_enabled()
    expect(page.locator("#create button")).to_be_enabled()
    for signals in (None, [], [dict(up, bridge="removed")], [down, up], [dict(up, carrier="off")]):
        report["bridgeLinks"] = signals
        refresh(page)
        expect(issues).to_contain_text("1 个待核实")
        expect(issues).not_to_contain_text("1 个不可用")
        expect(option).to_contain_text("链路待核实")
        expect(page.locator("#links")).to_contain_text("链路待核实")
    data["bridges"] = ["test-lan", "test-down", "test-new"]
    report["bridgeLinks"] = [up, dict(down, bridge="test-down")]
    refresh(page)
    expect(issues).to_contain_text("部分网桥需复核")
    expect(issues).to_contain_text("1 个不可用，1 个待核实")
    expect(option).to_have_text("test-lan")
    data["bridges"] = ["test-lan"]
    refresh(page)
    expect(issues).not_to_contain_text("部分网桥需复核")
    expect(issues).not_to_contain_text("网络计划未就绪")
    expect(page.locator("#addresses")).to_contain_text("仅预览，不接入网络")
    # A stale host signal cannot establish that the previously visible bridge
    # is still up. Keep the form selection, not the old carrier or migration data.
    navigate(page, "network")
    selector = page.locator('#create [name=bridge]')
    selector.select_option("test-lan")
    links = page.locator("#links")
    move = page.locator("#move-host")
    for failed in (False, True):
        expect(links).to_contain_text("宿主接口已启用")
        expect(move).to_contain_text("1 个可见")
        if failed:
            page.route("**/api/v1/status", fail_read, times=1)
            refresh(page)
        else:
            page.clock.fast_forward(121000)
        expect(page.locator("#bridge-count")).to_have_text("待刷新")
        expect(links).not_to_contain_text("宿主接口已启用")
        expect(links).not_to_contain_text("有载波")
        expect(links).to_contain_text("链路待核实")
        expect(option).to_contain_text("链路待核实")
        expect(selector).to_have_value("test-lan")
        expect(move).not_to_contain_text("个可见")
        expect(move).not_to_contain_text("项通过")
        expect(move).to_contain_text("待刷新")
        refresh(page)
        expect(page.locator("#bridge-count")).to_have_text("1 个可见")
        expect(links).to_contain_text("宿主接口已启用")
        expect(selector).to_have_value("test-lan")
    navigate(page, "overview")
    del report["bridgeLinks"]


def check_runtime_admission(page, data):
    # Even a green host and a complete catalog are not a running guest.
    previous = data["instances"]
    report = data["status"]["report"]
    checks = report["checks"]
    firewall = ["nf_tables_inet", "ip_multiple_tables", "nf_conntrack", "nft_ct",
                "nf_nat", "nft_chain_nat", "nft_redir", "nft_fib_inet"]
    report["checks"] = checks + [{"id": key, "ok": True} for key in firewall]
    missing = {"state": "unknown", "source": "none", "reason": "not-configured"}
    lxc = {"runtime": "lxc", "instances": [], "instanceControl": "unavailable", "guest": missing}
    data["instances"] = lxc
    refresh(page)
    expect(page.locator("#guest")).to_have_text("未确认")
    expect(page.locator("#guest-note")).to_have_text("未配置来宾诊断")
    expect(page.locator("#issues")).to_contain_text("容器控制未接入")
    expect(page.locator("#instances button")).to_have_count(0)
    group = page.locator('#checks [data-group="Firewall4 与策略路由"]')
    expect(group).to_have_attribute("data-ids", " ".join(firewall))
    expect(page.locator("#verdict")).to_have_text("必要项通过")
    # The browser's wall clock need not match the manager's. Age is bounded
    # on the server and continues advancing without any additional requests.
    data["status"]["observedAt"] = "2026-01-01T00:00:00Z"
    sample = {"source": "operator-snapshot", "reason": "observed", "state": "running",
              "checkedAtMs": 1767225600000, "observedAtMs": 1767225580000}
    data["instances"] = dict(lxc, guest=sample)
    refresh(page)
    expect(page.locator("#guest")).to_have_text("采样时运行")
    expect(page.locator("#guest-note")).to_contain_text("管理员快照 · 非实时")
    expect(page.locator("#file-state")).to_contain_text("插件安装与运行未探测")
    expect(page.locator("#instances button")).to_have_count(0)
    page.clock.fast_forward(10001)
    expect(page.locator("#guest")).to_have_text("未确认")
    expect(page.locator("#guest-note")).to_contain_text("已过期")
    expect(page.locator("#freshness")).to_be_hidden()
    data["instances"] = dict(lxc, guest=dict(sample, state="stopped"))
    refresh(page)
    expect(page.locator("#guest")).to_have_text("采样时关机")
    data["instances"] = 503
    refresh(page)
    expect(page.locator("#guest")).to_have_text("未确认")
    expect(page.locator("#guest-note")).to_have_text("来宾状态读取失败")
    for invalid in (dict(sample, source="journal"), dict(sample, observedAtMs=1767225600001),
                    dict(sample, checkedAtMs=1767225610000), dict(sample, state="starting")):
        data["instances"] = dict(lxc, guest=invalid)
        refresh(page)
        expect(page.locator("#guest")).to_have_text("未确认")
    del data["status"]["observedAt"]
    for wrong in [dict(lxc, runtime="kvm"),
                  {"instances": [{"config": {"name": "wrong-backend"}, "state": "running"}]}]:
        data["instances"] = wrong
        refresh(page)
        expect(page.locator("#freshness")).to_contain_text("当前状态未确认")
        expect(page.locator("#guest-note")).to_have_text("待刷新")
        expect(page.locator("#instances")).not_to_contain_text("wrong-backend")
        expect(page.locator("#create button")).to_be_disabled()
    report["checks"] = checks
    data["instances"] = previous
    refresh(page)
    expect(page.locator("#guest-note")).to_have_text("缺少可信来宾状态")


def check_readouts(page):
    # Only the page shell is real. No request to the manager is needed here,
    # including when exercising responses shaped like KVM live mode.
    page.clock.install()
    checks = [{"id": "tun", "ok": True}, {"id": "ovs", "ok": True}]
    status = {"runtime": "lxc", "live": False, "demo": False, "managerUptimeSeconds": 0,
              "report": {"ready": True, "checks": checks}}
    data = {"status": status, "bridges": ["test-lan"], "instances": {"instances": []},
            "dependencies": [], "exports": {"limit": 80, "truncated": False, "exports": []}}
    calls = []

    def reply(route):
        req = route.request
        calls.append(req.method)
        if req.method != "GET":
            return route.abort()
        value = data[req.url.rsplit("/", 1)[1]]
        if value == 503:
            return fail_read(route)
        route.fulfill(content_type="application/json", body=json.dumps(value))

    page.route("**/api/v1/**", reply)
    unlock(page, "synthetic-dashboard-fixture-only-123")
    expect(page.locator("#uptime")).to_contain_text("不足 1 秒")
    expect(page.locator("#verdict")).to_have_text("必要项通过")
    expect(page.locator("#file-state")).to_contain_text("未上报")
    page.clock.fast_forward(121000)
    expect(page.locator("#freshness")).to_contain_text("超过 2 分钟")
    expect(page.locator("#verdict")).to_have_text("待刷新")
    expect(page.locator(".gauge")).to_be_hidden()
    refresh(page)
    expect(page.locator("#freshness")).to_be_hidden()
    check_package_cache(page, data)
    check_refresh_dialog(page, status, calls)
    check_bridge_evidence(page, data)
    check_runtime_admission(page, data)
    data["bridges"] = 503
    refresh(page)
    expect(page.locator("#bridge-count")).to_have_text("读取失败")
    expect(page.locator("#verdict")).to_have_text("待核实")
    expect(page.locator("#readiness")).to_have_text("1 / 2 项通过")
    expect(page.locator("#passed-arc")).to_have_class("wait")
    expect(page.locator("#move-host")).to_contain_text("1 / 2 项通过")
    expect(page.locator("#checks")).to_contain_text("随后未能核实")
    status["report"] = {"ready": False, "checks": [{"id": "ovs", "ok": False, "status": "unknown"}]}
    data["bridges"] = []
    refresh(page)
    expect(page.locator("#readiness")).to_have_text("待核实")
    expect(page.locator("#bridge-count")).to_have_text("未检出")
    expect(page.locator(".gauge")).to_be_hidden()
    status.update(runtime="kvm", live=True, report={"ready": True, "checks": checks})
    data["bridges"] = ["test-lan"]
    rows = data["instances"]["instances"]
    rows.append({"config": {"id": "one", "name": "甲"}, "state": "unknown"})
    refresh(page)
    expect(page.locator("#guest-note")).to_have_text("待核实 1")
    rows.append({"config": {"id": "two", "name": "乙", "bridge": "test-lan"}, "state": "running"})
    refresh(page)
    expect(page.locator("#guest-note")).to_have_text("运行 1 · 待核实 1")

    # A modal opened against a fresh observation must not submit it after
    # expiry. A subsequent partial refresh must not make an unknown bridge usable.
    navigate(page, "network")
    def try_connect():
        page.get_by_role("button", name="试接 OVS", exact=True).click()
        for field in page.locator("#modalBody input").all():
            field.check()

    def blocked_connect():
        page.get_by_role("button", name="试接 75 秒", exact=True).click()
        expect(page.locator("#modalNotice")).to_contain_text("网桥或实例状态待核实")
        assert set(calls) == {"GET"}
        page.keyboard.press("Escape")
        expect(page.locator("#modal")).to_be_hidden()

    try_connect()
    page.clock.fast_forward(121000)
    blocked_connect()
    data["bridges"] = 503
    refresh(page)
    try_connect()
    blocked_connect()
    data["bridges"] = ["test-lan"]
    refresh(page)
    data["status"] = 503
    refresh(page)
    expect(page.locator("#freshness")).to_contain_text("当前状态未确认")
    expect(page.locator("#verdict")).to_have_text("待刷新")
    assert set(calls) == {"GET"}


def check_gateway(page, secret):
    # fnOS may respond with HTTP 200 even after the desktop session has ended.
    for status, mime, message in [
        (200, "text/plain; charset=utf-8", "重新登录飞牛"),
        (200, "text/html", "重新登录飞牛"),
        (403, "text/plain", "管理员权限"),
        (401, "application/json", "管理密钥无效"),
    ]:
        page.route("**/api/v1/status", lambda route: route.fulfill(
            status=status, content_type=mime, body="invalid token / private-marker"
        ), times=1)
        page.click("#refresh")
        expect(page.locator("#workspace")).to_be_hidden()
        expect(page.locator("#notice.error")).to_contain_text(message)
        expect(page.locator("#notice.error")).not_to_contain_text("private-marker")
        expect(page.locator("#key")).to_have_value("")
        expect(page.locator("#move-host")).to_be_empty()
        expect(page.locator("#move-cache")).to_be_empty()
        unlock(page, secret)


def check_move(page, output, secret, demo, visited):
    panel = page.locator("#lxc-migration")
    host = panel.locator("#move-host")
    cache = panel.locator("#move-cache")
    link = panel.get_by_role("link")
    requests = []

    def record(req):
        requests.append(req.method)

    page.on("request", record)
    for width in (320, 1440):
        page.set_viewport_size({"width": width, "height": 900})
        navigate(page, "migration")
        expect(panel).to_be_visible()
        expect(page.locator("#kvm-migration")).to_be_hidden()
        expect(panel.locator("input, form, select")).to_have_count(0)
        expect(panel).to_contain_text("不能执行离线迁移")
        expect(panel).to_contain_text("两端是否兼容尚未确认")
        assert secret not in panel.inner_html() and "192.168." not in panel.inner_text()
        assert page.evaluate("document.documentElement.scrollWidth") == width
        capture(page, output, ("lxc-demo" if demo else "lxc") + f"-move-{width}")
        for count, name, tab in [(2, "查看概览", "overview"), (3, "查看依赖", "dependencies")]:
            expect(page.locator("#title")).to_be_focused()
            for _ in range(count):
                page.keyboard.press("Tab")
            expect(panel.get_by_role("button", name=name)).to_be_focused()
            page.keyboard.press("Enter")
            expect(page.locator(f"[data-section={tab}]")).to_be_visible()
            navigate(page, "migration")
    assert not requests and not visited  # no data requests or automatic external navigation
    expect(link).to_have_attribute("href", MIGRATION_DOCS)
    assert "noreferrer" in link.get_attribute("rel").split()
    for _ in range(4):
        page.keyboard.press("Tab")
    expect(link).to_be_focused()
    with page.context.expect_page() as opened:
        page.keyboard.press("Enter")
    docs = opened.value
    expect(docs.locator("body")).to_contain_text("Offline documentation fixture")
    assert docs.evaluate("window.opener === null") and visited == [True]
    docs.close()

    if demo:
        expect(host).to_contain_text("模拟环境")
        expect(cache).not_to_contain_text("已缓存")
    else:
        with page.expect_response("**/api/v1/status") as response:
            refresh(page)
        status = response.value.json()
        expect(host).to_contain_text(probe_label(page, status["report"]))
        restricted = {"arch": "amd64", "backend": "incus", "checks": [
            {"id": "incus-api", "ok": True}, {"id": "tun", "ok": False, "status": "unknown"},
            {"id": "lxc-info", "ok": False, "optional": True, "detail": "private-marker"}]}
        page.route("**/api/v1/status", lambda r: r.fulfill(json={**status, "report": restricted}), times=1)
        page.route("**/api/v1/bridges", fail_read, times=1)
        page.route("**/api/v1/dependencies", fail_read, times=1)
        refresh(page)
        expect(host).to_contain_text("1 / 2 项通过")
        expect(host).to_contain_text("读取失败")
        expect(cache.locator("dd")).to_have_text(["读取失败"] * 4)
        expect(panel).to_contain_text("1 项待核实")
        expect(panel).not_to_contain_text("private-marker")
        refresh(page)
        expect(cache).not_to_contain_text("读取失败")
    assert all(method == "GET" for method in requests)
    page.remove_listener("request", record)
    navigate(page, "overview")


def check_file_control(page, output, secret):
    navigate(page, "dependencies")
    page.locator("#artifact-title").click()
    source = page.locator("#artifactImport [name=file]")
    selected = page.locator("#artifactImport .file-name")
    kind = page.locator("#artifactImport [name=kind]")
    expect(page.locator("#artifacts")).not_to_contain_text("容器根文件系统")
    expect(kind).to_have_value("")
    page.set_viewport_size({"width": 320, "height": 660})
    source.focus()
    requests = []

    def record(req):
        requests.append(req.method)

    page.on("request", record)
    with page.expect_file_chooser() as picker:
        source.press("Enter")
    picker.value.set_files({
        "name": "测试样本-" + "a" * 82 + ".img.gz",
        "mimeType": "application/gzip", "buffer": bytes(1500)
    })
    expect(selected).to_contain_text("测试样本")
    expect(selected).to_contain_text(".img.gz")
    expect(kind).to_have_value("local-x86-64")
    expect(page.locator("#artifactImport .file-size")).to_have_text("1,500 B")
    expect(page.locator("#artifactImport [name=digest]")).to_have_value("")
    assert not requests, requests
    assert page.evaluate("document.documentElement.scrollWidth") == 320
    capture(page, output, "kvm-picker-320")
    source.set_input_files({"name": "测试样本.IMG", "mimeType": "application/octet-stream", "buffer": bytes(512)})
    expect(kind).to_have_value("local-raw-x86-64")
    refresh(page)
    expect(kind).to_have_value("local-raw-x86-64")
    expect(selected).to_contain_text("测试样本")
    page.route("**/api/v1/status", lambda route: route.fulfill(
        status=200, content_type="text/plain", body="invalid token"
    ), times=1)
    page.locator("#refresh").click()
    expect(page.locator("#workspace")).to_be_hidden()
    expect(selected).to_have_text("未选择")
    expect(source).to_have_value("")
    assert "测试样本" not in page.evaluate("JSON.stringify([localStorage, sessionStorage])")
    assert all(method == "GET" for method in requests)
    page.remove_listener("request", record)
    page.set_viewport_size({"width": 1440, "height": 900})
    unlock(page, secret)


def delayed_upload(page, selector, url):
    # Hold only a request to the local test manager, never the user's server.
    pending = []
    page.route(url, lambda route: pending.append(route), times=1)
    with page.expect_request(url):
        page.locator(selector + " button").click()
    expect(page.locator(selector + " [name=file]")).to_be_disabled()
    expect(page.locator(selector + " button")).to_be_disabled()
    status = page.locator(selector + " + .transfer")
    expect(status).to_contain_text("等待服务端校验确认")
    assert not status.locator("progress").evaluate("el => el.hasAttribute('value')")
    with page.expect_response(url) as reply:
        pending[0].continue_()
    expect(status).to_have_count(0)
    expect(page.locator(selector + " button")).to_be_enabled()
    return reply.value


def with_firmware(archive):
    # Extend only our synthetic KVM demo archive with an inert EFI marker.
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as demo:
        config = json.load(demo.extractfile("manifest.json"))
        disk = demo.extractfile("disk0.raw").read(4097)
        assert len(disk) == 4096
    marker = b"demo only"
    config["files"].append({"name": "efi.vars", "size": len(marker),
                            "sha256": hashlib.sha256(marker).hexdigest()})
    manifest = json.dumps(config).encode()
    entries = [("manifest.json", manifest), ("disk0.raw", disk), ("efi.vars", marker)]
    checks = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in entries)
    entries.insert(1, ("SHA256SUMS", checks.encode()))
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as out:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            out.addfile(info, io.BytesIO(data))
        size = out.offset + 1024  # exactly two terminal tar blocks
    return gzip.compress(buffer.getvalue()[:size])


def check_restore(page, archive, output):
    def upload(contents, delayed=False):
        page.set_input_files("#import [name=file]", {
            "name": "demo.fnrb", "mimeType": "application/octet-stream", "buffer": contents
        })
        if delayed:
            return delayed_upload(page, "#import", "**/api/v1/import")
        with page.expect_response("**/api/v1/import") as response:
            page.locator("#import button").click()
        expect(page.locator("#import button")).to_be_enabled()
        return response.value

    def instances():
        with page.expect_response("**/api/v1/instances") as response:
            refresh(page)
        return response.value.json()["instances"]

    original, = instances()
    assert original["state"] == "stopped"
    posts = []
    page.on("request", lambda req: posts.append(req.url) if req.method == "POST" else None)
    page.route("**/api/v1/import", lambda route: route.fulfill(status=201, json={"imported": True}), times=1)
    upload(archive)
    expect(page.locator("#notice.error")).to_contain_text("结果未确认")
    assert upload(archive[:-9]).status == 400
    expect(page.locator("#notice.error")).to_be_visible()
    assert instances() == [original]

    response = upload(archive, delayed=True)
    assert response.status == 201
    copy = response.json()
    assert copy["imported"] and copy["hold"] == "network" and copy["id"] != original["config"]["id"]
    expect(page.locator("#import [name=file]")).to_have_value("")
    expect(page.locator("#import .file-name")).to_have_text("未选择")
    expect(page.locator("#notice")).to_contain_text(copy["id"])
    row = page.locator("#instances .item").filter(has_text=copy["id"])
    expect(row).to_contain_text("等待复核")
    expect(row.locator("button")).to_have_count(1)
    assert not any(url.endswith(("/start", "/connect", "/review")) for url in posts)
    row.get_by_text("映射网桥").click()
    modal = page.locator("#modalBody")
    expect(modal).to_contain_text(copy["mac"])
    expect(modal).to_contain_text(copy["bridge"])
    expect(modal.locator("select")).to_have_value("")
    capture(page, output, "kvm-demo-map", full=False)
    page.set_viewport_size({"width": 320, "height": 568})
    assert modal.evaluate("el => el.scrollWidth <= el.clientWidth")
    expect(page.locator("#close")).to_be_in_viewport()
    modal.locator("select").select_option("ovs-demo-lan")
    modal.locator("input").fill("00:11:22:33:44:55")
    modal.get_by_role("button", name="保存映射", exact=True).click()
    expect(page.locator("#modalNotice")).to_be_visible()
    modal.get_by_text("生成新 MAC").click()
    fresh = modal.locator("input").input_value()
    assert re.fullmatch(r"02(:[0-9a-f]{2}){5}", fresh)
    modal.get_by_role("button", name="保存映射", exact=True).click()
    expect(row.get_by_text("断网启动")).to_be_visible()
    expect(page.locator("#notice")).to_contain_text("已映射到 ovs-demo-lan")
    assert not any(url.endswith(("/start", "/connect")) for url in posts)
    current = instances()
    assert len(current) == 2 and original in current
    restored = next(e for e in current if e["config"]["id"] == copy["id"])
    assert restored["state"] == "stopped" and not restored["connected"]
    assert restored["config"]["bridge"] == "ovs-demo-lan" and restored["config"]["mac"] == fresh
    row.get_by_text("断网启动").click()
    row.get_by_text("控制台说明").click()
    expect(modal.locator("pre")).to_have_count(1)  # verification only, no first-boot script
    page.locator("#close").click()
    row.get_by_text("关机").click()
    expect(row.get_by_text("断网启动")).to_be_visible()

    navigate(page, "migration")
    firmware = upload(with_firmware(archive))
    assert firmware.status == 201 and firmware.json()["hold"] == "firmware"
    locked = page.locator("#instances .item").filter(has_text=firmware.json()["id"])
    expect(locked).to_contain_text("含 EFI 固件状态")
    expect(locked.locator("button")).to_have_count(0)
    assert page.evaluate("document.documentElement.scrollWidth") == 320
    capture(page, output, "kvm-demo-restored-320")
    assert sum(url.endswith("/start") for url in posts) == 1
    assert not any(url.endswith("/connect") for url in posts)
    page.set_viewport_size({"width": 1440, "height": 900})
    navigate(page, "migration")


def check_export_index(page, output):
    listing = page.locator("#export-index")
    rows = page.locator("#exports .item")
    with page.expect_response("**/api/v1/exports") as response:
        refresh(page)
    data = response.value.json()
    entry, = data["exports"]
    assert not data["truncated"] and data["limit"] == 80
    expect(rows).to_have_count(1)  # current task and disk entry have the same ID
    expect(rows).to_contain_text("本次导出")
    expect(rows).to_contain_text(entry["id"])
    expect(rows).to_contain_text("文件修改于")
    expect(listing).to_contain_text("另行确认")
    capture(page, output, "kvm-demo-archive")

    # Simulated older entries exercise the maximum display count on mobile.
    fixture = {"limit": 80, "truncated": True, "exports": [entry] + [
        {"id": f"{n:024x}", "sizeBytes": 2**30, "modifiedAt": "2024-02-02T14:36:15Z"}
        for n in range(1, 80)]}
    page.route("**/api/v1/exports", lambda r: r.fulfill(json=fixture), times=1)
    refresh(page)
    expect(listing).to_contain_text("仅列最近 80 份")
    expect(rows).to_have_count(80)
    expect(rows.nth(1)).to_contain_text("1.00 GiB")
    expect(rows.last).to_be_hidden()
    for width in (1440, 1001, 801, 390, 320):
        page.set_viewport_size({"width": width, "height": 860})
        assert page.evaluate("document.documentElement.scrollWidth") == width
    capture(page, output, "kvm-synthetic-archive-320")
    page.locator("#exports summary").press("Enter")
    expect(rows.last).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth") == 320
    page.set_viewport_size({"width": 1440, "height": 900})

    # A failed or invalid read is not an empty directory. Retain the known
    # session job without rendering a download URL from an invalid record.
    bad = {**data, "exports": [{**entry, "id": "invalid"}]}
    for handler in [fail_read, lambda r: r.fulfill(json=bad)]:
        page.route("**/api/v1/exports", handler, times=1)
        refresh(page)
        expect(listing).to_contain_text("读取失败")
        expect(rows).to_have_count(1)
        expect(rows).to_contain_text("尚未在归档列表核实")
        expect(rows).to_contain_text(entry["id"])
        expect(page.locator("#service")).to_have_text("已响应")
    refresh(page)
    expect(rows).to_contain_text("文件修改于")


def check_interrupted_save(page, output, expected_size=None):
    # A delayed writable proves receiving the last byte is not persistence.
    # There is no system file picker or real user file in this fixture.
    page.evaluate("""omitSize => {
      window.testStream = { calls: 0, aborts: 0, closes: 0 };
      window.showSaveFilePicker = async () => {
        testStream.calls++;
        return {createWritable: async () => ({
          write: () => new Promise(resolve => { testStream.resume = resolve }),
          close: async () => { testStream.closes++ },
          abort: async () => { testStream.aborts++; testStream.resume() }
        })};
      };
      if (omitSize) {
        window.actualFetch = window.fetch;
        window.fetch = async (...args) => {
          const response = await actualFetch(...args);
          if (!response.url.includes('/exports/')) return response;
          const headers = new Headers(response.headers);
          headers.delete('Content-Length');
          return new Response(response.body, {status:response.status, headers});
        };
      }
    }""", expected_size is None)
    save = page.get_by_role("button", name="保存到电脑")
    expect(save).to_be_enabled(timeout=10000)
    if not expected_size:
        page.evaluate("() => { window.testSave = window.showSaveFilePicker; window.showSaveFilePicker = undefined }")
        save.click()
        expect(page.locator("#notice.error")).to_contain_text("大小未知")
        page.evaluate("() => { window.showSaveFilePicker = window.testSave }")
    save.click()
    status = page.locator("#exports .transfer")
    bar = status.locator("progress")
    if expected_size:
        expect(status).to_contain_text("尚未确认保存")
        assert bar.evaluate("el => el.max") == expected_size
        assert bar.evaluate("el => el.value") > 0
        refresh(page)
        expect(save).to_be_disabled()
        expect(status).to_be_visible()
        expect(page.locator("#jobs")).to_contain_text("已生成迁移包")
        capture(page, output, "kvm-demo-receiving", full=False)
        page.route("**/api/v1/status", fail_read, times=1)
        refresh(page)
        expect(page.locator("#observed")).to_contain_text("刷新失败")
        status.get_by_text("取消下载").click()
        expect(status).to_have_count(0)
        expect(page.locator("#notice")).to_contain_text("已取消")
        expect(save).to_be_disabled()
        refresh(page)
        expect(save).to_be_enabled()
    else:
        expect(status).to_contain_text("未提供总大小")
        assert not bar.evaluate("el => el.hasAttribute('value')")
        page.evaluate("() => { window.fetch = window.actualFetch }")
        page.route("**/api/v1/exports", fail_read, times=1)
        refresh(page)
        expect(page.locator("#export-index")).to_contain_text("读取失败")
        expect(status.get_by_text("取消下载")).to_be_enabled()
        page.route("**/api/v1/status", lambda route: route.fulfill(
            status=200, content_type="text/plain", body="invalid token"
        ), times=1)
        page.locator("#refresh").click()
        expect(page.locator("#workspace")).to_be_hidden()
        expect(page.locator("#notice.error")).to_contain_text("重新登录飞牛")
        expect(page.locator("#exports")).to_be_empty()
    counts = page.evaluate("() => [testStream.calls, testStream.aborts, testStream.closes]")
    assert counts == [1, 1, 0], counts


def check_download(page, secret, output=None):
    navigate(page, "migration")
    save = page.get_by_role("button", name="保存到电脑")
    downloads = []
    page.on("download", lambda download: downloads.append(download))
    # Exercise both the Blob fallback and streaming support without any native
    # file picker. The manager here is in demo mode with a synthetic disk.
    page.evaluate("window.showSaveFilePicker = undefined")
    with page.expect_download() as result:
        save.click()
    expect(page.locator("#notice")).to_contain_text("已交给浏览器")
    with result.value.path().open("rb") as stored:
        assert stored.read(3) == bytes([0x1F, 0x8B, 8])
    page.evaluate("""() => {
      window.pickerCalls = 0; window.written = 0; window.saved = false;
      window.showSaveFilePicker = async () => {
        window.pickerCalls++;
        return {createWritable: async () => ({
          write: async chunk => { window.written += chunk.length },
          close: async () => { window.saved = true },
          abort: async () => { window.saved = false }
        })};
      };
    }""")
    save.click()
    expect(save).not_to_have_attribute("aria-busy", "true")
    expect(page.locator("#notice")).to_contain_text("已保存到所选位置")
    assert page.evaluate("window.saved")
    assert page.evaluate("window.written") == result.value.path().stat().st_size
    assert page.evaluate("window.pickerCalls") == 1
    check_interrupted_save(page, output, result.value.path().stat().st_size)
    check_restore(page, result.value.path().read_bytes(), output)

    def bad_archive(route):
        name = "router-" + route.request.url.split("/")[-1] + ".fnrb"
        route.fulfill(status=200, content_type="application/octet-stream", body="invalid token",
                      headers={"Content-Disposition": "attachment; filename=" + name})

    page.route("**/api/v1/exports/*", bad_archive, times=1)
    save.click()
    expect(page.locator("#notice.error")).to_contain_text("不是有效的迁移包")
    page.route("**/api/v1/exports/*", lambda route: route.fulfill(
        status=200, content_type="text/plain", body="invalid token"
    ), times=1)
    save.click()
    expect(page.locator("#workspace")).to_be_hidden()
    expect(page.locator("#notice.error")).to_contain_text("重新登录飞牛")
    assert page.evaluate("window.testStream.calls") == 1 and len(downloads) == 1
    unlock(page, secret)
    expect(page.locator("#jobsWrap")).to_be_hidden()
    navigate(page, "migration")
    expect(page.locator("#exports .item")).to_have_count(1)
    expect(page.locator("#exports")).to_contain_text("历史迁移包")
    filename = re.fullmatch(r"router-([0-9a-f]{24})\.fnrb", result.value.suggested_filename)
    assert filename
    expect(page.locator("#exports")).to_contain_text(filename[1])
    expect(page.locator("#exports")).not_to_contain_text("已保存")
    check_interrupted_save(page, output)
    unlock(page, secret)
    expect(page.locator("#jobsWrap")).to_be_hidden()


def check_plan(page, output, secret):
    expect(page.locator("#import button")).to_be_disabled()
    expect(page.locator("#artifactImport button")).to_be_disabled()
    expect(page.locator("#artifactImport [name=file]")).to_be_disabled()
    expect(page.locator("#artifacts button")).to_have_count(0)
    navigate(page, "network")
    page.select_option("#create [name=bridge]", "ovs-demo-lan")
    page.select_option("#create [name=imageId]", "openwrt-rootfs-x86-64")
    page.fill("#create [name=address]", "192.168.15.8/24")
    page.fill("#create [name=gateway]", "192.168.15.1")
    page.fill("#create [name=dns]", "192.168.15.1， 192.168.15.2")
    submit = page.locator("#create button")
    with page.expect_request("**/api/v1/lxc/plan") as request:
        submit.press("Enter")
    assert request.value.post_data_json["dns"] == ["192.168.15.1", "192.168.15.2"]
    expect(page.locator("#modal")).to_be_visible()
    expect(page.locator("#modalBody")).to_contain_text("未校验")
    expect(page.locator("#modalTitle")).to_contain_text("不执行")
    capture(page, output, "plan", full=False)
    page.keyboard.press("Escape")
    expect(submit).to_be_focused()
    previous = page.get_by_role("button", name="查看上次计划")
    previous.press("Enter")
    page.locator("#close").press("Enter")
    expect(previous).to_be_focused()
    navigate(page, "overview")
    expect(page.locator("#addresses")).to_contain_text("192.168.15.8/24")
    expect(page.locator("#addresses dd").nth(1)).to_have_text("不适用")
    page.route("**/api/v1/bridges", fail_read, times=1)
    refresh(page)
    expect(page.locator("#bridge-count")).to_have_text("读取失败")
    expect(page.locator("#create button")).to_be_disabled()
    page.route("**/api/v1/status", fail_read, times=1)
    refresh(page)
    expect(page.locator("#observed")).to_contain_text("刷新失败")
    expect(page.locator("#service")).to_have_text("未确认")
    refresh(page)
    expect(page.locator("#service")).to_have_text("已响应")
    expect(page.locator("#create button")).to_be_enabled()
    # A gateway can expire while a form is being submitted. Do not replay it.
    navigate(page, "network")
    posted = []
    page.on("request", lambda req: posted.append(req.url) if req.method == "POST" else None)
    page.route("**/api/v1/lxc/plan", lambda route: route.fulfill(
        status=200, content_type="text/plain", body="invalid token"
    ), times=1)
    page.select_option("#create [name=bridge]", "ovs-demo-lan")
    page.locator("#create button").click()
    expect(page.locator("#notice.error")).to_contain_text("结果未确认")
    unlock(page, secret)
    expect(page.locator("#addresses")).not_to_contain_text("192.168.15.8/24")
    assert sum(url.endswith("/lxc/plan") for url in posted) == 1


def check_monitor(page, output, secret):
    # Only this test advances the browser clock. The Go manager and all
    # network responses are live, except where a failure is explicitly routed.
    page.clock.install()
    navigate(page, "overview")
    switch = page.locator("#auto-refresh")
    notice = page.locator("#freshness")
    requests = []

    def record(req):
        if "/api/v1/" in req.url:
            requests.append((req.method, req.url.split("/")[-1]))

    def finish_read():
        expect(page.locator("#refresh")).to_be_enabled(timeout=30000)

    def tick():
        with page.expect_request("**/api/v1/status"):
            page.clock.fast_forward(61000)
        finish_read()

    page.on("request", record)
    expect(switch).not_to_be_checked()
    page.clock.fast_forward(121000)
    expect(notice).to_contain_text("超过 2 分钟")
    assert not requests
    with page.expect_request("**/api/v1/status"):
        switch.check()
    finish_read()
    expect(notice).to_be_hidden()
    assert len(requests) == 4, requests
    tick()
    assert len(requests) == 8, requests

    # Do not poll while editing, while a modal is open or while hidden.
    navigate(page, "network")
    page.fill("#create [name=name]", "尚未提交的网络计划")
    page.clock.fast_forward(61000)
    assert len(requests) == 8, requests
    with page.expect_request("**/api/v1/status"):
        navigate(page, "overview")
    finish_read()
    expect(page.locator("#create [name=name]")).to_have_value("尚未提交的网络计划")
    page.locator("#display").click()
    page.clock.fast_forward(61000)
    assert len(requests) == 12, requests
    page.locator("#appearance button").click()
    page.evaluate("""() => {
      Object.defineProperty(document, "hidden", {configurable:true, value:true});
      document.dispatchEvent(new Event("visibilitychange"));
    }""")
    page.clock.fast_forward(61000)
    assert len(requests) == 12, requests
    with page.expect_request("**/api/v1/status"):
        page.evaluate("""() => {
          delete document.hidden;
          document.dispatchEvent(new Event("visibilitychange"));
        }""")
    finish_read()
    assert len(requests) == 16, requests

    # A foreground modal opening while the status request is in flight
    # suspends the remaining probes and keeps the current snapshot.
    pending = []
    page.route("**/api/v1/status", lambda route: pending.append(route), times=1)
    with page.expect_request("**/api/v1/status"):
        page.clock.fast_forward(61000)
    expect(page.locator("#refresh")).to_be_disabled()
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    page.clock.fast_forward(5000)
    assert len(pending) == 1 and len(requests) == 17, requests
    page.locator("#display").click()
    pending[0].continue_()
    finish_read()
    expect(page.locator("#appearance")).to_be_visible()
    assert len(requests) == 17, requests
    page.locator("#appearance button").click()

    # A failed optional probe must not wipe out the last good bridge list.
    prior = page.locator("#bridge-names").text_content()
    page.route("**/api/v1/bridges", fail_read, times=1)
    tick()
    expect(notice).to_contain_text("自动刷新已暂停")
    expect(page.locator("#bridge-names")).to_have_text(prior)
    expect(page.locator("#observed")).to_have_text("刷新失败")
    expect(page.locator("#create button")).to_be_disabled()
    expect(switch).not_to_be_checked()
    expect(switch).to_be_disabled()
    capture(page, output, "lxc-demo-stale", full=False)
    page.clock.fast_forward(125000)
    assert len(requests) == 21, requests
    refresh(page)
    expect(notice).to_be_hidden()
    expect(page.locator("#create button")).to_be_enabled()
    switch.check()
    page.route("**/api/v1/status", lambda route: route.fulfill(
        status=200, content_type="text/plain", body="invalid token"
    ), times=1)
    with page.expect_request("**/api/v1/status"):
        page.clock.fast_forward(61000)
    expect(page.locator("#workspace")).to_be_hidden()
    expect(page.locator("#notice.error")).to_contain_text("重新登录飞牛")
    expect(switch).not_to_be_checked()
    page.clock.fast_forward(125000)
    assert len(requests) == 26, requests
    assert all(method == "GET" for method, _ in requests), requests
    page.remove_listener("request", record)
    unlock(page, secret)
    expect(switch).not_to_be_checked()

    # This last POST is an explicit click in demo mode. While it is pending
    # we must not race it with any automatic reads, even back on the overview.
    requests.clear()
    pending.clear()
    page.on("request", record)
    switch.check()
    navigate(page, "network")
    page.select_option("#create [name=bridge]", "ovs-demo-test")
    page.select_option("#create [name=addressMode]", "dhcp")
    page.route("**/api/v1/lxc/plan", lambda route: pending.append(route), times=1)
    with page.expect_request("**/api/v1/lxc/plan"):
        page.locator("#create button").click()
    navigate(page, "overview")
    page.clock.fast_forward(61000)
    assert requests == [("POST", "plan")], requests
    pending[0].continue_()
    expect(page.locator("#modal")).to_be_visible()
    page.locator("#close").click()
    switch.uncheck()
    page.remove_listener("request", record)


def check_without_rootfs(page, output):
    # Exercise the real LXC demo handler while the browser cannot read the
    # catalog. An existing OVS bridge stays mandatory, a cached image does not.
    page.route("**/api/v1/dependencies", fail_read, times=1)
    refresh(page)
    navigate(page, "network")
    image = page.locator("#create [name=imageId]")
    assert not image.evaluate("el => el.required")
    expect(image).to_have_value("")
    form = page.locator("#create")
    submit = form.locator("button")
    expect(submit).to_be_enabled()
    assert form.locator("[name=bridge]").evaluate("el => el.required")
    form.locator("[name=bridge]").select_option("ovs-demo-test")
    assert form.locator("[name=address]").evaluate("el => el.validity.valueMissing")
    form.locator("[name=addressMode]").select_option("dhcp")
    expect(form.locator("[name=address]")).to_be_disabled()
    with page.expect_response("**/api/v1/lxc/plan") as response:
        submit.click()
    data = response.value.request.post_data_json
    assert data["imageId"] == "" and "address" not in data and response.value.status == 200
    expect(page.locator("#modalBody")).to_contain_text("未选择，仅预览网络")
    capture(page, output, "lxc-demo-network-only", full=False)
    page.locator("#close").click()
    page.route("**/api/v1/lxc/plan", lambda route: route.fulfill(
        status=200, json={"bridge": "ovs-demo-lan", "warnings": []}
    ), times=1)
    submit.click()
    expect(page.locator("#notice.error")).to_contain_text("未收到所选网桥的完整计划")
    expect(page.locator("#modal")).to_be_hidden()
    form.locator("[name=addressMode]").select_option("static")
    expect(form.locator("[name=address]")).to_be_enabled()
    refresh(page)


def check_network(page, output):
    # Synthetic observations exercise the UI contract without creating bridges,
    # touching a NAS or mixing fixture data into the read-only probe captures.
    up = {"bridge": "ovs-demo-lan", "status": "up", "carrier": "on", "operState": "up", "mtu": 1500}
    down = {"bridge": "ovs-demo-test", "status": "down", "carrier": "off", "operState": "down"}
    scope = "只比对本机接口和所选桥的 ARP 缓存，未见匹配不代表地址可用。"

    def status(route):
        data = route.fetch().json()
        data["report"]["bridgeLinks"] = [up, down, {"bridge": "removed"}]
        route.fulfill(json=data)

    # A stale manager can still return "review" without the new comparison.
    gateway = "conflict"
    static_cases = [
        (None, "待核实", "保持断网"),
        ("unknown", "待核实", "保持断网"),
        ("not_applicable", "待核实", "保持断网"),
        ("not_seen", "未见匹配", "仍需人工复核"),
    ]

    def plan(route):
        data = route.fetch().json()
        dhcp = route.request.post_data_json["addressMode"] == "dhcp"
        blocked = not dhcp and gateway == "conflict"
        ip = "not_applicable" if dhcp else "not_seen"
        data.update({
            "network": {"link": up, "addressMode": "dhcp" if dhcp else "static",
                        "mac": "02:ab:cd:44:55:66", "scope": scope,
                        "hostIP": "conflict" if blocked else ip, "hostMAC": "not_seen",
                        "arpIP": "unknown" if blocked else ip, "arpMAC": "not_seen",
                        "verdict": "blocked" if blocked else "review"},
            "rollback": ["发生异常时断开本实例网卡，不移除已有网桥。"],
            "warnings": [scope, "模拟数据，不执行实际操作。"]
        })
        if dhcp or gateway is not None:
            data["network"]["hostGateway"] = "not_applicable" if dhcp else gateway
        route.fulfill(json=data)

    page.route("**/api/v1/status", status, times=1)
    page.route("**/api/v1/lxc/plan", plan, times=2 + len(static_cases))
    refresh(page)
    navigate(page, "network")
    expect(page.locator("#links .link-card")).to_have_count(2)
    expect(page.locator("#links")).to_contain_text("MTU 1500")
    expect(page.locator("#links")).to_contain_text("无载波")
    page.select_option("#create [name=bridge]", "ovs-demo-lan")
    page.select_option("#create [name=imageId]", "openwrt-rootfs-x86-64")
    page.fill("#create [name=address]", "192.168.15.8/24")
    page.fill("#create [name=gateway]", "192.168.15.1")
    page.fill("#create [name=dns]", "192.168.15.1")
    page.locator("#create button").click()
    body = page.locator("#modalBody")
    for value in ("02:ab:cd:44:55:66", "保持断网", "有冲突", "待核实", "未见匹配", "回退预案"):
        expect(body).to_contain_text(value)
    gateway_cells = body.locator(".comparison tbody tr").filter(has_text="网关与本机").locator("td")
    expect(gateway_cells).to_have_text(["有冲突", "不适用"])
    assert body.text_content().count(scope) == 1
    capture(page, output, "fixture-network-blocked", full=False)
    page.locator("#close").click()
    page.get_by_role("button", name="查看上次计划").click()
    expect(body).to_contain_text("保持断网")
    body.get_by_text("回退预案", exact=True).click()
    expect(body.get_by_text("发生异常时", exact=False)).to_be_visible()
    for width, height in [(320, 568), (680, 360), (1440, 900)]:
        page.set_viewport_size({"width": width, "height": height})
        assert body.evaluate("el => el.scrollWidth <= el.clientWidth")
        body.evaluate("el => { el.scrollTop = el.scrollHeight }")
        expect(page.locator("#close")).to_be_in_viewport()
    page.locator("#close").click()
    for gateway, label, verdict in static_cases:
        page.locator("#create button").click()
        expect(gateway_cells).to_have_text([label, "不适用"])
        expect(body).to_contain_text(verdict)
        expect(body).not_to_contain_text("有冲突")
        page.locator("#close").click()
    page.select_option("#create [name=addressMode]", "dhcp")
    page.locator("#create button").click()
    expect(body).to_contain_text("仍需人工复核")
    expect(gateway_cells).to_have_text(["不适用", "不适用"])
    expect(body).not_to_contain_text("有冲突")
    page.locator("#close").click()
    refresh(page)
    expect(page.locator("#links")).to_be_hidden()


def check_catalog(page, output):
    navigate(page, "dependencies")
    with page.expect_response("**/api/v1/dependencies") as response:
        refresh(page)
    catalog = response.value.json()
    expect(page.locator("#artifacts")).not_to_contain_text("Legacy BIOS")
    root = next(a for a in catalog if a["id"] == "openwrt-rootfs-x86-64")
    details = page.locator("#artifacts details[data-artifact=openwrt-rootfs-x86-64]")
    requests = []

    def listener(request):
        requests.append(request.url)

    page.on("request", listener)
    try:
        details.locator("summary").click()
        expect(details).to_contain_text("不含 iStoreOS")
        expect(details.locator("dd").first).to_have_text(root["url"])
        expect(details.locator("dd").last).to_have_text(root["sha256"])
        assert not requests, requests
    finally:
        page.remove_listener("request", listener)
    expect(page.locator("#artifacts")).to_contain_text(root["arch"])
    expect(page.locator("#artifacts")).to_contain_text(f'{root["size"] / 1048576:.1f} MiB')
    refresh(page)
    expect(details.locator("dl")).to_be_visible()
    capture(page, output, "lxc-dependencies")
    package = page.locator("#artifacts details[data-artifact=openclash-apk]")
    package.locator("summary").click()
    expect(package).to_contain_text("按来宾系统的包管理器选择")
    for width in (320, 390, 768, 1440):
        page.set_viewport_size({"width": width, "height": 760})
        assert page.evaluate("document.documentElement.scrollWidth") == width
        if width == 390:
            capture(page, output, "lxc-dependencies-390")
    page.set_viewport_size({"width": 1440, "height": 900})
    for control in [details, package]:
        control.locator("summary").click()

    # No download is sent to the actual manager. Keep the initiating button
    # disabled while a simulated job is unresolved, even across a refresh.
    calls = []
    job = {"kind": "download", "id": "browser-test", "status": "running"}

    def queue(route):
        if route.request.method != "GET":
            calls.append(route.request.url)
            route.fulfill(status=202, json=job)
        elif route.request.url.endswith("/jobs/browser-test"):
            route.fulfill(json=job)
        else:
            route.continue_()

    page.route("**/*", queue)
    try:
        control = page.locator("#artifacts [data-download=openwrt-rootfs-x86-64]")
        control.click()
        expect(control).to_be_disabled()
        expect(page.locator("#artifacts [data-download=openclash-apk]")).to_be_enabled()
        refresh(page)
        expect(control).to_be_disabled()
        job.update(status="failed", error="模拟网络中断")
        expect(page.locator("#jobs")).to_contain_text("模拟网络中断", timeout=10000)
        expect(control).to_be_enabled()
        assert len(calls) == 1 and calls[0].endswith("/dependencies/openwrt-rootfs-x86-64/download")
    finally:
        page.unroute("**/*", queue)
    navigate(page, "overview")


def check_cache(page):
    # Same inert shape as the Go importer tests. No executable payload.
    archive = io.BytesIO()
    marker = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\x3e\x00" + bytes(44)
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        for name, data in [
            ("etc/openwrt_release", b"DISTRIB_ID='OpenWrt'\nDISTRIB_ARCH='x86_64'\nDISTRIB_TARGET='x86/64'\n"),
            ("sbin/init", marker), ("bin/sh", marker)
        ]:
            entry = tarfile.TarInfo(name)
            entry.mode = 0o644 if name.startswith("etc/") else 0o755
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))

    def submit(data, delayed=False):
        page.set_input_files("#artifactImport [name=file]", {
            "name": "fixture.tar.gz", "mimeType": "application/gzip", "buffer": data
        })
        page.fill("#artifactImport [name=digest]", hashlib.sha256(data).hexdigest())
        if delayed:
            delayed_upload(page, "#artifactImport", "**/api/v1/dependencies/*/import")
        else:
            page.locator("#artifactImport button").click()
            expect(page.locator("#artifactImport button")).to_be_enabled()

    navigate(page, "dependencies")
    expect(page.locator("#cache-note")).to_contain_text("不能据此启动容器")
    page.locator("#artifact-title").click()
    expect(page.locator("#digest-help")).to_contain_text("填写转换结果的摘要")
    submit(archive.getvalue(), delayed=True)
    expect(page.locator("#notice")).to_contain_text("摘要与结构检查通过，尚未验证启动")
    expect(page.locator("#artifactImport .file-name")).to_have_text("未选择")
    expect(page.locator("#artifacts")).to_contain_text("已缓存")
    submit(gzip.compress(b"not a root filesystem"))
    expect(page.locator("#notice.error")).to_be_visible()
    with page.expect_response("**/api/v1/dependencies") as response:
        refresh(page)
    items = response.value.json()
    original = next(item for item in items if item["id"] == "local-rootfs-x86-64")
    assert original["cached"] and original["sha256"] == hashlib.sha256(archive.getvalue()).hexdigest()
    local = page.locator("#artifacts details[data-artifact=local-rootfs-x86-64]")
    local.locator("summary").click()
    expect(local.locator("dt")).to_have_text("入库时的 SHA-256")
    expect(local.locator("dd")).to_have_text(original["sha256"])
    expect(page.locator("#artifacts")).to_contain_text("已缓存")
    navigate(page, "migration")
    expect(page.locator("#move-cache dd").nth(1)).to_have_text(f"已缓存 · {len(archive.getvalue()):,} B")
    expect(page.locator("#move-cache")).not_to_contain_text(original["sha256"])


def check_jobs(page, output):
    def action(label):
        return page.get_by_role("button", name=label, exact=True)

    posts = []
    page.on("request", lambda req: posts.append(req.url) if req.method == "POST" else None)
    expect(page.locator("#export-index")).to_contain_text("暂未列出")
    navigate(page, "network")
    assert page.locator("#create [name=imageId]").evaluate("el => el.required && el.validity.valueMissing")
    page.select_option("#create [name=bridge]", "ovs-demo-test")
    page.select_option("#create [name=imageId]", "demo-image")
    page.select_option("#create [name=addressMode]", "dhcp")
    expect(page.locator("#create [name=address]")).to_be_hidden()
    # A lost status response must not create a duplicate instance.
    page.route("**/api/v1/jobs/*", fail_read, times=1)
    page.locator("#create button").click()
    expect(page.locator("#jobs")).to_contain_text("正在重试")
    expect(action("断网启动")).to_be_visible(timeout=10000)
    assert sum(url.endswith("/instances") for url in posts) == 1
    action("断网启动").click()
    action("试接 OVS").click()
    action("试接 75 秒").click()
    expect(page.locator("#modalNotice")).to_contain_text("完成两项")
    assert not any(url.endswith("/connect") for url in posts)
    for check in page.locator("#modalBody input").all():
        check.check()

    def legacy_view(route):
        data = route.fetch().json()
        for row in data["instances"]:
            row["config"].pop("trialId", None)
        route.fulfill(json=data)

    page.route("**/api/v1/instances", legacy_view, times=1)
    action("试接 75 秒").click()
    expect(page.locator("#trial-banner")).to_contain_text("剩余约")
    expect(page.locator("#trial-banner")).to_contain_text("旧试接不可确认")
    expect(action("确认保留")).to_have_count(0)
    assert not any(url.endswith("/confirm") for url in posts)
    refresh(page)
    with page.expect_request(lambda req: req.method == "POST" and req.url.endswith("/confirm")) as confirmed:
        action("确认保留").click()
    payload = confirmed.value.post_data_json
    assert set(payload) == {"trialId"} and re.fullmatch(r"[a-f0-9]{24}", payload["trialId"])
    expect(page.locator("#trial-banner")).to_be_hidden()
    action("断开网卡").click()
    action("关机").click()
    # After repeated failures an explicit retry only re-reads the job.
    page.route("**/api/v1/jobs/*", fail_read, times=3)
    action("整机导出").click()
    expect(action("重新查询")).to_be_visible(timeout=10000)
    action("重新查询").click()
    navigate(page, "overview")
    expect(page.locator("#file-state")).to_contain_text("1 个导出包", timeout=10000)
    assert sum(url.endswith("/export") for url in posts) == 1
    expect(page.locator("#addresses")).to_contain_text("上游 DHCP")
    expect(page.locator("#addresses")).to_contain_text("未采集")
    capture(page, output, "kvm-export")
    navigate(page, "migration")
    expect(action("保存到电脑")).to_be_visible()
    before = len(posts)
    check_export_index(page, output)
    assert len(posts) == before


def check_trials(page, output):
    # Do not fast-forward the Go manager: its real 75-second watchdog must
    # withdraw the simulated NIC even while the browser is on another tab.
    def action(label):
        return page.get_by_role("button", name=label, exact=True)

    navigate(page, "network")
    if not page.locator("#instances button").count():
        page.select_option("#create [name=bridge]", "ovs-demo-test")
        page.select_option("#create [name=imageId]", "demo-image")
        page.select_option("#create [name=addressMode]", "dhcp")
        page.locator("#create button").click()
    posts = []
    page.on("request", lambda req: posts.append(req.url) if req.method == "POST" else None)
    # Simulate a client clock an hour ahead, leaving manager timestamps alone.
    page.evaluate("() => { window.realNow = Date.now; Date.now = () => realNow() + 3600000 }")
    try:
        action("断网启动").click()
        action("试接 OVS").click()
        for check in page.locator("#modalBody input").all():
            check.check()
        action("试接 75 秒").click()
        expect(action("确认保留")).to_be_visible()
        navigate(page, "overview")
        expect(page.locator("#trial-banner")).to_contain_text("剩余约")
        capture(page, output, "kvm-demo-trial")
        page.set_viewport_size({"width": 320, "height": 640})
        assert page.evaluate("document.documentElement.scrollWidth") == 320
        expect(page.locator("#trial-banner")).to_be_hidden(timeout=88000)
        expect(page.locator("#addresses")).to_contain_text("网卡未接入")
        assert sum(url.endswith("/connect") for url in posts) == 1
        assert not any(url.endswith(("/disconnect", "/confirm")) for url in posts)
        navigate(page, "network")
        expect(action("试接 OVS")).to_be_visible()
        expect(action("确认保留")).to_have_count(0)
        action("关机").click()
        expect(action("断网启动")).to_be_visible()
    finally:
        page.evaluate("() => { Date.now = window.realNow }")
        page.set_viewport_size({"width": 1440, "height": 900})


def run(binary, chromium, output, cache_fixture=False, trial_expiry=False):
    errors = []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=chromium)
        try:
            for runtime, demo in [("lxc", False), ("kvm", False), ("lxc", True), ("kvm", True)]:
                mode = runtime + ("-demo" if demo else "")
                with manager(binary, runtime, demo) as (origin, secret):
                    page = browser.new_page(locale="zh-CN", reduced_motion="reduce", color_scheme="light")
                    visited = guard_docs(page, origin)
                    archive_requests = []
                    page.on("request", lambda req: archive_requests.append(req.url)
                            if "/api/v1/exports" in req.url else None)
                    page.set_default_timeout(10000)
                    page.on("pageerror", lambda err: errors.append(str(err)))
                    page.on("console", lambda msg: errors.append(msg.text)
                            if "Content Security Policy" in msg.text else None)
                    page.goto(origin)
                    if mode == "lxc":
                        check_login(page, output)
                    page.fill("#key", "incorrect-test-value-" * 2)
                    page.click("#loginform button")
                    expect(page.locator("#notice.error")).to_contain_text("管理密钥无效")
                    expect(page.locator("#workspace")).to_be_hidden()
                    expect(page.locator("#key")).to_have_value("")
                    expect(page.locator("#key")).to_be_focused()
                    page.fill("#key", secret)
                    with page.expect_response("**/api/v1/status") as response:
                        page.click("#loginform button")
                    expect(page.locator("#workspace")).to_be_visible(timeout=30000)
                    expect(page.locator("#service")).to_have_text("已响应")
                    expect(page.locator("#observed")).to_contain_text("采集于")
                    if demo:
                        expect(page.locator("#readiness")).to_have_text("模拟数据")
                        expect(page.locator(".gauge")).to_be_hidden()
                        if runtime == "lxc":
                            check_plan(page, output, secret)
                        else:
                            check_jobs(page, output)
                    else:
                        expect(page.locator("#mode")).to_contain_text("只读")
                        report = response.value.json()["report"]
                        expect(page.locator("#readiness")).to_have_text(probe_label(page, report))
                        if runtime == "lxc":
                            page.locator("#checks summary").first.click()
                            expect(page.locator("#checks .evidence").first).to_be_visible()
                            page.locator("#checks summary").first.click()
                        else:
                            expect(page.locator("#import button")).to_be_disabled()
                            expect(page.locator("#create button")).to_be_disabled()
                    if runtime == "lxc":
                        check_move(page, output, secret, demo, visited)
                    else:
                        expect(page.locator("#lxc-migration")).to_be_hidden()
                    check_layout(page, mode, output)
                    if mode == "lxc":
                        probe = browser.new_page(locale="zh-CN", reduced_motion="reduce")
                        blocked = guard_docs(probe, origin)
                        probe.on("pageerror", lambda err: errors.append(str(err)))
                        probe.goto(origin)
                        check_readouts(probe)
                        probe.close()
                        assert not blocked
                        check_display(page, output)
                        check_catalog(page, output)
                        check_gateway(page, secret)
                        if cache_fixture:
                            check_cache(page)
                    if mode == "kvm":
                        check_file_control(page, output, secret)
                    if mode == "lxc-demo":
                        check_large_text(browser, origin, secret, output)
                        check_without_rootfs(page, output)
                        check_network(page, output)
                        check_monitor(page, output, secret)
                    if mode == "kvm-demo":
                        if trial_expiry:
                            check_trials(page, output)
                        check_download(page, secret, output)
                    else:
                        assert not archive_requests, archive_requests
                        expect(page.locator("#export-index")).to_be_hidden()
                    assert secret not in page.evaluate("JSON.stringify([localStorage, sessionStorage])")
                    assert visited == ([True] if runtime == "lxc" else [])
                    page.locator("#signout").click()
                    expect(page.locator("#login")).to_be_visible()
                    expect(page.locator("#workspace")).to_be_hidden()
                    expect(page.locator("#key")).to_have_value("")
                    page.close()
                    assert not errors, errors
                    print(f"{mode}: OK", flush=True)
        finally:
            browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manager", type=Path)
    parser.add_argument("--chromium", help="Optional system Chromium executable")
    parser.add_argument("--screenshots", type=Path, help="Optional output folder; includes host-probe results")
    parser.add_argument("--cache-fixture", action="store_true", help="Test an inert rootfs in temporary storage")
    parser.add_argument("--trial-expiry", action="store_true", help="Wait for the real 75s simulated NIC timeout")
    args = parser.parse_args()
    run(args.manager.resolve(strict=True), args.chromium, args.screenshots, args.cache_fixture, args.trial_expiry)
