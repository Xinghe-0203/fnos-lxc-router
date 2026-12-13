"""Optional local, browser-level tests. Python 3 + Playwright + Chromium, not shipped in the FPK.

Run from the repository root:
  go build -o /tmp/router-manager ./cmd/router-manager
  python3 tests/panel_browser.py /tmp/router-manager

Only ephemeral loopback listeners and fresh data directories are used. All writes
run in demo mode. The two non-demo modes read ordinary host-probe results only.
"""

import argparse
import re
import subprocess
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright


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


def check_plan(page, output):
    expect(page.locator("#import button")).to_be_disabled()
    expect(page.locator("#artifactImport button")).to_be_disabled()
    expect(page.locator("#artifacts button")).to_have_count(0)
    navigate(page, "network")
    page.select_option("#create [name=bridge]", "ovs-demo-lan")
    page.select_option("#create [name=imageId]", "openwrt-rootfs-x86-64")
    page.fill("#create [name=address]", "192.168.15.8/24")
    page.fill("#create [name=gateway]", "192.168.15.1")
    page.fill("#create [name=dns]", "192.168.15.1")
    page.locator("#create button").click()
    expect(page.locator("#modal")).to_be_visible()
    expect(page.locator("#modalTitle")).to_contain_text("不执行")
    capture(page, output, "plan", full=False)
    page.locator("#close").click()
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


def check_jobs(page, output):
    def action(label):
        return page.get_by_role("button", name=label, exact=True)

    posts = []
    page.on("request", lambda req: posts.append(req.url) if req.method == "POST" else None)
    navigate(page, "network")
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
    action("试接 75 秒").click()
    action("确认保留").click()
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


def run(binary, chromium, output):
    errors = []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=chromium)
        try:
            for runtime, demo in [("lxc", False), ("kvm", False), ("lxc", True), ("kvm", True)]:
                mode = runtime + ("-demo" if demo else "")
                with manager(binary, runtime, demo) as (origin, secret):
                    page = browser.new_page(locale="zh-CN", reduced_motion="reduce", color_scheme="light")
                    page.set_default_timeout(10000)
                    page.on("pageerror", lambda err: errors.append(str(err)))
                    page.on("console", lambda msg: errors.append(msg.text)
                            if "Content Security Policy" in msg.text else None)
                    page.goto(origin)
                    page.fill("#key", "incorrect-test-value-" * 2)
                    page.click("#loginform button")
                    expect(page.locator("#notice.error")).to_be_visible()
                    expect(page.locator("#workspace")).to_be_hidden()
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
                            check_plan(page, output)
                        else:
                            check_jobs(page, output)
                    else:
                        expect(page.locator("#mode")).to_contain_text("只读")
                        report = response.value.json()["report"]
                        required = [check for check in report["checks"] if not check.get("optional")]
                        if required:
                            passed = sum(bool(check.get("ok")) for check in required)
                            expect(page.locator("#readiness")).to_have_text(f"{passed} / {len(required)} 项通过")
                        if runtime == "lxc":
                            page.locator("#checks summary").first.click()
                            expect(page.locator("#checks .evidence").first).to_be_visible()
                            page.locator("#checks summary").first.click()
                        else:
                            expect(page.locator("#import button")).to_be_disabled()
                            expect(page.locator("#create button")).to_be_disabled()
                    check_layout(page, mode, output)
                    if mode == "lxc":
                        check_display(page, output)
                    assert secret not in page.evaluate("JSON.stringify([localStorage, sessionStorage])")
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
    args = parser.parse_args()
    run(args.manager.resolve(strict=True), args.chromium, args.screenshots)
