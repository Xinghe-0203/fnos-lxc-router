"""Derive one explicitly opted-in manual profile from the verified stock tree.

This is not an installer or a signature validator. No program from an input
archive is ever run. Stock verifiers deliberately reject this variant.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import verify
from verify import require

PRIVILEGE = {"defaults": {"run-as": "root"}, "username": "fnos-router", "groupname": "fnos-router"}
TITLE = "飞牛旁路由管理器（手动安装）"
DESC = ("仅供管理员手动安装。通过飞牛统一网关仅向管理员显示，无需管理密钥；"
        "启停控制、依赖补齐和本机 LXC 管理需 root，管理页面仍以包账户运行。"
        "不监听独立 TCP 端口，不自动改动宿主默认网络。")
WARNING = ("仅安装受信任的手动包。请先核验签名和来源。root 服务管理容器、OVS 端口、来宾软件及备份；"
           "网页仍以独立包账户运行。启动容器会接入所选网桥。"
           "如果确认词已预填，请取消操作。")


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()


def enrollment(version):
    word = "LOCAL-ROOT-" + version
    return {"stepTitle": "确认仅本机管理员模式", "items": [
        {"type": "tips", "helpText": WARNING},
        {"type": "text", "field": "wizard_local_root_" + version.replace(".", "_"),
         "label": "同意受限的 root 本机服务，请输入 " + word,
         "rules": [{"required": True, "message": "请选择手动管理员模式或取消安装。"},
                   {"pattern": "^" + re.escape(word).replace(r"\-", "-") + "$",
                    "message": "请完整输入本版本的确认词。"}]}]}


def derive(stock, controller, service):
    out = stock.copy()
    meta = verify.manifest(out["manifest"])
    meta.update(display_name=TITLE, desc=DESC)
    version = meta["version"]
    out["manifest"] = "".join(f"{k} = {v}\n" for k, v in meta.items()).encode()
    out["config/privilege"] = json_bytes(PRIVILEGE)
    for name in ("wizard/install", "wizard/upgrade"):
        pages = json.loads(stock[name])
        if name == "wizard/install":
            pages[0]["items"][0]["helpText"] = (
                "本应用通过飞牛统一网关仅向管理员显示，无需设置或保存管理密钥。"
                "若升级中断后已卸载，请选原存储空间并先核验备份。安装时仅检查容器停机状态。"
                "缺少依赖时使用 apt 安装，仅停用本次新装带来的 lxc-net。已有 LXC 网络且工具不全时，请先在宿主补齐工具。")
        pages.append(enrollment(version))
        out[name] = json_bytes(pages)
    hook = (ROOT / "manual_hook.sh").read_text()
    hook = (hook.replace("@CTL@", hashlib.sha256(controller).hexdigest())
            .replace("@SUFFIX@", version.replace(".", "_")).replace("@VERSION@", version))
    for name in verify.SCRIPTS:
        role = name.removeprefix("cmd/")
        if role in ("config_init", "config_callback", "uninstall_callback"):
            out[name] = b"#!/bin/bash -p\nexit 0\n"
        else:
            out[name] = hook.replace("@HOOK@", role).encode()
    out["cmd/router-root-ctl"] = controller
    out["cmd/router-root-service"] = service
    return out


def validate(actual, expected, app):
    out, inner = actual
    require(inner == app, "manual target differs from verified package-user app")
    m = verify.manifest(out["manifest"])
    m.pop("checksum", None)
    require(m == verify.manifest(expected["manifest"]), "manual manifest mismatch")
    require(out.keys() == expected.keys() and all(
        out[name] == value for name, value in expected.items() if name != "manifest"
    ), "manual lifecycle, root executable, privilege or wizard mismatch")


def main():
    require(len(sys.argv) == 6 and sys.argv[1] in ("stage", "check") and os.getuid() != 0,
            "usage (non-root): manual_profile.py stage|check VERIFIED_STOCK MANAGER BUILDDIR STAGE_OR_FPK")
    stock, manager, build, dest = map(Path, sys.argv[2:])
    out, app = verify.payload(stock)
    verify.verify_contents(out, app)
    require(app[verify.BINARY] == manager.read_bytes(), "tested manager mismatch")
    controller = (build / "router-root-ctl").read_bytes()
    service = (build / "router-root-service").read_bytes()
    require(len({controller, service, app[verify.BINARY]}) == 3 and
            all(b.startswith(b"\x7fELF") for b in (controller, service)), "manual rebuild mismatch")
    expected = derive(out, controller, service)
    if sys.argv[1] == "stage":
        dest.mkdir(mode=0o700)
        files = {**expected, **{"app/" + n: p for n, p in app.items()}}
        for name in sorted(verify.parent_dirs(files)):
            (dest / name).mkdir()
            (dest / name).chmod(0o755)
        for name, value in files.items():
            path = dest / name
            with path.open("xb") as stream:
                stream.write(value)
            is_exec = name in verify.SCRIPTS | verify.MANUAL_COMMANDS | {"app/" + verify.BINARY}
            path.chmod(0o755 if is_exec else 0o644)
    validate(verify.payload(dest, manual=True), expected, app)
    print(json.dumps({"profile": "manual-admin", "result": "package_structure_only",
                      "manager_sha256": hashlib.sha256(app[verify.BINARY]).hexdigest(),
                      "controller_sha256": hashlib.sha256(controller).hexdigest(),
                      "service_sha256": hashlib.sha256(service).hexdigest(),
                      "operator_tools_activated": False, "signature_verified": False,
                      "lifecycle_verified": False, "gateway_verified": False,
                      "platform_accepted": False, "bridge_verified": False,
                      "release_authorized": False}, sort_keys=True))


if __name__ == "__main__":
    main()
