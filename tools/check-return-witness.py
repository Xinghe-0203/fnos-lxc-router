"""Offline cross-check of four private files using three independently supplied pins.

Use python3 -IB in a trusted read-only source checkout, as an ordinary user.
The reviewer pins canonical v3 return_inventory.py after output, the signer pins
the final file, and the independent observer pins a canonical redacted record
from the same authorized test. Never derive the expected pins from this input.

python3 -IB tools/check-return-witness.py "$PRIVATE_DIR" "$AFTER_SHA256" "$PACKAGE_SHA256" "$WITNESS_SHA256"

仅限已独立获准的隔离测试之后。复核机上的私人目录必须为绝对路径、0700，
只放本人持有的四份 0600 常规文件：签前 handoff.tar、签回 candidate.fpk、
复核者生成的 after.json、观察者生成的 witness.json。后两者须是键排序、
分隔符无多余空白、末尾一个 LF 的单行 ASCII JSON。三个 SHA-256 依次由复核者、
持证人、独立观察者从可信渠道分别交付，不从待检材料反推批准值。

见证格式见 check_witness 的 expected。packageUid/Gid 填实际专用账户，
web 中四项依次取真实、有效、保存和文件系统 ID；operatorKit 是包内
数据文件，未自动安装为特权程序。runSha256 绑定同轮隔离记录；proofs
只收 PROOFS 所列各项通过记录的独立非零小写 SHA-256。缺少现场记录、
未获平台验签、权限不符时停止，不用测试占位数据补齐。原始证据由独立
观察者留存，不交接日志、订阅或密钥。合成样本仅用于离线回归。

退出码 2 为用法错误，3 为停止核查，0 只表示记录相符；不确认签名、
见证真伪、安装成功或发布许可。不调用子进程、不安装、不联网。
"""
import os
from pathlib import Path
import re
import sys
import tarfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packaging/fpk"))
from return_inventory import NO_TRUST, hp, fpk, need
import operator_kit

USAGE = "check-return-witness.py PRIVATE_DIR AFTER_SHA256 PACKAGE_SHA256 WITNESS_SHA256"
FILES = {"after.json", "candidate.fpk", "handoff.tar", "witness.json"}
PROOFS = {"isolation", "targetSupport", "platformSignature", "appCenterInstall", "packageAccount",
          "webProcess", "operatorKit", "anonymousDenied", "ordinaryDenied", "ordinaryWithKeyDenied",
          "adminWithoutKeyDenied", "adminDesktop"}
ACCESS = {k: hp.ACCESS[k] for k in ("anonymous", "ordinary", "ordinaryWithKey",
                                    "adminWithoutKey", "adminWithKey", "submission")}


def pinned(directory, name, digest, limit):
    need(name in FILES and hp.pin(digest), "invalid_input")
    raw = hp.read(directory / name, limit)
    need(fpk.digest(raw) == digest, "pin_mismatch")
    return raw


def check_inventory(raw, package_pin):
    a = hp.record(raw)
    tools = a["bundledToolSha256"]
    need(type(tools) is dict and set(tools) == set(hp.INVENTORY_TOOLS) - {hp.MANAGER},
         "wrong_tool_set")
    need(hp.pin(a["tree"], 40) and re.fullmatch(r"go version go1\.[0-9]+(?:\.[0-9]+)? linux/amd64",
                                                a["go"]), "wrong_build")
    before = {"schema": "fnos-handoff-inventory/v3", "status": "source_bytes_only", **NO_TRUST,
              "app": "fnos-router", "profile": "linux-amd64-v1-static",
              **{k: a[k] for k in ("tree", "go", "target", "version", "inputsSha256", "handoffSha256",
                                   "managerSha256", "operatorKitSha256", "bundledToolSha256")}}
    after = {**before, "schema": "fnos-return-inventory/v3", "status": "returned_payload_only",
             "beforeSha256": fpk.digest(hp.canonical(before)), "packageSha256": package_pin,
             "certificateFileSha256": a["certificateFileSha256"]}
    # Byte equality also rejects unknown fields, alternate framing and 0 in place of false.
    need(raw == hp.canonical(after), "different_return")
    pins = [a[k] for k in a if k.endswith("Sha256") and k != "bundledToolSha256"] + list(tools.values())
    need(hp.distinct(pins), "invalid_digests")
    return a, pins


def check_witness(raw, a, after_pin, witness_pin, pins):
    w = hp.record(raw)
    uid, gid = w["packageUid"], w["packageGid"]
    need(all(type(n) is int and 0 < n < 2**32 - 1 for n in (uid, gid)), "invalid_account")
    proofs = w["proofs"]
    need(type(proofs) is dict and set(proofs) == PROOFS and
         hp.distinct([*pins, after_pin, witness_pin, w["runSha256"], *proofs.values()]),
         "missing_or_reused_proof")
    expected = {
        "schema": "fnos-install-observation/v1", "arch": "amd64", "afterSha256": after_pin,
        **{k: a[k] for k in ("app", "version", "target", "packageSha256", "certificateFileSha256")},
        "packageUid": uid, "packageGid": gid, "runSha256": w["runSha256"], "proofs": proofs,
        "web": {"sha256": a["managerSha256"], "uids": [uid]*4, "gids": [gid]*4, "rootGroup": False,
                "capEff": hp.ZERO, "capPrm": hp.ZERO, "capAmb": hp.ZERO},
        "operatorKit": {"sha256": a["operatorKitSha256"], "mode": "0644", "links": 1,
                        "fileCapabilities": False, "autoInstalled": False},
        "access": ACCESS,
    }
    need(raw == hp.canonical(expected), "different_observation")


def check(directory, after_pin, package_pin, witness_pin):
    need(0 < os.getuid() == os.geteuid() and 0 < os.getgid() == os.getegid(), "nonroot_required")
    need(hp.distinct([after_pin, package_pin, witness_pin]), "invalid_pins")
    path = Path(directory)
    need(path.is_absolute() and str(path) == directory and directory.isprintable() and
         not directory.startswith("//"), "noncanonical_directory")
    hp.directory(path, FILES)
    a, pins = check_inventory(pinned(path, "after.json", after_pin, 8192), package_pin)
    check_witness(pinned(path, "witness.json", witness_pin, 8192), a, after_pin, witness_pin, pins)

    # Use exactly the same bounded parser as the signer's return comparison. Never
    # extract, rebuild, run a returned tool or use the witness to choose a path.
    handoff = pinned(path, "handoff.tar", a["handoffSha256"], fpk.APP_LIMIT)
    package = pinned(path, "candidate.fpk", package_pin, fpk.LIMIT)
    need(fpk.compare(handoff, package, a["managerSha256"], a["certificateFileSha256"]) == a["version"],
         "wrong_package")
    stage = fpk.files(handoff, fpk.HANDOFF, handoff=True)
    need(stage["manifest"] == (hp.HERE / "src/manifest").read_bytes(), "wrong_source_manifest")
    meta = fpk.strict_manifest(stage["manifest"])
    need(meta["appname"] == a["app"] and hp.version(a["target"]) >= hp.version(meta["os_min_version"]),
         "wrong_target")
    kit = stage["app/" + fpk.KIT]
    need(fpk.digest(kit) == a["operatorKitSha256"] and
         operator_kit.inspect(kit, stage["app/" + fpk.BINARY]) == a["bundledToolSha256"],
         "different_kit")
    hp.directory(path, FILES)


def main(args):
    if len(args) != 4:
        print(USAGE, file=sys.stderr)
        return 2
    try:
        check(*args)
        status, code = "offline_return_witness_consistent_only", 0
    except (hp.Hold, SystemExit, OSError, ValueError, KeyError, TypeError, RuntimeError, OverflowError,
            tarfile.TarError, zlib.error):
        status, code = "hold", 3
    # Never emit an externally supplied value, even on malformed input.
    print(hp.canonical({"status": status, **NO_TRUST, "gatewayVerified": False,
                        "witnessAuthenticated": False, "executionAuthorized": False}).decode("ascii"), end="")
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
