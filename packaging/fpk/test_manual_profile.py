"""Local fixture checks. Do not execute a candidate or call a real hook as root."""
import json
import gzip
import hashlib
import io
import tarfile
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import manual_profile as profile
import verify
import compare_manual
import compare_return as gate
import operator_kit


class ManualChecks(unittest.TestCase):
    def setUp(self):
        self.stock = {}
        for name in verify.OUTER:
            path = verify.ROOT / "src" / name
            self.stock[name] = path.read_bytes() if path.is_file() else b"inert"
        self.manual = profile.derive(self.stock, b"inert controller", b"inert observer")
        self.version = verify.manifest(self.stock["manifest"])["version"]
        self.suffix = self.version.replace(".", "_")
        self.consent = {"wizard_local_root_" + self.suffix: "LOCAL-ROOT-" + self.version}

    def wizard(self, role, expected, env, arg=None):
        # Execute ONLY the pure operation-selection block. No fabricated
        # privileged user, filesystem setup, launch or external program.
        text = self.manual["cmd/" + role].decode()
        block = text.split("# BEGIN reviewed wizard checks\n")[1].split("# END reviewed wizard checks")[0]
        test = "set -eu; deny() { exit 17; }\n" + block + 'printf "%s" "$action"'
        result = subprocess.run(["/bin/bash", "-p", "-c", test, "fixture"] + ([] if arg is None else [arg]),
                                env=env, capture_output=True, text=True, timeout=5)
        if expected is None:
            self.assertEqual(result.returncode, 17)
        else:
            self.assertEqual((result.returncode, result.stdout), (0, expected))

    def test_explicit_install(self):
        env = {"TRIM_APP_STATUS": "INSTALL", **self.consent}
        self.wizard("install_init", "", env)
        self.wizard("install_callback", "setup", env)
        for bad in ({"TRIM_APP_STATUS": "INSTALL"}, {**env, "TRIM_APP_STATUS": "UPGRADE"},
                    {**env, "TRIM_OLD_APPVER": "0.1.8"}):
            self.wizard("install_callback", None, bad)
        # Old wizard key environment must be ignored, not required or validated.
        self.wizard("install_callback", "setup", {**env, "wizard_control_key": "ignored"})

    def test_nested_install_hooks_leave_upgrade_sealed(self):
        # Reproduce the install_init gate that failed during the 1.1.0 upgrade.
        env = {"TRIM_APP_STATUS": "UPGRADE", "TRIM_OLD_APPVER": "1.1.0",
               "wizard_confirm_backup": "BACKUP",
               "wizard_confirm_upgrade_" + self.suffix: "UPDATE-" + self.version, **self.consent}
        for hook in ("upgrade_init", "install_init", "install_callback", "upgrade_callback"):
            self.wizard(hook, "" if hook.startswith("install_") else hook, env)
            for field in env:
                if field.startswith("wizard_"):
                    self.wizard(hook, None, {**env, field: "wrong"})
                    self.wizard(hook, None, {k: v for k, v in env.items() if k != field})
            for op in ("INSTALL", "START", "UNINSTALL", ""):
                self.wizard(hook, None, {**env, "TRIM_APP_STATUS": op})

    def test_destructive_gates(self):
        upgrade = {"TRIM_APP_STATUS": "UPGRADE", "wizard_confirm_backup": "BACKUP",
                   "wizard_confirm_upgrade_" + self.suffix: "UPDATE-" + self.version, **self.consent}
        retire = {"TRIM_APP_STATUS": "UNINSTALL",
                  "wizard_confirm_remove_" + self.suffix: "REMOVE-" + self.version}
        for role in ("upgrade_init", "upgrade_callback"):
            self.wizard(role, role, upgrade)
            self.wizard(role, None, retire)
            for key in upgrade:
                self.wizard(role, None, {k: v for k, v in upgrade.items() if k != key})
        self.wizard("uninstall_init", "retire", retire)
        self.wizard("uninstall_init", None, {"TRIM_APP_STATUS": "UNINSTALL"})
        self.wizard("uninstall_init", "seal-upgrade", upgrade)
        self.wizard("main", None, {}, "seal-upgrade")
        self.wizard("main", None, {}, "retire")
        self.wizard("main", None, {}, "exec")
        self.wizard("main", "status", {}, "status")

    def test_profile(self):
        self.assertEqual(json.loads(self.manual["config/privilege"]), profile.PRIVILEGE)
        self.assertEqual(set(self.manual), verify.OUTER | verify.MANUAL_COMMANDS)
        self.assertEqual(self.stock["config/resource"], self.manual["config/resource"])
        for name in ("wizard/install", "wizard/upgrade"):
            gate = json.loads(self.manual[name])[-1]
            self.assertEqual(profile.enrollment(self.version), gate)
            item = gate["items"][-1]
            self.assertNotIn("initValue", item)
            self.assertEqual(item["field"], next(iter(self.consent)))
        self.assertNotIn("service_port", verify.manifest(self.manual["manifest"]))
        install = json.loads(self.manual["wizard/install"])
        self.assertFalse(any("field" in item and item["field"] == "wizard_control_key"
                             for step in install for item in step["items"]))
        for name in ("cmd/main", "cmd/install_callback", "cmd/upgrade_init", "cmd/uninstall_init"):
            hook = self.manual[name].decode()
            self.assertNotIn("@HOOK@", hook)
            self.assertNotIn("@CTL@", hook)
            self.assertNotIn("$TRIM_TEMP_LOGFILE", hook)
            self.assertIn('exec -c "$ctl"', hook)
            self.assertIn("unset wizard_control_key TRIM_API_TOKEN", hook)

    def test_candidate_tampering(self):
        app = {"server/router-manager": b"manager"}
        profile.validate((self.manual, app), self.manual, app)
        for name in self.manual:
            with self.subTest(name):
                damaged = self.manual.copy()
                damaged[name] += b"tamper"
                with self.assertRaises(SystemExit):
                    profile.validate((damaged, app), self.manual, app)
        with self.assertRaises(SystemExit):
            profile.validate((self.manual, {}), self.manual, app)

    def test_stock_refuses_manual_payload_and_unsafe_modes(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            expected = self.manual.keys() | {"app/" + name for name in verify.INNER}
            for name in expected:
                file = stage / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(b"inert fixture")
                file.chmod(0o755 if name in verify.SCRIPTS | verify.MANUAL_COMMANDS |
                           {"app/" + verify.BINARY} else 0o644)
            for name in verify.parent_dirs(expected):
                (stage / name).chmod(0o755)
            verify.payload(stage, manual=True)
            with self.assertRaises(SystemExit):
                verify.payload(stage)
            for command in verify.MANUAL_COMMANDS:
                path = stage / command
                for mode in (0o777, 0o4755, 0o644):
                    path.chmod(mode)
                    with self.assertRaises(SystemExit):
                        verify.payload(stage, manual=True)
                path.chmod(0o755)
            link = stage / "cmd/router-root-ctl"
            link.unlink()
            os.symlink("router-root-service", link)
            with self.assertRaises(SystemExit):
                verify.payload(stage, manual=True)


def inert_tar(items, handoff=False):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, blob in items.items():
            info = tarfile.TarInfo(("./" if handoff else "") + name)
            info.size = len(blob)
            info.mode = 0o755 if name in verify.SCRIPTS | verify.MANUAL_COMMANDS | {
                verify.BINARY, "app/" + verify.BINARY} else 0o644
            archive.addfile(info, io.BytesIO(blob))
    return buf.getvalue()


class ManualReturn(unittest.TestCase):
    def setUp(self):
        source = compare_manual.stock_source()
        self.outer = profile.derive(source, b"inert ctl", b"inert service")
        web = verify.ROOT.parents[1] / "internal/panel/static"
        manager = b"inert" + b"".join(p.read_bytes() for p in web.rglob("*")
                                      if p.suffix in (".js", ".css", ".html"))
        self.app = {verify.BINARY: manager,
                    "ui/config": (verify.ROOT / "src/app/ui/config").read_bytes(),
                    "ui/images/icon_64.png": source["ICON.PNG"],
                    "ui/images/icon_256.png": source["ICON_256.PNG"],
                    verify.KIT: operator_kit.encode(manager, {n: n.encode() for n in operator_kit.TOOLS})}
        self.handoff = inert_tar({**self.outer, **{"app/" + k: v for k, v in self.app.items()}}, True)
        self.pins = {"manager": gate.digest(manager), "controller": gate.digest(b"inert ctl"),
                     "service": gate.digest(b"inert service"), "certificate": gate.digest(b"inert cert")}
        self.app.update({k: self.outer[k] for k in verify.CONFIG})

    def package(self, local):
        outer = dict(self.outer)
        blob = gzip.compress(inert_tar(self.app), compresslevel=1)
        outer["app.tgz"] = blob
        outer["manifest"] += b"checksum = " + hashlib.md5(blob, usedforsecurity=False).hexdigest().encode() + b"\n"
        if not local:
            outer.update({name: b'{"fixture":true}' for name in gate.INFO})
            outer[gate.CERT] = b"inert cert"
        return gzip.compress(inert_tar(outer), compresslevel=1)

    def test_disjoint_modes_and_pins(self):
        for local in (True, False):
            pkg = self.package(local)
            compare_manual.compare(self.handoff, pkg, self.pins, local=local)
            with self.assertRaises(SystemExit):
                compare_manual.compare(self.handoff, pkg, self.pins, local=not local)
            for label in self.pins:
                if local and label == "certificate":
                    continue
                with self.assertRaises(SystemExit):
                    compare_manual.compare(self.handoff, pkg, {**self.pins, label: "0" * 64}, local=local)
        with self.assertRaises(SystemExit):
            gate.compare(self.handoff, self.package(False), self.pins["manager"], self.pins["certificate"])

    def test_outer_bound_counts_only_pinned_manual_binaries(self):
        extra = sum(len(self.outer[n]) for n in verify.MANUAL_COMMANDS)
        for local in (True, False):
            pkg = self.package(local)
            size = len(gzip.decompress(pkg))
            with mock.patch.object(gate, "LIMIT", size - extra):
                # The manual bytes do not change the stock profile's limit.
                with self.assertRaisesRegex(SystemExit, "gzip size"):
                    gate.gunzip(pkg)
                compare_manual.compare(self.handoff, pkg, self.pins, local=local)
            with mock.patch.object(gate, "LIMIT", size - extra - 1):
                with self.assertRaisesRegex(SystemExit, "gzip size"):
                    compare_manual.compare(self.handoff, pkg, self.pins, local=local)
            with mock.patch.object(gate, "APP_LIMIT", size - 1):
                with self.assertRaisesRegex(SystemExit, "gzip size"):
                    gate.gunzip(pkg, manual_bytes=extra)

    def test_payload_replacements(self):
        for group, name in ((self.outer, "cmd/main"), (self.outer, "cmd/router-root-service"),
                            (self.outer, "cmd/router-root-ctl"), (self.app, "ui/config"),
                            (self.app, "config/privilege")):
            old = group[name]
            group[name] += b" tampered"
            with self.assertRaises(SystemExit):
                compare_manual.compare(self.handoff, self.package(False), self.pins, local=False)
            group[name] = old
        with self.assertRaises(SystemExit):
            compare_manual.compare(self.handoff, self.package(True) + b"trailing", self.pins, local=True)


if __name__ == "__main__":
    unittest.main()
