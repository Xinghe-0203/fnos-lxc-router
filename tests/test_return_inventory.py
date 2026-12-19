"""Non-installable archive fixtures only; no signer, credential or guest."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "packaging/fpk"), str(HERE)]
import return_inventory as inv
import test_fpk_return as fixture
from helper_pair import fpk, INVENTORY_TOOLS, MANAGER


def sha(label):
    return fpk.digest(label.encode())


class Inventory(unittest.TestCase):
    def setUp(self):
        f = self.f = fixture.ReturnTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.pack()
        self.bins = {name: name.encode() for name in INVENTORY_TOOLS}
        self.bins[MANAGER] = f.manager
        self.before = ["before", "1"*40, "1.2.1202", str(f.handoff), fpk.digest(f.handoff.read_bytes()),
                       fpk.digest(f.manager)]
        self.after = ["after", *self.before[1:], "", str(f.package), fpk.digest(f.package.read_bytes()),
                      fpk.digest(f.cert)]
        self.rebuild = mock.Mock(return_value=(sha("source"), "go version go1.24.1 linux/amd64", self.bins))
        saved = os.umask(0o077)
        self.addCleanup(os.umask, saved)
        self.after[6] = fpk.digest(self.call(self.before, 0))
        self.rebuild.reset_mock()

    def call(self, argv, code, uid=1000):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(inv.hp, "rebuild", self.rebuild), \
                mock.patch.object(inv.hp, "command", side_effect=AssertionError("unexpected subprocess")), \
                mock.patch.object(os, "getuid", return_value=uid), mock.patch.object(os, "geteuid", return_value=uid), \
                mock.patch.object(os, "getgid", return_value=1000), mock.patch.object(os, "getegid", return_value=1000), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(inv.main(argv), code, out.getvalue() + err.getvalue())
        self.assertNotIn(str(self.f.work), out.getvalue() + err.getvalue())
        raw = out.getvalue().encode()
        if code == 2:
            self.assertFalse(raw)
            return
        obj = json.loads(raw)
        self.assertEqual(raw, inv.hp.canonical(obj))
        for key in ("signatureVerified", "platformApproved", "installationVerified", "releaseAuthorized",
                    "workerEnrollmentVerified", "lifecycleVerified", "bridgeVerified", "withdrawalVerified",
                    "forwardingVerified"):
            self.assertIs(obj[key], False)
        if code:
            self.assertEqual(obj["status"], "hold")
        return raw

    def test_no_synthetic_return_is_ever_treated_as_a_signature_or_approval(self):
        first = json.loads(self.call(self.before, 0))
        second = json.loads(self.call(self.after, 0))
        self.assertEqual(first["status"], "source_bytes_only")
        self.assertEqual(second["status"], "returned_payload_only")
        self.assertEqual(first["bundledToolSha256"], {k: sha(k) for k in INVENTORY_TOOLS if k != MANAGER})
        self.assertEqual(second["bundledToolSha256"], first["bundledToolSha256"])
        self.assertEqual(second["beforeSha256"], self.after[6])
        self.assertEqual(second["packageSha256"], self.after[8])
        self.assertEqual(second["certificateFileSha256"], self.after[9])
        self.assertEqual(set(self.f.work.iterdir()), {self.f.handoff, self.f.package})
        self.assertEqual(len(self.rebuild.call_args_list), 2)
        for c in self.rebuild.call_args_list:
            self.assertEqual(c.args[1:], (self.before[1], True))
            self.assertEqual(c.kwargs, {"inventory": True})
            self.assertFalse(c.args[0].exists())

    def test_unenrolled_worker_is_data_only_and_invalidates_the_old_handoff(self):
        # Do not derive this requirement from INVENTORY_TOOLS: a missing
        # worker there would otherwise merely shrink every fixture.
        worker = "router-lxc-ovs-worker"
        first = json.loads(self.call(self.before, 0))
        second = json.loads(self.call(self.after, 0))
        self.assertEqual(first["schema"], "fnos-handoff-inventory/v3")
        self.assertEqual(second["schema"], "fnos-return-inventory/v3")
        self.assertEqual(first["bundledToolSha256"][worker], sha(worker))
        self.assertEqual(second["bundledToolSha256"][worker], sha(worker))
        self.assertNotIn(worker, inv.hp.TOOLS)
        self.assertNotIn(worker, inv.hp.FILES)
        self.assertNotIn("server/" + worker, fpk.INNER)
        self.assertNotIn("app/server/" + worker, fpk.HANDOFF)
        self.assertNotIn(worker.encode(), self.f.outer["cmd/main"])
        self.assertEqual(second["operatorKitSha256"], fpk.digest(self.f.app[fpk.KIT]))
        # A pre-kit digest-only report cannot authorize the new payload.
        first["schema"] = "fnos-handoff-inventory/v2"
        first["outsideFpkSha256"] = first.pop("bundledToolSha256")
        first.pop("operatorKitSha256")
        args = self.after.copy()
        args[6] = fpk.digest(inv.hp.canonical(first))
        result = json.loads(self.call(args, 3))
        self.assertEqual(result["reason"], "changed_build_or_target")

    def test_worker_cannot_be_installed_as_a_manager_sibling(self):
        self.f.app["server/router-lxc-ovs-worker"] = b"inert"
        self.f.pack()
        self.after[8] = fpk.digest(self.f.package.read_bytes())
        self.call(self.after, 3)

    def test_self_consistent_kit_substitution_in_handoff_and_return_is_rejected(self):
        f = self.f
        stage = fpk.files(f.handoff.read_bytes(), fpk.HANDOFF, handoff=True)
        forged = inv.hp.kit.encode(f.manager, {**f.tools, "router-lxc-ovs-worker": b"foreign"})
        stage["app/" + fpk.KIT] = f.app[fpk.KIT] = forged
        f.pack()
        f.handoff.write_bytes(fixture.tar(stage, handoff=True))
        self.before[4] = self.after[4] = fpk.digest(f.handoff.read_bytes())
        self.after[8] = fpk.digest(f.package.read_bytes())
        self.call(self.before, 3)
        self.call(self.after, 3)

    def test_no_downgrade_or_privileged_use(self):
        for args in (["release", *self.after[1:]], self.after[:-1], [*self.before, "evidence.json"],
                     ["before", *self.after[1:]], ["after", *self.before[1:]]):
            self.call(args, 2)
        self.call(self.after, 3, uid=0)
        for i, value in ((1, "HEAD"), (1, "0"*40), (2, "0.9.9"), (3, "local.tar"),
                         (4, sha("wrong")), (5, sha("wrong")), (6, "0"*64),
                         (7, "received.fpk"), (8, sha("other")), (9, self.after[8])):
            with self.subTest(field=i, value=value):
                args = self.after.copy()
                args[i] = value
                self.call(args, 3)
        self.rebuild.assert_not_called()

    def test_before_pin_binds_tree_target_and_each_rebuilt_tool(self):
        for i, value in ((1, "2"*40), (2, "1.2.1203"), (6, sha("wrong")), (9, sha("unknown"))):
            args = self.after.copy()
            args[i] = value
            self.call(args, 3)
        for name in self.bins:
            with self.subTest(tool=name), mock.patch.dict(self.bins, {name: b"changed"}):
                self.call(self.after, 3)
        for name in self.bins.copy():
            with self.subTest(missing=name), mock.patch.dict(self.bins):
                del self.bins[name]
                self.call(self.before, 3)

    def test_refuse_debug_return_or_extras_despite_new_whole_package_hash(self):
        f = self.f
        for mutate in ("wrong payload", "injected helper", "no signature records"):
            with self.subTest(mutate=mutate), mock.patch.dict(f.app), mock.patch.dict(f.outer):
                if mutate == "wrong payload":
                    f.outer["cmd/main"] += b"# modified"
                elif mutate == "injected helper":
                    f.app["server/router-lxc-review"] = b"test"
                else:
                    for name in fpk.INFO:
                        del f.outer[name]
                f.pack()
                self.after[8] = fpk.digest(f.package.read_bytes())
                self.call(self.after, 3)

    def test_unsafe_input_and_handoff_manifest_changes_are_rejected(self):
        f = self.f
        f.handoff.chmod(0o777)
        self.call(self.before, 3)
        f.handoff.chmod(0o600)
        path = f.handoff.rename(f.work / "original")
        f.handoff.symlink_to(path)
        self.call(self.before, 3)
        f.handoff.unlink()
        stage = fpk.files(path.read_bytes(), fpk.HANDOFF, handoff=True)
        stage["manifest"] = stage["manifest"].replace(b" = ", b"   = ")
        f.handoff.write_bytes(fixture.tar(stage, handoff=True))
        self.before[4] = fpk.digest(f.handoff.read_bytes())
        self.call(self.before, 3)


if __name__ == "__main__":
    unittest.main()
