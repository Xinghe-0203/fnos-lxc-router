#!/usr/bin/env python3
"""Synthetic records only: no VM, existing supervisor, disks or leases are opened."""

import hashlib
import io
import itertools
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest


CHECK = Path(__file__).resolve().parents[1] / "tools/check-vm-closeout.py"
MOD = runpy.run_path(str(CHECK))


def digest(value):
    return hashlib.sha256(str(value).encode("ascii")).hexdigest()


def encode(record):
    return (json.dumps(record, separators=(",", ":")) + "\n").encode("ascii")


def sample(tag="test"):
    launch = {key: digest(tag + key) for key in (*MOD["IDENTITIES"], "package_sha256")}
    launch["format"] = "fnos-vm-closeout-v1"
    pin = hashlib.sha256(encode(launch)).hexdigest()
    rows = []
    for i, (kind, name) in enumerate((("SHUTDOWN", "qemu"), ("wait", "qemu"),
                                     ("wait", "controller"), ("released", "lease_a"),
                                     ("released", "lease_b")), 1):
        row = {"kind": kind, "seq": i, "launch_sha256": pin,
               "subject": launch[name], "receipt_sha256": digest(f"{tag}-{i}")}
        if kind == "SHUTDOWN":
            row.update(guest=True, reason="guest-shutdown")
        elif kind == "wait":
            row.update(exit_code=0)
        rows.append(row)
    return pin, launch, rows


class Closeout(unittest.TestCase):
    def setUp(self):
        self.pin, self.start, self.rows = sample()

    def wire(self):
        return b"".join(map(encode, [self.start, *self.rows]))

    def cli(self, data=None, pin=None, code=3):
        out = subprocess.run([sys.executable, "-IB", str(CHECK), self.pin if pin is None else pin],
                             input=self.wire() if data is None else data, capture_output=True, timeout=5)
        self.assertEqual(out.returncode, code, (out.stderr, out.stdout))
        self.assertNotIn(b"DO-NOT-PRINT", out.stdout + out.stderr)
        self.assertNotIn(self.start["run"].encode(), out.stdout + out.stderr)
        if code == 2:
            self.assertEqual(out.stdout, b"")
            return
        self.assertEqual(out.stderr, b"")
        status = json.loads(out.stdout)
        if code == 3:
            self.assertEqual(status["status"], "hold")
        else:
            self.assertEqual(status, {"status": "records_consistent_only",
                                      "requires_independent_review": True})
        return status

    def test_entrypoint_never_authorizes_even_complete_data(self):
        self.cli(code=0)

    def test_all_prefixes_are_incomplete(self):
        records = [self.start, *self.rows]
        for n in range(len(records)):
            report = self.cli(b"".join(map(encode, records[:n])))
            self.assertEqual(len(report["unconfirmed"]), 5 - max(0, n - 1))

    def test_snapshot_from_another_launch_even_if_entirely_consistent(self):
        self.cli(pin=sample("other")[0])
        self.cli(pin="DO-NOT-PRINT", code=2)
        self.cli(pin="0" * 64, code=2)

    def test_one_copied_record_at_any_position(self):
        for index, foreign in enumerate(sample("other")[2]):
            saved = self.rows[index]
            self.rows[index] = foreign
            self.cli()
            foreign["launch_sha256"] = self.pin
            self.cli()
            self.rows[index] = saved

    def test_post_powerdown_is_not_guest_shutdown(self):
        first = self.rows[0]
        for kind, guest, reason in (("POWERDOWN", True, "guest-shutdown"),
                                     ("SHUTDOWN", 1, "guest-shutdown"),
                                     ("SHUTDOWN", False, "host-signal"),
                                     ("SHUTDOWN", True, "guest-reset"),
                                     ("SHUTDOWN", True, "guest-panic"),
                                     ("SHUTDOWN", True, "host-qmp-quit")):
            first.update(kind=kind, guest=guest, reason=reason)
            self.cli()

    def test_exit_code_must_be_integer_zero_for_both_processes(self):
        for row in self.rows[1:3]:
            for value in (False, None, "0", 0.0, -9, 1):
                row["exit_code"] = value
                self.cli()
            row["exit_code"] = 0

    def test_distinct_launch_identities(self):
        self.start["lease_b"] = self.start["lease_a"]
        self.pin = hashlib.sha256(encode(self.start)).hexdigest()
        self.assertEqual(self.cli()["reason"], "invalid_launch")

    def test_no_replayed_ack_or_missing_separate_lease(self):
        self.rows[-1]["subject"] = self.start["lease_a"]
        self.cli()
        self.rows[-1]["subject"] = self.start["lease_b"]
        self.rows[-1]["receipt_sha256"] = self.rows[-2]["receipt_sha256"]
        self.cli()

    def test_receipt_cannot_be_a_launch_fingerprint(self):
        reserved = [self.pin, *(self.start[k] for k in (*MOD["IDENTITIES"], "package_sha256"))]
        for index, row in enumerate(self.rows):
            genuine = row["receipt_sha256"]
            for value in reserved:
                with self.subTest(index=index, value=value):
                    row["receipt_sha256"] = value
                    report = self.cli()
                    self.assertEqual(report["reason"], "receipt_aliases_launch_evidence")
                    self.assertEqual(report["unconfirmed"], list(MOD["REQUIRED"][index:]))
            row["receipt_sha256"] = genuine

    def test_reordered_cutoff_and_contradictions(self):
        raw = self.wire()
        self.cli(raw[:-1])
        self.cli(raw + b'{"kind":"reset"}\n')
        self.cli(raw + b"\n")
        self.rows[0]["seq"] = True
        self.cli()
        self.rows[0]["seq"] = 2
        self.cli()

    def test_hostile_and_oversized_records_never_echo(self):
        prefix = encode(self.start)
        for record in (b'{"x":"DO-NOT-PRINT"}\n', b"\xff\n", b"NaN\n",
                       b" " * MOD["LIMIT"] + b"\n", b"[" * 1000 + b"]" * 1000 + b"\n"):
            self.cli(prefix + record)
        self.cli(self.wire().replace(b'"guest":true', b'"guest":false,"guest":true'))
        self.rows[2]["note"] = "DO-NOT-PRINT"
        self.cli()

    def test_all_120_orders_only_allow_first_two_then_final_three_in_any_order(self):
        accepted = 0
        for order in itertools.permutations(range(5)):
            payload = encode(self.start) + b"".join(
                encode(dict(self.rows[i], seq=j)) for j, i in enumerate(order, 1))
            pending = list(MOD["REQUIRED"])
            try:
                MOD["check"](io.BytesIO(payload), self.pin, pending)
            except MOD["Hold"]:
                self.assertNotEqual(order[:2], (0, 1), order)
            else:
                self.assertEqual(order[:2], (0, 1), order)
                self.assertEqual(pending, [])
                accepted += 1
        self.assertEqual(accepted, 6)


if __name__ == "__main__":
    unittest.main()
