#!/usr/bin/env python3
"""Lint a redacted, externally pinned fnOS test-VM closeout; never a launcher or a permit."""

import hashlib
import json
import re
import sys


# First line: original supervisor's exact launch descriptor, including the LF.
# Remaining lines: one ordered observation each, tied to that descriptor.
LIMIT = 2048
HEX = re.compile(r"[0-9a-f]{64}")
IDENTITIES = ("run", "qemu", "controller", "lease_a", "lease_b")
REQUIRED = ("guest_shutdown", "qemu_exit", "controller_exit", "lease_a", "lease_b")
COMMON = {"launch_sha256", "seq", "kind", "subject", "receipt_sha256"}


class Hold(Exception):
    """A bounded status code only. Do not reflect user-supplied data or paths."""


def unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError
        out[key] = value
    return out


def strict_number(_):
    raise ValueError


def parse(line):
    if len(line) > LIMIT or not line.endswith(b"\n") or b"\r" in line:
        raise Hold("invalid_record_framing")
    try:
        obj = json.loads(line.decode("ascii"), object_pairs_hook=unique,
                         parse_float=strict_number, parse_constant=strict_number)
    except (ValueError, RecursionError):
        raise Hold("invalid_json") from None
    if type(obj) is not dict:
        raise Hold("invalid_record")
    return obj


def fingerprint(value):
    return isinstance(value, str) and HEX.fullmatch(value) and value != "0" * 64


def check(stream, expected, pending):
    line = stream.readline(LIMIT + 1)
    if not line:
        raise Hold("missing_launch")
    if hashlib.sha256(line).hexdigest() != expected:
        raise Hold("launch_pin_mismatch")
    start = parse(line)
    if (set(start) != {"format", "package_sha256", *IDENTITIES}
            or start["format"] != "fnos-vm-closeout-v1"
            or not all(fingerprint(start[k]) for k in (*IDENTITIES, "package_sha256"))
            or len({start[k] for k in (*IDENTITIES, "package_sha256")}) != 6):
        raise Hold("invalid_launch")
    # Launch evidence cannot stand in for an independent event receipt.
    reserved = {expected, *(start[k] for k in (*IDENTITIES, "package_sha256"))}
    receipts = set()
    for seq in range(1, len(REQUIRED) + 1):
        line = stream.readline(LIMIT + 1)
        if not line:
            raise Hold("incomplete")
        row = parse(line)
        if (not COMMON.issubset(row) or row["launch_sha256"] != expected
                or type(row["seq"]) is not int or row["seq"] != seq):
            raise Hold("wrong_run_or_sequence")
        receipt = row["receipt_sha256"]
        if not fingerprint(receipt) or receipt in receipts:
            raise Hold("missing_or_reused_receipt")
        if receipt in reserved:
            raise Hold("receipt_aliases_launch_evidence")
        receipts.add(receipt)
        kind, subject = row["kind"], row["subject"]
        if kind == "SHUTDOWN":
            if (seq != 1 or set(row) != COMMON | {"guest", "reason"}
                    or subject != start["qemu"] or row["guest"] is not True
                    or row["reason"] != "guest-shutdown"):
                raise Hold("not_guest_shutdown")
            step = "guest_shutdown"
        elif kind == "wait":
            if (set(row) != COMMON | {"exit_code"} or type(row["exit_code"]) is not int
                    or row["exit_code"] != 0):
                raise Hold("unsuccessful_exit")
            if subject == start["qemu"]:
                step = "qemu_exit"
            elif subject == start["controller"]:
                step = "controller_exit"
            else:
                raise Hold("foreign_process")
        elif kind == "released":
            if set(row) != COMMON:
                raise Hold("invalid_release")
            if subject == start["lease_a"]:
                step = "lease_a"
            elif subject == start["lease_b"]:
                step = "lease_b"
            else:
                raise Hold("foreign_lease")
        else:
            raise Hold("unexpected_event")
        if step not in pending or (seq <= 2 and step != REQUIRED[seq - 1]):
            raise Hold("repeated_or_out_of_order")
        pending.remove(step)
    if stream.read(1):
        raise Hold("unexpected_trailing_record")


def main(argv, stream):
    if len(argv) != 1 or not fingerprint(argv[0]):
        print("usage: python3 -IB tools/check-vm-closeout.py LAUNCH_SHA256 < redacted.jsonl",
              file=sys.stderr)
        return 2
    pending = list(REQUIRED)
    try:
        check(stream, argv[0], pending)
    except (Hold, OSError) as exc:
        reason = str(exc) if isinstance(exc, Hold) else "read_error"
        print(json.dumps({"status": "hold", "reason": reason, "unconfirmed": pending}))
        return 3
    # No positive release decision: raw evidence and issuer still require external review.
    print('{"status":"records_consistent_only","requires_independent_review":true}')
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], sys.stdin.buffer))
