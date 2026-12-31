"""Synthetic-only tests for Zeek UID, 4-tuple and host candidate matching.

No physical capture or actual host-authentication log is needed.
"""
import runpy
import unittest
from pathlib import Path

assess = runpy.run_path(str(Path(__file__).with_name("correlate.py")))["assess"]

CONN = {
    "uid": "SYNTHETIC-ZEEK-UID",
    "id.orig_h": "192.0.2.10",
    "id.orig_p": "50000",
    "id.resp_h": "192.0.2.20",
    "id.resp_p": "22",
    "ts": "1700000000.000000",
    "duration": "0.800000",
}
SSH = {
    **{k: CONN[k] for k in (
        "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"
    )},
    "auth_success": "-",
    "auth_attempts": "0",
}

START = 1700000000.0
END = 1700000000.9

EVENT = {
    "classification": "synthetic-hypothetical",
    "timestamp": 1700000000.5,
    "process_name": "sshd",
    "source_ip": "192.0.2.10",
    "source_port": 50000,
    "destination_ip": "192.0.2.20",
    "destination_port": 22,
}


class TestSyntheticZeekMetadata(unittest.TestCase):
    def check(self, expected, event=None, conn=None, ssh=None,
              tolerance=0.0, nat_mapping=None):
        actual = assess(
            CONN if conn is None else conn,
            SSH if ssh is None else ssh,
            EVENT if event is None else event,
            START, END, tolerance=tolerance, nat_mapping=nat_mapping,
        )
        self.assertEqual(actual, expected)

    def test_exact_metadata_candidate(self):
        self.check("CANDIDATE")

    def test_wrong_source_ip(self):
        self.check("REJECT", {**EVENT, "source_ip": "192.0.2.99"})

    def test_wrong_source_port(self):
        self.check("REJECT", {**EVENT, "source_port": 50001})

    def test_wrong_destination_ip(self):
        self.check("REJECT", {**EVENT, "destination_ip": "192.0.2.30"})

    def test_wrong_destination_port(self):
        self.check("REJECT", {**EVENT, "destination_port": 2222})

    def test_outside_before(self):
        self.check("REJECT", {**EVENT, "timestamp": START - 10})

    def test_outside_after(self):
        self.check("REJECT", {**EVENT, "timestamp": END + 10})

    def test_source_ip_missing(self):
        self.check("REVIEW", {**EVENT, "source_ip": None})

    def test_source_port_missing(self):
        self.check("REVIEW", {**EVENT, "source_port": None})

    def test_process_mismatch(self):
        self.check("REJECT", {**EVENT, "process_name": "other-service"})

    def test_timestamp_missing(self):
        self.check("REJECT", {**EVENT, "timestamp": None})

    def test_no_tolerance_clock_shift(self):
        self.check("REJECT", {**EVENT, "timestamp": END + 1})

    def test_tolerated_clock_shift(self):
        self.check(
            "REVIEW", {**EVENT, "timestamp": END + 1}, tolerance=2
        )

    def test_shift_exceeds_tolerance(self):
        self.check(
            "REJECT", {**EVENT, "timestamp": END + 10}, tolerance=2
        )

    def test_nat_without_mapping(self):
        event = {
            **EVENT, "source_ip": "198.51.100.10", "source_port": 51000
        }
        self.check("REJECT", event)

    def test_nat_with_declared_mapping(self):
        event = {
            **EVENT, "source_ip": "198.51.100.10", "source_port": 51000
        }
        nat = {
            ("198.51.100.10", 51000, "192.0.2.20", 22):
            ("192.0.2.10", 50000, "192.0.2.20", 22)
        }
        self.check("REVIEW", event, nat_mapping=nat)

    def test_wrong_destination_with_missing_port_rejected(self):
        self.check(
            "REJECT",
            {**EVENT, "source_port": None, "destination_ip": "192.0.2.99"},
        )

    def test_missing_uid(self):
        self.check("REJECT", conn={**CONN, "uid": "-"})

    def test_inconsistent_uid(self):
        self.check("REJECT", ssh={**SSH, "uid": "OTHER-UID"})

    def test_inconsistent_zeek_tuple(self):
        self.check("REJECT", ssh={**SSH, "id.orig_p": "50001"})

    def test_invalid_nan_timestamp(self):
        self.check("REJECT", {**EVENT, "timestamp": float("nan")})

    def test_negative_tolerance(self):
        self.check("REJECT", tolerance=-1.0)

    def test_all_host_tuple_fields_missing(self):
        event = {
            **EVENT,
            "source_ip": None,
            "source_port": None,
            "destination_ip": None,
            "destination_port": None,
        }
        self.check("REJECT", event)

    def test_invalid_source_port_zero(self):
        self.check("REJECT", {**EVENT, "source_port": 0})

    def test_invalid_destination_port_overflow(self):
        self.check("REJECT", {**EVENT, "destination_port": 65536})

    def test_boolean_port_rejected(self):
        self.check("REJECT", {**EVENT, "source_port": True})

    def test_non_integer_port_rejected(self):
        self.check("REJECT", {**EVENT, "source_port": "50000.0"})

    def test_invalid_zeek_port_rejected(self):
        self.check("REJECT", conn={**CONN, "id.orig_p": "65536"})

    def test_missing_port_cannot_hide_other_mismatch(self):
        self.check(
            "REJECT",
            {**EVENT, "source_port": None, "destination_port": 2222},
        )

    def test_invalid_date_window(self):
        self.assertEqual(
            assess(CONN, SSH, EVENT, END, START), "REJECT"
        )


if __name__ == "__main__":
    unittest.main()
