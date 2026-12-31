"""Reproduce synthetic OpenSSH Sigma event_count tests against SQLite.

Prerequisite: the external Sigma fork's two YAMLs at pinned commit
491994cca6b8ef5126f54b8ab919c0c08506c6df.
All events and IPs are synthetic. No network, PCAP, or real auth logs.
"""

import os
import sqlite3
import subprocess
import unittest
from pathlib import Path


def sample(minute, ip="192.0.2.10", process="sshd", failed=True):
    message = (
        "Failed password for invalid user test"
        if failed
        else "Accepted publickey for test"
    )
    return (f"2026-12-31 10:{minute:02d}:00", message, ip, process)


class TestSQLiteSSHCorrelation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rules_dir = os.environ.get("SIGMA_RULES_DIR")
        if not rules_dir:
            raise RuntimeError(
                "Set SIGMA_RULES_DIR to the directory containing the pinned "
                "SSH rule and correlation YAMLs"
            )

        root = Path(rules_dir)
        base = root / "lnx_sshd_failed_password.yml"
        corr = root / "correlation_ssh_failed_password.yml"
        if not base.is_file() or not corr.is_file():
            raise FileNotFoundError(f"Missing Sigma rule files in {root}")

        result = subprocess.run(
            [
                os.environ.get("SIGMA_CLI", "sigma"),
                "convert", "-t", "sqlite", str(base), str(corr),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode:
            raise RuntimeError(
                f"Sigma conversion failed ({result.returncode}): "
                f"{result.stderr.strip()}"
            )
        cls.query = result.stdout.strip()
        if not cls.query.startswith("WITH "):
            raise RuntimeError("Unexpected Sigma SQLite conversion output")

    def assert_alert(self, records, expected):
        with sqlite3.connect(":memory:") as db:
            db.execute(
                'CREATE TABLE logs (timestamp TEXT, message TEXT, '
                '"source.ip" TEXT, process_name TEXT)'
            )
            db.executemany("INSERT INTO logs VALUES (?, ?, ?, ?)", records)
            alerts = db.execute(self.query).fetchall()
        self.assertEqual(bool(alerts), expected)
        return alerts

    def test_three_failed_passwords(self):
        self.assert_alert([sample(0), sample(1), sample(2)], True)

    def test_only_two_failures(self):
        self.assert_alert([sample(0), sample(1)], False)

    def test_separate_ip_addresses(self):
        self.assert_alert(
            [sample(0), sample(1, ip="192.0.2.20"),
             sample(2, ip="192.0.2.30")],
            False,
        )

    def test_five_minute_inclusive_boundary(self):
        self.assert_alert([sample(0), sample(2), sample(5)], True)

    def test_outside_five_minute_window(self):
        self.assert_alert([sample(0), sample(3), sample(6)], False)

    def test_successful_authentication(self):
        self.assert_alert(
            [sample(0, failed=False), sample(1, failed=False),
             sample(2, failed=False)],
            False,
        )

    def test_out_of_order_events(self):
        self.assert_alert([sample(2), sample(0), sample(1)], True)

    def test_cross_process_false_positive_prevented(self):
        self.assert_alert(
            [sample(0), sample(1, process="other-service"),
             sample(2, process="other-service")],
            False,
        )

    def test_other_process_only(self):
        self.assert_alert(
            [sample(0, process="other-service"),
             sample(1, process="other-service"),
             sample(2, process="other-service")],
            False,
        )

    def test_valid_ssh_events_with_unrelated_events(self):
        self.assert_alert(
            [sample(0), sample(1), sample(2),
             sample(3, process="other-service"),
             sample(4, process="other-service")],
            True,
        )


if __name__ == "__main__":
    unittest.main()
