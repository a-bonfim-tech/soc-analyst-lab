import runpy
import unittest
from pathlib import Path

DETECTOR = Path(__file__).with_name("detect.py")
detect = runpy.run_path(str(DETECTOR))["detect"]


def failed(minute, ip="192.0.2.10"):
    return (
        f"Dec 31 10:{minute:02d}:00 lab-host sshd[100]: "
        f"Failed password for invalid user test from "
        f"{ip} port 50001 ssh2"
    )


class TestSSHDetection(unittest.TestCase):

    def test_three_failures_trigger(self):
        self.assertEqual(
            detect([failed(0), failed(1), failed(2)]),
            ["192.0.2.10"]
        )

    def test_two_failures_do_not_trigger(self):
        self.assertEqual(
            detect([failed(0), failed(1)]), []
        )

    def test_exact_five_minute_boundary(self):
        self.assertEqual(
            detect([failed(0), failed(2), failed(5)]),
            ["192.0.2.10"]
        )

    def test_outside_five_minute_window(self):
        self.assertEqual(
            detect([failed(0), failed(3), failed(6)]), []
        )

    def test_sources_are_independent(self):
        self.assertEqual(
            detect([
                failed(0, "192.0.2.10"),
                failed(1, "192.0.2.20"),
                failed(2, "192.0.2.10"),
            ]),
            []
        )

    def test_out_of_order_records(self):
        self.assertEqual(
            detect([failed(2), failed(0), failed(1)]),
            ["192.0.2.10"]
        )

    def test_unrelated_records(self):
        self.assertEqual(
            detect([
                "# SYNTHETIC TEST DATA",
                "Accepted publickey for test",
                "malformed record"
            ]),
            []
        )


if __name__ == "__main__":
    unittest.main()
