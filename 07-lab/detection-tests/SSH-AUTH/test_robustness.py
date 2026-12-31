import runpy
import unittest
from pathlib import Path

detect = runpy.run_path(
    str(Path(__file__).with_name("detect.py"))
)["detect"]


def failed(date, ip="192.0.2.10"):
    return (
        f"{date} lab-host sshd[100]: "
        f"Failed password for invalid user test "
        f"from {ip} port 50001 ssh2"
    )


class TestRobustness(unittest.TestCase):

    def test_invalid_ipv4_rejected(self):
        with self.assertRaises(ValueError):
            detect([failed("Dec 31 10:00:00", "999.0.2.10")])

    def test_invalid_calendar_date_rejected(self):
        with self.assertRaises(ValueError):
            detect([failed("Feb 30 10:00:00")])

    def test_year_boundary_rejected(self):
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            detect([
                failed("Dec 31 23:59:00"),
                failed("Jan  1 00:00:00")
            ])

    def test_explicit_year(self):
        self.assertEqual(
            detect([
                failed("Dec 31 10:00:00"),
                failed("Dec 31 10:01:00"),
                failed("Dec 31 10:02:00")
            ], year=2025),
            ["192.0.2.10"]
        )


if __name__ == "__main__":
    unittest.main()
