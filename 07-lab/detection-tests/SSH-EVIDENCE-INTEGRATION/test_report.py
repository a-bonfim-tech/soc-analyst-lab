"""Synthetic investigation report contract tests."""
import runpy
import unittest
from pathlib import Path

module = runpy.run_path(str(Path(__file__).with_name("report.py")))
build = module["build_report"]
serialize = module["serialize_report"]
ReportError = module["ReportError"]

BASE = {
    "manifest_integrity": "PASS",
    "source_authenticity": "NOT_VERIFIED",
    "event_provenance": "SYNTHETIC_ONLY",
    "network_assessment": "REVIEW",
    "authentication_proven": False,
}
REFS = [{"evidence_id": "EV-001", "sha256": "a" * 64}]


class TestSyntheticReport(unittest.TestCase):
    def test_review_report_created(self):
        report = build(
            BASE, report_id="CASE-SYN-001",
            created_at="2026-12-31T12:00:00Z", evidence_refs=REFS,
        )
        self.assertEqual(report["classification"], "SYNTHETIC_ONLY")
        self.assertEqual(report["stages"]["network_assessment"], "REVIEW")
        self.assertFalse(report["stages"]["authentication_proven"])
        self.assertIn("real host authentication record", report["missing_evidence"][3])

    def test_candidate_never_proves_authentication(self):
        report = build(
            {**BASE, "network_assessment": "CANDIDATE"},
            report_id="CASE-SYN-002",
            created_at="2026-12-31T12:00:00Z", evidence_refs=REFS,
        )
        self.assertEqual(report["stages"]["network_assessment"], "CANDIDATE")
        self.assertFalse(report["stages"]["authentication_proven"])

    def test_reject_assessment_reported(self):
        report = build(
            {**BASE, "network_assessment": "REJECT"},
            report_id="CASE-SYN-003",
            created_at="2026-12-31T12:00:00Z", evidence_refs=REFS,
        )
        self.assertEqual(report["stages"]["network_assessment"], "REJECT")

    def test_failed_manifest_blocks_report(self):
        with self.assertRaises(ReportError):
            build({**BASE, "manifest_integrity": "FAIL"},
                  report_id="CASE", created_at="2026-12-31T12:00:00Z",
                  evidence_refs=REFS)

    def test_verified_authentication_cannot_be_claimed(self):
        with self.assertRaises(ReportError):
            build({**BASE, "authentication_proven": True},
                  report_id="CASE", created_at="2026-12-31T12:00:00Z",
                  evidence_refs=REFS)

    def test_real_source_provenance_rejected(self):
        with self.assertRaises(ReportError):
            build({**BASE, "event_provenance": "AUTHORIZED"},
                  report_id="CASE", created_at="2026-12-31T12:00:00Z",
                  evidence_refs=REFS)

    def test_unknown_assessment_rejected(self):
        with self.assertRaises(ReportError):
            build({**BASE, "network_assessment": "CONFIRMED"},
                  report_id="CASE", created_at="2026-12-31T12:00:00Z",
                  evidence_refs=REFS)

    def test_invalid_timestamp_rejected(self):
        with self.assertRaises(ReportError):
            build(BASE, report_id="CASE", created_at="not-a-date",
                  evidence_refs=REFS)

    def test_timezone_required(self):
        with self.assertRaises(ReportError):
            build(BASE, report_id="CASE", created_at="2026-12-31T12:00:00",
                  evidence_refs=REFS)

    def test_invalid_hash_rejected(self):
        with self.assertRaises(ReportError):
            build(BASE, report_id="CASE", created_at="2026-12-31T12:00:00Z",
                  evidence_refs=[{"evidence_id": "EV-001", "sha256": "bad"}])

    def test_duplicate_reference_rejected(self):
        with self.assertRaises(ReportError):
            build(BASE, report_id="CASE", created_at="2026-12-31T12:00:00Z",
                  evidence_refs=REFS * 2)

    def test_raw_message_and_username_not_included(self):
        report = build(BASE, report_id="CASE", created_at="2026-12-31T12:00:00Z",
                       evidence_refs=REFS)
        serialized = serialize(report)
        self.assertNotIn("Failed password", serialized)
        self.assertNotIn("test-user", serialized)
        self.assertNotIn("192.0.2.10", serialized)

    def test_deterministic_serialization(self):
        report = build(BASE, report_id="CASE", created_at="2026-12-31T12:00:00Z",
                       evidence_refs=REFS)
        self.assertEqual(serialize(report), serialize(report))


if __name__ == "__main__":
    unittest.main()
