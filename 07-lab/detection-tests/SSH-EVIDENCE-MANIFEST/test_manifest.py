"""Synthetic-only tests for evidence manifest integrity verification."""
import copy
import hashlib
import json
import runpy
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

module = runpy.run_path(str(Path(__file__).with_name("verify_manifest.py")))
verify = module["verify_manifest"]
entry_digest = module["entry_digest"]
ManifestError = module["ManifestError"]


class TestEvidenceManifest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.payload = b"synthetic evidence fixture only\n"
        (self.root / "sample.txt").write_bytes(self.payload)
        self.manifest = {
            "schema_version": "1.0",
            "evidence_class": "synthetic",
            "collector": {
                "id": "synthetic-test-collector",
                "identity_type": "test-fixture",
                "identity_verification": "not_independently_verified",
            },
            "authorization": {
                "status": "not_applicable_synthetic",
                "reference": "",
            },
            "source": {
                "source_type": "generated_fixture",
                "source_identifier": "synthetic-source-001",
                "collection_method": "unit-test",
            },
            "acquired_at": "2026-12-31T12:00:00Z",
            "evidence": [{
                "evidence_id": "EV-001",
                "path": "sample.txt",
                "sha256": hashlib.sha256(self.payload).hexdigest(),
                "size_bytes": len(self.payload),
                "collected_at": "2026-12-31T11:59:00Z",
            }],
            "custody": [],
        }
        self.add_custody()

    def tearDown(self):
        self.temp.cleanup()

    def add_custody(self):
        event = {
            "sequence": 1,
            "evidence_id": "EV-001",
            "timestamp": "2026-12-31T11:59:30Z",
            "actor_id": "synthetic-test-collector",
            "action": "created_fixture",
            "details": {"note": "synthetic-only"},
            "previous_entry_hash": None,
        }
        event["entry_hash"] = entry_digest(event)
        self.manifest["custody"] = [event]

    def test_valid_synthetic_manifest(self):
        result = verify(self.manifest, self.root)
        self.assertEqual(result["integrity"], "PASS")
        self.assertEqual(result["evidence_files_verified"], 1)
        self.assertEqual(result["custody_events_verified"], 1)
        self.assertEqual(result["source_authenticity"], "NOT_VERIFIED")

    def test_content_tampering_detected(self):
        (self.root / "sample.txt").write_bytes(b"changed")
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_size_mismatch_detected(self):
        self.manifest["evidence"][0]["size_bytes"] += 1
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_hash_mismatch_detected(self):
        self.manifest["evidence"][0]["sha256"] = "0" * 64
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_path_traversal_rejected(self):
        self.manifest["evidence"][0]["path"] = "../sample.txt"
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_absolute_path_rejected(self):
        self.manifest["evidence"][0]["path"] = str(self.root / "sample.txt")
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_missing_evidence_file_rejected(self):
        self.manifest["evidence"][0]["path"] = "missing.txt"
        with self.assertRaises((ManifestError, FileNotFoundError)):
            verify(self.manifest, self.root)

    def test_symlink_rejected(self):
        link = self.root / "linked.txt"
        link.symlink_to(self.root / "sample.txt")
        self.manifest["evidence"][0]["path"] = "linked.txt"
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_duplicate_evidence_id_rejected(self):
        self.manifest["evidence"].append(copy.deepcopy(self.manifest["evidence"][0]))
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_bad_evidence_id_rejected(self):
        self.manifest["evidence"][0]["evidence_id"] = ""
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_naive_timestamp_rejected(self):
        self.manifest["acquired_at"] = "2026-12-31T12:00:00"
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_invalid_timestamp_rejected(self):
        self.manifest["evidence"][0]["collected_at"] = "not-a-date"
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_future_collection_time_rejected(self):
        self.manifest["evidence"][0]["collected_at"] = "2027-01-01T00:00:00Z"
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_custody_hash_tampering_detected(self):
        self.manifest["custody"][0]["action"] = "modified"
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_custody_sequence_gap_rejected(self):
        self.manifest["custody"][0]["sequence"] = 2
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_custody_unknown_evidence_rejected(self):
        self.manifest["custody"][0]["evidence_id"] = "EV-999"
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_custody_non_monotonic_time_rejected(self):
        event2 = {
            "sequence": 2,
            "evidence_id": "EV-001",
            "timestamp": "2026-12-31T11:58:00Z",
            "actor_id": "analyst-2",
            "action": "reviewed",
            "details": {},
            "previous_entry_hash": self.manifest["custody"][0]["entry_hash"],
        }
        event2["entry_hash"] = entry_digest(event2)
        self.manifest["custody"].append(event2)
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_previous_hash_mismatch_rejected(self):
        event2 = {
            "sequence": 2,
            "evidence_id": "EV-001",
            "timestamp": "2026-12-31T12:00:00Z",
            "actor_id": "analyst-2",
            "action": "reviewed",
            "details": {},
            "previous_entry_hash": "f" * 64,
        }
        event2["entry_hash"] = entry_digest(event2)
        self.manifest["custody"].append(event2)
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)


    def test_custody_before_collection_rejected(self):
        event = self.manifest["custody"][0]
        event["timestamp"] = "2026-12-31T11:58:00Z"
        event["entry_hash"] = entry_digest(event)
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_custody_after_acquisition_rejected(self):
        event = self.manifest["custody"][0]
        event["timestamp"] = "2026-12-31T12:01:00Z"
        event["entry_hash"] = entry_digest(event)
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_claimed_real_authorization_stays_unverified(self):
        self.manifest["evidence_class"] = "claimed_real"
        self.manifest["authorization"]["status"] = (
            "declared_not_independently_verified"
        )
        result = verify(self.manifest, self.root)
        self.assertEqual(
            result["authorization"], "DECLARED_NOT_INDEPENDENTLY_VERIFIED"
        )
        self.assertEqual(result["source_authenticity"], "NOT_VERIFIED")

    def test_self_certified_collector_rejected(self):
        self.manifest["collector"]["identity_verification"] = "verified"
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_unknown_evidence_class_rejected(self):
        self.manifest["evidence_class"] = "trusted"
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)

    def test_missing_custody_rejected(self):
        self.manifest["custody"] = []
        with self.assertRaises(ManifestError):
            verify(self.manifest, self.root)


if __name__ == "__main__":
    unittest.main()
