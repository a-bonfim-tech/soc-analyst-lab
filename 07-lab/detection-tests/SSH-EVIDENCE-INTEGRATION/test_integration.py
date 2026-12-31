"""End-to-end synthetic integration across manifest, normalizer and matcher.

The fixtures share an intentionally constructed test timeline. They are not
copies of the separately generated Zeek PCAP/logs and prove no real login.
"""
import hashlib
import runpy
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
manifest_module = runpy.run_path(str(HERE / "components/verify_manifest.py"))
normalizer_module = runpy.run_path(str(HERE / "components/normalize.py"))
matcher_module = runpy.run_path(str(HERE / "components/correlate.py"))

verify_manifest = manifest_module["verify_manifest"]
entry_digest = manifest_module["entry_digest"]
normalize = normalizer_module["normalize_synthetic_syslog"]
classify = normalizer_module["classify_event_provenance"]
assess = matcher_module["assess"]
ManifestError = manifest_module["ManifestError"]

HOST_LINE = (
    "Dec 31 10:00:00 lab-host sshd[100]: Failed password for invalid "
    "user test from 192.0.2.10 port 50001 ssh2"
)
START = 1798711200.0  # 2026-12-31T10:00:00Z, synthetic fixture only
END = START + 1.0


def make_manifest(root, payload):
    digest = hashlib.sha256(payload).hexdigest()
    manifest = {
        "schema_version": "1.0",
        "evidence_class": "synthetic",
        "collector": {
            "id": "integration-fixture",
            "identity_type": "test",
            "identity_verification": "not_independently_verified",
        },
        "authorization": {
            "status": "not_applicable_synthetic",
            "reference": "",
        },
        "source": {
            "source_type": "generated_fixture",
            "source_identifier": "synthetic-integration-001",
            "collection_method": "unit-test",
        },
        "acquired_at": "2026-12-31T10:01:00Z",
        "evidence": [{
            "evidence_id": "EV-HOST-001",
            "path": "host-event.txt",
            "sha256": digest,
            "size_bytes": len(payload),
            "collected_at": "2026-12-31T10:00:30Z",
        }],
        "custody": [],
    }
    event = {
        "sequence": 1,
        "evidence_id": "EV-HOST-001",
        "timestamp": "2026-12-31T10:00:45Z",
        "actor_id": "integration-fixture",
        "action": "created_fixture",
        "details": {"synthetic": True},
        "previous_entry_hash": None,
    }
    event["entry_hash"] = entry_digest(event)
    manifest["custody"] = [event]
    return manifest


def zeek_records():
    conn = {
        "uid": "SYNTHETIC-INTEGRATION-UID",
        "id.orig_h": "192.0.2.10",
        "id.orig_p": "50001",
        "id.resp_h": "192.0.2.20",
        "id.resp_p": "22",
        "ts": str(START),
        "duration": "0.8",
    }
    ssh = {
        **{key: conn[key] for key in (
            "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"
        )},
        "auth_success": "-",
    }
    return conn, ssh


class TestSyntheticEvidenceIntegration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.payload = (HOST_LINE + "\n").encode()
        (self.root / "host-event.txt").write_bytes(self.payload)
        self.manifest = make_manifest(self.root, self.payload)
        self.conn, self.ssh = zeek_records()
        self.host = normalize(HOST_LINE, year=2026, utc_offset_minutes=0)

    def tearDown(self):
        self.temp.cleanup()

    def test_manifest_then_normalization_then_review(self):
        integrity = verify_manifest(self.manifest, self.root)
        self.assertEqual(integrity["integrity"], "PASS")
        self.assertEqual(classify(self.host), "SYNTHETIC_ONLY")
        event = {
            "timestamp": START + 0.5,
            "process_name": self.host["process_name"],
            "source_ip": self.host["source.ip"],
            "source_port": self.host["source.port"],
            "destination_ip": None,
            "destination_port": None,
        }
        result = assess(
            self.conn, self.ssh, event, START, END
        )
        self.assertEqual(result, "REVIEW")
        self.assertEqual(integrity["source_authenticity"], "NOT_VERIFIED")

    def test_tampered_host_file_stops_before_normalization(self):
        (self.root / "host-event.txt").write_bytes(b"tampered\n")
        with self.assertRaises(ManifestError):
            verify_manifest(self.manifest, self.root)

    def test_missing_provenance_is_not_promoted(self):
        event = dict(self.host)
        event.pop("event.provenance")
        self.assertEqual(classify(event), "UNVERIFIED")

    def test_full_tuple_candidate_is_still_not_authentication(self):
        event = {
            "timestamp": START + 0.5,
            "process_name": "sshd",
            "source_ip": "192.0.2.10",
            "source_port": 50001,
            "destination_ip": "192.0.2.20",
            "destination_port": 22,
        }
        self.assertEqual(
            assess(self.conn, self.ssh, event, START, END), "CANDIDATE"
        )
        self.assertEqual(self.ssh["auth_success"], "-")

    def test_invalid_time_is_rejected_by_normalizer(self):
        with self.assertRaises(normalizer_module["NormalizationError"]):
            normalize(HOST_LINE, year=2026, utc_offset_minutes=900)


if __name__ == "__main__":
    unittest.main()
