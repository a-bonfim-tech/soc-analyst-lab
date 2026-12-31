"""End-to-end synthetic integration across manifest, normalizer and matcher.

The fixtures share an intentionally constructed test timeline. They are not
copies of the separately generated Zeek PCAP/logs and prove no real login.
"""
import hashlib
import runpy
import tempfile
import unittest
from datetime import datetime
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
NormalizationError = normalizer_module["NormalizationError"]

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


def run_synthetic_pipeline(
    manifest, evidence_root, evidence_id, conn, ssh,
    capture_start, capture_end, *, year, utc_offset_minutes,
    normalizer_fn=normalize, matcher_fn=assess,
):
    """Fail closed: verify manifest before reading or normalizing its file."""
    integrity = verify_manifest(manifest, evidence_root)
    if manifest.get("evidence_class") != "synthetic":
        raise ManifestError("integration harness accepts synthetic evidence only")

    items = [
        item for item in manifest["evidence"]
        if item.get("evidence_id") == evidence_id
    ]
    if len(items) != 1:
        raise ManifestError("requested evidence item is missing or ambiguous")

    # verify_manifest has already checked that this relative path is safe.
    evidence_path = Path(evidence_root) / items[0]["path"]
    try:
        lines = evidence_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise ManifestError("verified evidence cannot be decoded as UTF-8") from error
    if len(lines) != 1:
        raise NormalizationError("integration fixture requires exactly one line")

    host = normalizer_fn(
        lines[0], year=year, utc_offset_minutes=utc_offset_minutes
    )
    provenance = classify(host)
    if provenance != "SYNTHETIC_ONLY":
        raise NormalizationError("normalized event is not a verified synthetic fixture")

    event_time = datetime.fromisoformat(
        host["event.time"].replace("Z", "+00:00")
    ).timestamp()
    network_event = {
        "timestamp": event_time,
        "process_name": host["process_name"],
        "source_ip": host["source.ip"],
        "source_port": host["source.port"],
        "destination_ip": host["destination.ip"],
        "destination_port": host["destination.port"],
    }
    assessment = matcher_fn(
        conn, ssh, network_event, capture_start, capture_end
    )
    return {
        "manifest_integrity": integrity["integrity"],
        "source_authenticity": integrity["source_authenticity"],
        "event_provenance": provenance,
        "network_assessment": assessment,
        "authentication_proven": False,
    }


class TestSyntheticEvidenceIntegration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.payload = (HOST_LINE + "\n").encode()
        (self.root / "host-event.txt").write_bytes(self.payload)
        self.manifest = make_manifest(self.root, self.payload)
        self.conn, self.ssh = zeek_records()

    def tearDown(self):
        self.temp.cleanup()

    def run_pipeline(self, **kwargs):
        options = {
            "manifest": self.manifest,
            "evidence_root": self.root,
            "evidence_id": "EV-HOST-001",
            "conn": self.conn,
            "ssh": self.ssh,
            "capture_start": START,
            "capture_end": END,
            "year": 2026,
            "utc_offset_minutes": 0,
        }
        options.update(kwargs)
        return run_synthetic_pipeline(**options)

    def test_manifest_then_normalization_then_review(self):
        result = self.run_pipeline()
        self.assertEqual(result["manifest_integrity"], "PASS")
        self.assertEqual(result["event_provenance"], "SYNTHETIC_ONLY")
        self.assertEqual(result["network_assessment"], "REVIEW")
        self.assertEqual(result["source_authenticity"], "NOT_VERIFIED")
        self.assertFalse(result["authentication_proven"])

    def test_tampered_host_file_stops_before_normalization(self):
        (self.root / "host-event.txt").write_bytes(b"tampered\n")
        called = []
        def spy(*args, **kwargs):
            called.append(True)
            return normalize(*args, **kwargs)
        with self.assertRaises(ManifestError):
            self.run_pipeline(normalizer_fn=spy)
        self.assertEqual(called, [])

    def test_missing_evidence_file_stops_before_normalization(self):
        (self.root / "host-event.txt").unlink()
        called = []
        def spy(*args, **kwargs):
            called.append(True)
            return normalize(*args, **kwargs)
        with self.assertRaises((ManifestError, FileNotFoundError)):
            self.run_pipeline(normalizer_fn=spy)
        self.assertEqual(called, [])

    def test_manifest_hash_mismatch_stops_before_normalization(self):
        self.manifest["evidence"][0]["sha256"] = "0" * 64
        called = []
        def spy(*args, **kwargs):
            called.append(True)
            return normalize(*args, **kwargs)
        with self.assertRaises(ManifestError):
            self.run_pipeline(normalizer_fn=spy)
        self.assertEqual(called, [])

    def test_invalid_custody_hash_stops_before_normalization(self):
        self.manifest["custody"][0]["action"] = "tampered"
        called = []
        def spy(*args, **kwargs):
            called.append(True)
            return normalize(*args, **kwargs)
        with self.assertRaises(ManifestError):
            self.run_pipeline(normalizer_fn=spy)
        self.assertEqual(called, [])

    def test_path_traversal_stops_before_normalization(self):
        self.manifest["evidence"][0]["path"] = "../outside.txt"
        called = []
        def spy(*args, **kwargs):
            called.append(True)
            return normalize(*args, **kwargs)
        with self.assertRaises(ManifestError):
            self.run_pipeline(normalizer_fn=spy)
        self.assertEqual(called, [])

    def test_malformed_host_event_stops_before_matching(self):
        bad_line = "Dec 31 10:00:00 lab-host sshd[100]: unrelated message"
        payload = (bad_line + "\n").encode()
        (self.root / "host-event.txt").write_bytes(payload)
        self.manifest = make_manifest(self.root, payload)
        called = []
        def spy(*args, **kwargs):
            called.append(True)
            return assess(*args, **kwargs)
        with self.assertRaises(NormalizationError):
            self.run_pipeline(matcher_fn=spy)
        self.assertEqual(called, [])

    def test_zeek_uid_mismatch_is_rejected(self):
        ssh = {**self.ssh, "uid": "DIFFERENT-UID"}
        result = self.run_pipeline(ssh=ssh)
        self.assertEqual(result["network_assessment"], "REJECT")

    def test_zeek_tuple_mismatch_is_rejected(self):
        ssh = {**self.ssh, "id.orig_p": "50002"}
        result = self.run_pipeline(ssh=ssh)
        self.assertEqual(result["network_assessment"], "REJECT")

    def test_event_outside_capture_window_is_rejected(self):
        result = self.run_pipeline(
            capture_start=START + 2.0,
            capture_end=END + 2.0,
        )
        self.assertEqual(result["network_assessment"], "REJECT")

    def test_missing_provenance_is_not_promoted(self):
        event = normalize(HOST_LINE, year=2026, utc_offset_minutes=0)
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


    def test_pipeline_generates_privacy_minimized_report(self):
        report_module = runpy.run_path(str(HERE / "report.py"))
        build_report = report_module["build_report"]
        serialize_report = report_module["serialize_report"]
        pipeline = self.run_pipeline()
        digest = self.manifest["evidence"][0]["sha256"]
        report = build_report(
            pipeline,
            report_id="CASE-SYN-INTEGRATED-001",
            created_at="2026-12-31T10:02:00+01:00",
            evidence_refs=[{
                "evidence_id": "EV-HOST-001",
                "sha256": digest,
            }],
        )
        rendered = serialize_report(report)
        self.assertEqual(report["stages"]["network_assessment"], "REVIEW")
        self.assertEqual(report["created_at"], "2026-12-31T09:02:00Z")
        self.assertFalse(report["stages"]["authentication_proven"])
        self.assertNotIn("Failed password", rendered)
        self.assertNotIn("192.0.2.10", rendered)
        self.assertIn(digest, rendered)

    def test_invalid_time_is_rejected_by_normalizer(self):
        with self.assertRaises(NormalizationError):
            normalize(HOST_LINE, year=2026, utc_offset_minutes=900)


if __name__ == "__main__":
    unittest.main()
