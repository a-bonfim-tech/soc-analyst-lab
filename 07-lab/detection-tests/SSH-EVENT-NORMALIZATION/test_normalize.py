"""Synthetic-only regression tests for the proposed SSH normalization contract."""
import runpy
import unittest
from pathlib import Path

module = runpy.run_path(str(Path(__file__).with_name("normalize.py")))
normalize = module["normalize_synthetic_syslog"]
eligible = module["eligible_for_failed_password_sigma"]
NormalizationError = module["NormalizationError"]

FAILED = (
    "Dec 31 10:00:00 lab-host sshd[100]: Failed password for invalid "
    "user test from 192.0.2.10 port 50001 ssh2"
)
ACCEPTED = (
    "Dec 31 10:02:00 lab-host sshd[101]: Accepted publickey for test "
    "from 192.0.2.10 port 50002 ssh2"
)


class TestSyntheticNormalization(unittest.TestCase):
    def norm(self, line=FAILED, *, year=2026, utc_offset_minutes=0):
        return normalize(line, year=year, utc_offset_minutes=utc_offset_minutes)

    def rejected(self, line, **kwargs):
        with self.assertRaises(NormalizationError):
            self.norm(line, **kwargs)

    def test_failed_password_normalized(self):
        event = self.norm()
        self.assertEqual(event["event.time"], "2026-12-31T10:00:00Z")
        self.assertEqual(event["event.outcome"], "failure")
        self.assertEqual(event["event.action"], "ssh_password_auth")
        self.assertEqual(event["source.ip"], "192.0.2.10")
        self.assertEqual(event["source.port"], 50001)
        self.assertTrue(event["event.synthetic"])
        self.assertEqual(event["event.source"], "synthetic")
        self.assertIsNone(event["destination.ip"])
        self.assertIsNone(event["destination.port"])
        self.assertTrue(eligible(event))

    def test_missing_source_port_preserved_as_null(self):
        line = FAILED.replace(" port 50001", "")
        event = self.norm(line)
        self.assertIsNone(event["source.port"])
        self.assertTrue(eligible(event))

    def test_ipv6_source_address_normalized(self):
        line = FAILED.replace("192.0.2.10", "2001:db8::10")
        event = self.norm(line)
        self.assertEqual(event["source.ip"], "2001:db8::10")
        self.assertTrue(eligible(event))

    def test_ipv6_source_address_invalid(self):
        line = FAILED.replace("192.0.2.10", "2001:db8:::10")
        self.rejected(line)

    def test_accepted_publickey_not_failure(self):
        event = self.norm(ACCEPTED)
        self.assertEqual(event["event.outcome"], "success")
        self.assertEqual(event["event.action"], "ssh_publickey_auth")
        self.assertFalse(eligible(event))

    def test_explicit_offset_converted_to_utc(self):
        event = self.norm(utc_offset_minutes=60)
        self.assertEqual(event["event.time"], "2026-12-31T09:00:00Z")

    def test_year_boundary_is_explicit(self):
        event = self.norm(year=2025, utc_offset_minutes=-120)
        self.assertEqual(event["event.time"], "2025-12-31T12:00:00Z")

    def test_year_missing(self):
        with self.assertRaises(TypeError):
            normalize(FAILED, utc_offset_minutes=0)

    def test_offset_missing(self):
        with self.assertRaises(TypeError):
            normalize(FAILED, year=2026)

    def test_boolean_year_rejected(self):
        self.rejected(FAILED, year=True)

    def test_boolean_offset_rejected(self):
        self.rejected(FAILED, utc_offset_minutes=False)

    def test_out_of_range_offset_rejected(self):
        self.rejected(FAILED, utc_offset_minutes=900)

    def test_invalid_calendar_date_rejected(self):
        self.rejected(FAILED.replace("Dec 31", "Feb 30"))

    def test_invalid_clock_rejected(self):
        self.rejected(FAILED.replace("10:00:00", "25:00:00"))

    def test_invalid_ip_rejected(self):
        self.rejected(FAILED.replace("192.0.2.10", "999.0.2.10"))

    def test_port_zero_rejected(self):
        self.rejected(FAILED.replace("port 50001", "port 0"))

    def test_port_overflow_rejected(self):
        self.rejected(FAILED.replace("port 50001", "port 65536"))

    def test_non_numeric_port_rejected(self):
        self.rejected(FAILED.replace("port 50001", "port abc"))

    def test_wrong_process_rejected(self):
        self.rejected(FAILED.replace("sshd[100]", "cron[100]"))

    def test_unrelated_message_rejected(self):
        self.rejected(FAILED.replace("Failed password", "Connection closed"))

    def test_trailing_log_injection_rejected(self):
        self.rejected(FAILED + "\nAccepted publickey for test")

    def test_success_for_invalid_user_rejected(self):
        self.rejected(
            ACCEPTED.replace("for test", "for invalid user test")
        )

    def test_cannot_infer_destination_address(self):
        event = self.norm()
        self.assertIsNone(event["destination.ip"])
        self.assertIsNone(event["host.id"])

    def test_sigma_gate_rejects_modified_outcome(self):
        self.assertFalse(eligible({**self.norm(), "event.outcome": "unknown"}))

    def test_sigma_gate_rejects_invalid_ip(self):
        self.assertFalse(eligible({**self.norm(), "source.ip": "999.1.1.1"}))

    def test_sigma_gate_rejects_mismatched_message_port(self):
        self.assertFalse(
            eligible({**self.norm(), "source.port": 50002})
        )

    def test_sigma_gate_rejects_mismatched_message_ip(self):
        self.assertFalse(
            eligible({**self.norm(), "source.ip": "192.0.2.99"})
        )

    def test_sigma_gate_rejects_unrelated_message(self):
        self.assertFalse(
            eligible({**self.norm(), "message": "Failed password for "})
        )

    def test_sigma_gate_rejects_mismatched_source(self):
        self.assertFalse(
            eligible({**self.norm(), "event.source": "auth.log"})
        )

    def test_sigma_gate_rejects_nonstrict_message_port(self):
        self.assertFalse(
            eligible({
                **self.norm(),
                "message": self.norm()["message"].replace(
                    "port 50001", "port 65536"
                ),
            })
        )


    def test_batch_counts_accepted_and_rejected_without_raw_text(self):
        batch = module["normalize_synthetic_batch"]
        result = batch(
            [FAILED, "not a supported syslog record", ACCEPTED],
            year=2026, utc_offset_minutes=0,
        )
        self.assertEqual(result["summary"]["input_count"], 3)
        self.assertEqual(result["summary"]["normalized_count"], 2)
        self.assertEqual(result["summary"]["rejected_count"], 1)
        self.assertEqual(result["rejected"][0]["index"], 1)
        self.assertNotIn("line", result["rejected"][0])
        self.assertFalse(result["summary"]["deduplication_applied"])

    def test_batch_flags_exact_duplicates_without_dropping(self):
        batch = module["normalize_synthetic_batch"]
        result = batch(
            [FAILED, FAILED], year=2026, utc_offset_minutes=0,
        )
        self.assertEqual(result["summary"]["normalized_count"], 2)
        self.assertEqual(result["summary"]["duplicate_candidate_count"], 1)
        self.assertEqual(
            result["duplicate_candidates"][0]["first_index"], 0
        )
        self.assertEqual(
            result["duplicate_candidates"][0]["duplicate_index"], 1
        )
        self.assertFalse(result["summary"]["deduplication_applied"])


    def test_batch_quarantines_december_to_january_ambiguity(self):
        batch = module["normalize_synthetic_batch"]
        dec = FAILED.replace("Dec 31 10:00:00", "Dec 31 23:59:59")
        jan = FAILED.replace("Dec 31 10:00:00", "Jan  1 00:00:01")
        result = batch([dec, jan], year=2026, utc_offset_minutes=0)
        self.assertEqual(result["summary"]["normalized_count"], 1)
        self.assertEqual(result["summary"]["rejected_count"], 1)
        self.assertIn("ambiguous year boundary", result["rejected"][0]["reason"])

    def test_batch_quarantines_out_of_order_records(self):
        batch = module["normalize_synthetic_batch"]
        later = FAILED.replace("10:00:00", "10:02:00")
        earlier = FAILED.replace("10:00:00", "10:01:00")
        result = batch([later, earlier], year=2026, utc_offset_minutes=0)
        self.assertEqual(result["summary"]["normalized_count"], 1)
        self.assertEqual(result["summary"]["rejected_count"], 1)
        self.assertIn("out-of-order", result["rejected"][0]["reason"])

    def test_batch_accepts_chronological_records(self):
        batch = module["normalize_synthetic_batch"]
        first = FAILED.replace("10:00:00", "10:01:00")
        second = FAILED.replace("10:00:00", "10:02:00")
        result = batch([first, second], year=2026, utc_offset_minutes=0)
        self.assertEqual(result["summary"]["normalized_count"], 2)
        self.assertEqual(result["summary"]["rejected_count"], 0)

    def test_batch_rejects_string_instead_of_line_iterable(self):
        batch = module["normalize_synthetic_batch"]
        with self.assertRaises(TypeError):
            batch(FAILED, year=2026, utc_offset_minutes=0)


    def test_synthetic_provenance_classified(self):
        classify = module["classify_event_provenance"]
        self.assertEqual(classify(self.norm()), "SYNTHETIC_ONLY")

    def test_missing_provenance_is_unverified(self):
        classify = module["classify_event_provenance"]
        event = self.norm()
        event.pop("event.provenance")
        self.assertEqual(classify(event), "UNVERIFIED")
        self.assertFalse(eligible(event))

    def test_claimed_authorization_is_not_verification(self):
        classify = module["classify_event_provenance"]
        event = self.norm()
        event["event.provenance"]["classification"] = "claimed_authorized"
        self.assertEqual(
            classify(event), "CLAIMED_AUTHORIZATION_UNVERIFIED"
        )
        self.assertFalse(eligible(event))

    def test_provenance_fingerprint_tampering_is_unverified(self):
        classify = module["classify_event_provenance"]
        event = self.norm()
        event["event.provenance"]["message_sha256"] = "0" * 64
        self.assertEqual(classify(event), "UNVERIFIED")
        self.assertFalse(eligible(event))

    def test_sigma_gate_rejects_unclassified_record(self):
        self.assertFalse(eligible({**self.norm(), "event.synthetic": False}))


if __name__ == "__main__":
    unittest.main()
