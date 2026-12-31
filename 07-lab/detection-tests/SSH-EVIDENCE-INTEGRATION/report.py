"""Privacy-minimized synthetic SSH investigation report builder.

This report summarizes test outcomes only. It never asserts authentication,
source authenticity, authorization or real-world attribution.
"""
import json
import re
from datetime import datetime, timezone

REPORT_VERSION = "1.0"
ALLOWED_ASSESSMENTS = {"CANDIDATE", "REVIEW", "REJECT"}
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class ReportError(ValueError):
    """The synthetic report input violates the report contract."""


def _utc_timestamp(value):
    if not isinstance(value, str):
        raise ReportError("created_at must be an RFC3339 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ReportError("created_at is invalid") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ReportError("created_at must include timezone offset")
    return parsed.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')


def build_report(pipeline_result, *, report_id, created_at, evidence_refs):
    """Build a deterministic, synthetic-only, privacy-minimized report."""
    if not isinstance(pipeline_result, dict):
        raise ReportError("pipeline_result must be an object")
    if pipeline_result.get("manifest_integrity") != "PASS":
        raise ReportError("manifest integrity must pass before reporting")
    if pipeline_result.get("source_authenticity") != "NOT_VERIFIED":
        raise ReportError("source authenticity must remain NOT_VERIFIED")
    if pipeline_result.get("event_provenance") != "SYNTHETIC_ONLY":
        raise ReportError("only synthetic fixtures are accepted")
    assessment = pipeline_result.get("network_assessment")
    if assessment not in ALLOWED_ASSESSMENTS:
        raise ReportError("unknown network assessment")
    if pipeline_result.get("authentication_proven") is not False:
        raise ReportError("authentication must never be reported as proven")
    if not isinstance(report_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", report_id):
        raise ReportError("invalid report_id")
    created = _utc_timestamp(created_at)
    if not isinstance(evidence_refs, list) or not evidence_refs:
        raise ReportError("evidence_refs must be a non-empty list")

    refs = []
    seen = set()
    for item in evidence_refs:
        if not isinstance(item, dict):
            raise ReportError("evidence reference must be an object")
        evidence_id = item.get("evidence_id")
        digest = item.get("sha256")
        if not isinstance(evidence_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", evidence_id):
            raise ReportError("invalid evidence reference ID")
        if evidence_id in seen:
            raise ReportError("duplicate evidence reference ID")
        if not isinstance(digest, str) or not HEX64.fullmatch(digest):
            raise ReportError("invalid evidence reference SHA-256")
        seen.add(evidence_id)
        refs.append({"evidence_id": evidence_id, "sha256": digest})

    missing = [
        "independently verified collector identity",
        "independently verified collection authorization",
        "trusted timestamp or digital signature",
        "real host authentication record",
        "verified host-to-network join keys",
    ]
    limitations = [
        "All inputs are generated synthetic fixtures.",
        "Manifest PASS confirms declared byte/hash and internal custody consistency only.",
        "Network assessment is metadata triage, not proof of an SSH authentication.",
        "Zeek auth_success is unset in the synthetic fixture.",
        "No source authenticity, authorization, signature or real custody action is independently verified.",
        "No raw authentication message, username, credential or private host identifier is included.",
    ]
    return {
        "report_version": REPORT_VERSION,
        "report_id": report_id,
        "created_at": created,
        "classification": "SYNTHETIC_ONLY",
        "evidence_references": refs,
        "stages": {
            "manifest_integrity": "PASS",
            "source_authenticity": "NOT_VERIFIED",
            "event_provenance": "SYNTHETIC_ONLY",
            "network_assessment": assessment,
            "authentication_proven": False,
        },
        "missing_evidence": missing,
        "limitations": limitations,
        "conclusion": (
            "Synthetic processing completed. No real SSH authentication, "
            "incident, source authenticity or evidentiary attribution is established."
        ),
    }


def serialize_report(report):
    """Return canonical JSON with no non-finite numeric values."""
    try:
        return json.dumps(
            report, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ) + "\n"
    except (TypeError, ValueError) as error:
        raise ReportError("report is not JSON serializable") from error
