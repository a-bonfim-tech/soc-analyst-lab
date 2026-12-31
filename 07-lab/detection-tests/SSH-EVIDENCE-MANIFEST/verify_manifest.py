"""Synthetic evidence-manifest integrity verifier.

Verifies declared file hashes, sizes and a hash-linked custody sequence.
It does NOT authenticate a collector, authorization, source or signature.
"""
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path, PurePosixPath
import json
import re

HEX64 = re.compile(r"^[0-9a-f]{64}$")
GENESIS = None


class ManifestError(ValueError):
    """Manifest or referenced evidence failed structural/integrity checks."""


def canonical_json(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def entry_digest(entry):
    payload = {key: value for key, value in entry.items() if key != "entry_hash"}
    return sha256(canonical_json(payload)).hexdigest()


def parse_timestamp(value):
    if not isinstance(value, str) or not value:
        raise ManifestError("timestamp must be an RFC3339 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ManifestError("invalid RFC3339 timestamp") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ManifestError("timestamp must include timezone offset")
    return parsed.astimezone(timezone.utc)


def _safe_evidence_path(root, relative):
    if not isinstance(relative, str) or not relative:
        raise ManifestError("evidence path must be a non-empty relative path")
    pure = PurePosixPath(relative)
    if pure.is_absolute() or ".." in pure.parts or "\\" in relative:
        raise ManifestError("unsafe evidence path")
    base = Path(root).resolve(strict=True)
    target = base.joinpath(*pure.parts)
    cursor = base
    for part in pure.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ManifestError("symlink evidence path is not permitted")
    resolved = target.resolve(strict=True)
    if not resolved.is_relative_to(base) or not resolved.is_file():
        raise ManifestError("evidence path escapes root or is not a file")
    return resolved


def verify_manifest(manifest, evidence_root):
    """Verify synthetic manifest structure, evidence hashes and custody links."""
    if not isinstance(manifest, dict):
        raise ManifestError("manifest must be a JSON object")
    if manifest.get("schema_version") != "1.0":
        raise ManifestError("unsupported schema_version")

    evidence_class = manifest.get("evidence_class")
    if evidence_class not in ("synthetic", "claimed_real"):
        raise ManifestError("unsupported evidence_class")

    collector = manifest.get("collector")
    if not isinstance(collector, dict) or not all(
        isinstance(collector.get(key), str) and collector[key].strip()
        for key in ("id", "identity_type", "identity_verification")
    ):
        raise ManifestError("collector declaration incomplete")
    if collector["identity_verification"] != "not_independently_verified":
        raise ManifestError("collector identity cannot be self-certified")

    authorization = manifest.get("authorization")
    if not isinstance(authorization, dict):
        raise ManifestError("authorization declaration missing")
    expected_auth = (
        "not_applicable_synthetic"
        if evidence_class == "synthetic"
        else "declared_not_independently_verified"
    )
    if authorization.get("status") != expected_auth:
        raise ManifestError("authorization status must remain explicitly unverified")
    if not isinstance(authorization.get("reference"), str):
        raise ManifestError("authorization reference must be declared (may be empty)")

    source = manifest.get("source")
    if not isinstance(source, dict) or not all(
        isinstance(source.get(key), str) and source[key].strip()
        for key in ("source_type", "source_identifier", "collection_method")
    ):
        raise ManifestError("source declaration incomplete")

    acquired = parse_timestamp(manifest.get("acquired_at"))
    entries = manifest.get("evidence")
    if not isinstance(entries, list) or not entries:
        raise ManifestError("at least one evidence item is required")

    seen_ids = set()
    collected_times = {}
    verified_files = []
    for item in entries:
        if not isinstance(item, dict):
            raise ManifestError("evidence item must be an object")
        evidence_id = item.get("evidence_id")
        if not isinstance(evidence_id, str) or not evidence_id or evidence_id in seen_ids:
            raise ManifestError("evidence_id missing or duplicated")
        seen_ids.add(evidence_id)
        if not isinstance(item.get("sha256"), str) or not HEX64.fullmatch(item["sha256"]):
            raise ManifestError("invalid evidence SHA-256")
        size = item.get("size_bytes")
        if type(size) is not int or size < 0:
            raise ManifestError("invalid evidence size")
        collected = parse_timestamp(item.get("collected_at"))
        if collected > acquired:
            raise ManifestError("evidence collected after manifest acquisition time")
        collected_times[evidence_id] = collected
        path = _safe_evidence_path(evidence_root, item.get("path"))
        content = path.read_bytes()
        actual_hash = sha256(content).hexdigest()
        if len(content) != size:
            raise ManifestError("evidence size mismatch")
        if actual_hash != item["sha256"]:
            raise ManifestError("evidence SHA-256 mismatch")
        verified_files.append(evidence_id)

    custody = manifest.get("custody")
    if not isinstance(custody, list) or not custody:
        raise ManifestError("custody sequence missing")
    previous_hash = GENESIS
    previous_time = None
    for expected_sequence, event in enumerate(custody, start=1):
        if not isinstance(event, dict):
            raise ManifestError("custody event must be an object")
        if event.get("sequence") != expected_sequence:
            raise ManifestError("custody sequence gap or reordering")
        if event.get("evidence_id") not in seen_ids:
            raise ManifestError("custody references unknown evidence_id")
        if not isinstance(event.get("actor_id"), str) or not event["actor_id"].strip():
            raise ManifestError("custody actor_id missing")
        if not isinstance(event.get("action"), str) or not event["action"].strip():
            raise ManifestError("custody action missing")
        if not isinstance(event.get("details"), dict):
            raise ManifestError("custody details must be an object")
        event_time = parse_timestamp(event.get("timestamp"))
        evidence_id = event["evidence_id"]
        if event_time < collected_times[evidence_id]:
            raise ManifestError("custody event precedes evidence collection")
        if event_time > acquired:
            raise ManifestError("custody event occurs after manifest acquisition time")
        if previous_time is not None and event_time < previous_time:
            raise ManifestError("custody timestamps are not monotonic")
        if event.get("previous_entry_hash") != previous_hash:
            raise ManifestError("custody previous hash mismatch")
        digest = event.get("entry_hash")
        if not isinstance(digest, str) or not HEX64.fullmatch(digest):
            raise ManifestError("invalid custody entry hash")
        if entry_digest(event) != digest:
            raise ManifestError("custody entry hash mismatch")
        previous_hash = digest
        previous_time = event_time

    return {
        "integrity": "PASS",
        "evidence_files_verified": len(verified_files),
        "custody_events_verified": len(custody),
        "evidence_class": evidence_class,
        "collector_identity": "DECLARED_NOT_INDEPENDENTLY_VERIFIED",
        "authorization": (
            "NOT_APPLICABLE_SYNTHETIC"
            if evidence_class == "synthetic"
            else "DECLARED_NOT_INDEPENDENTLY_VERIFIED"
        ),
        "source_authenticity": "NOT_VERIFIED",
        "digital_signature": "NOT_PRESENT",
        "chain_of_custody_authenticity": "NOT_INDEPENDENTLY_VERIFIED",
    }
