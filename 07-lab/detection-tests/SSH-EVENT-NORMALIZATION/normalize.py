"""Synthetic-only, narrow OpenSSH syslog normalizer (proof of concept).

No host logs are accessed. Production ingestion and evidentiary claims are out of
scope. Deliberately rejects unsupported messages and missing time provenance.
"""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import hashlib
import re

PARSER_VERSION = "synthetic-ssh-normalizer-v1"

_SYSLOG = re.compile(
    r"^(?P<month>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) "
    r"(?P<clock>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>[A-Za-z0-9][A-Za-z0-9.-]*) "
    r"(?P<process>sshd)\[(?P<pid>\d+)\]: (?P<message>.+)$"
)
_AUTH = re.compile(
    r"^(?P<result>Failed password|Accepted publickey) for "
    r"(?:(?P<invalid>invalid user) )?"
    r"(?P<username>[A-Za-z0-9._-]+) from "
    r"(?P<ip>[0-9A-Fa-f:.]+)(?: port (?P<port>\d+))? ssh2$"
)
_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


class NormalizationError(ValueError):
    """The synthetic record is outside the documented parser contract."""


def normalize_synthetic_syslog(line, *, year, utc_offset_minutes):
    """Return one normalized event from a **synthetic** yearless syslog line.

    The caller must explicitly supply the year and UTC offset. Missing or
    out-of-contract information is rejected; it is never fabricated.
    """
    if not isinstance(line, str) or "\n" in line or "\r" in line:
        raise NormalizationError("one synthetic syslog line is required")
    if type(year) is not int or not 1970 <= year <= 9999:
        raise NormalizationError("explicit integer year required")
    if (type(utc_offset_minutes) is not int
            or not -840 <= utc_offset_minutes <= 840):
        raise NormalizationError("explicit timezone offset in minutes required")

    match = _SYSLOG.fullmatch(line)
    if match is None:
        raise NormalizationError("unsupported syslog envelope or process")

    auth = _AUTH.fullmatch(match["message"])
    if auth is None:
        raise NormalizationError("unsupported SSH authentication message")

    if auth["invalid"] and auth["result"] == "Accepted publickey":
        raise NormalizationError("contradictory successful authentication")

    try:
        month = _MONTHS[match["month"]]
        day = int(match["day"])
        hour, minute, second = map(int, match["clock"].split(":"))
        local_time = datetime(
            year, month, day, hour, minute, second,
            tzinfo=timezone(timedelta(minutes=utc_offset_minutes)),
        )
        remote_ip = str(ip_address(auth["ip"]))
        port = int(auth["port"]) if auth["port"] is not None else None
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("port outside 1..65535")
    except (ValueError, KeyError, OverflowError) as error:
        raise NormalizationError("invalid date, IP address or port") from error

    event_time = local_time.astimezone(timezone.utc).isoformat().replace(
        "+00:00", "Z"
    )
    failed = auth["result"] == "Failed password"

    return {
        "event.time": event_time,
        "event.original_time": (
            f'{match["month"]} {match["day"]} {match["clock"]}'
        ),
        "event.timezone_basis": (
            f"explicit synthetic year {year}; "
            f"UTC offset {utc_offset_minutes:+d} minutes"
        ),
        "event.action": (
            "ssh_password_auth" if failed else "ssh_publickey_auth"
        ),
        "event.outcome": "failure" if failed else "success",
        "process_name": match["process"],
        "message": match["message"],
        "source.ip": remote_ip,
        "source.port": port,
        "destination.ip": None,
        "destination.port": None,
        "host.id": None,
        "event.source": "synthetic",
        "event.provenance": {
            "classification": "synthetic_fixture",
            "source_kind": "generated_test_fixture",
            "message_sha256": hashlib.sha256(
                auth["result"].encode("utf-8")
                + b"|" + auth["ip"].encode("utf-8")
                + b"|" + match["message"].encode("utf-8")
            ).hexdigest(),
            "independently_verified": False,
            "authorization_status": "not_applicable_synthetic",
        },
        "event.parser_version": PARSER_VERSION,
        "event.synthetic": True,
    }


def classify_event_provenance(event):
    """Classify declared provenance; never authenticate an external source."""
    if not isinstance(event, dict):
        return "UNVERIFIED"
    provenance = event.get("event.provenance")
    if not isinstance(provenance, dict):
        return "UNVERIFIED"
    if provenance.get("classification") == "claimed_authorized":
        return "CLAIMED_AUTHORIZATION_UNVERIFIED"
    message = event.get("message")
    if not isinstance(message, str):
        return "UNVERIFIED"
    if not (
        event.get("event.synthetic") is True
        and event.get("event.source") == "synthetic"
        and provenance.get("classification") == "synthetic_fixture"
        and provenance.get("source_kind") == "generated_test_fixture"
        and provenance.get("independently_verified") is False
        and provenance.get("authorization_status") == "not_applicable_synthetic"
    ):
        return "UNVERIFIED"
    parsed = _AUTH.fullmatch(message)
    if parsed is None:
        return "UNVERIFIED"
    expected = hashlib.sha256(
        parsed["result"].encode("utf-8")
        + b"|" + parsed["ip"].encode("utf-8")
        + b"|" + message.encode("utf-8")
    ).hexdigest()
    if provenance.get("message_sha256") != expected:
        return "UNVERIFIED"
    return "SYNTHETIC_ONLY"


def eligible_for_failed_password_sigma(event):
    """Synthetic preprocessing gate, not evidence of record authenticity.

    Check fields against the same narrow message grammar; a caller must still
    supply provenance separately. This does not change the Sigma YAML.
    """
    if not isinstance(event, dict):
        return False
    if classify_event_provenance(event) != "SYNTHETIC_ONLY":
        return False
    if not (
        event.get("event.synthetic") is True
        and event.get("event.source") == "synthetic"
        and event.get("event.outcome") == "failure"
        and event.get("event.action") == "ssh_password_auth"
        and event.get("process_name") == "sshd"
        and isinstance(event.get("message"), str)
        and isinstance(event.get("source.ip"), str)
    ):
        return False

    parsed = _AUTH.fullmatch(event["message"])
    if parsed is None or parsed["result"] != "Failed password":
        return False

    try:
        source_ip = str(ip_address(event["source.ip"]))
        message_ip = str(ip_address(parsed["ip"]))
        port = int(parsed["port"]) if parsed["port"] is not None else None
    except (ValueError, TypeError):
        return False
    return (
        source_ip == message_ip
        and (port is None or 1 <= port <= 65535)
        and event.get("source.port") == port
    )

def normalize_synthetic_batch(lines, *, year, utc_offset_minutes):
    """Normalize synthetic lines and report rejects/duplicate candidates.

    Exact repeated lines are flagged, never silently dropped: without a
    trustworthy source event ID/cursor, identical text is not proof of replay.
    Rejected summaries retain only line index and parser error, not raw text.
    """
    import hashlib
    from collections import Counter

    if isinstance(lines, (str, bytes)):
        raise TypeError("lines must be an iterable of individual records")

    from datetime import datetime

    normalized = []
    rejected = []
    duplicate_candidates = []
    seen = {}
    last_timestamp = None

    for index, line in enumerate(lines):
        try:
            event = normalize_synthetic_syslog(
                line, year=year, utc_offset_minutes=utc_offset_minutes
            )
            event_timestamp = datetime.fromisoformat(
                event["event.time"].replace("Z", "+00:00")
            )
        except NormalizationError as error:
            rejected.append({"index": index, "reason": str(error)})
            continue

        # A backwards timestamp may be an unresolved Dec/Jan year rollover or
        # out-of-order input. Quarantine it; never infer a new year or reorder.
        if last_timestamp is not None and event_timestamp < last_timestamp:
            rejected.append({
                "index": index,
                "reason": (
                    "timestamp regression: ambiguous year boundary "
                    "or out-of-order input"
                ),
            })
            continue

        normalized.append({"index": index, "event": event})
        last_timestamp = event_timestamp

        # This fingerprint identifies exact input repeats for analyst review;
        # it is not a stable event ID and must not drive automatic deletion.
        material = f"{year}|{utc_offset_minutes}|{line}".encode("utf-8")
        fingerprint = hashlib.sha256(material).hexdigest()
        if fingerprint in seen:
            duplicate_candidates.append({
                "first_index": seen[fingerprint],
                "duplicate_index": index,
                "fingerprint": fingerprint,
            })
        else:
            seen[fingerprint] = index

    reasons = Counter(item["reason"] for item in rejected)
    return {
        "normalized": normalized,
        "rejected": rejected,
        "duplicate_candidates": duplicate_candidates,
        "summary": {
            "input_count": len(normalized) + len(rejected),
            "normalized_count": len(normalized),
            "rejected_count": len(rejected),
            "duplicate_candidate_count": len(duplicate_candidates),
            "rejected_by_reason": dict(sorted(reasons.items())),
            "deduplication_applied": False,
            "chronology_policy": (
                "quarantine backwards timestamps; never infer year or reorder"
            ),
        },
    }
