"""Conservative, synthetic-only Zeek/host metadata candidate assessment.

This is a triage demonstration, not authentication verification or attribution.
"""
import math
from ipaddress import ip_address

FIELDS = ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p")
MISSING = {"", "-", "(empty)", None}
CANDIDATE = "CANDIDATE"
REVIEW = "REVIEW"
REJECT = "REJECT"


def _valid(value):
    return value is not None and value not in ("", "-", "(empty)")


def _tuple_from_zeek(record):
    values = tuple(record.get(field) for field in FIELDS)
    if not all(_valid(v) for v in values):
        return None
    try:
        return (
            str(ip_address(values[0])), int(values[1]),
            str(ip_address(values[2])), int(values[3]),
        )
    except (ValueError, TypeError):
        return None


def _tuple_from_event(event):
    fields = ("source_ip", "source_port", "destination_ip", "destination_port")
    values = tuple(event.get(k) for k in fields)
    if not all(_valid(v) for v in values):
        return None
    try:
        return (
            str(ip_address(values[0])), int(values[1]),
            str(ip_address(values[2])), int(values[3]),
        )
    except (ValueError, TypeError):
        return None


def assess(conn, ssh, event, capture_start, capture_end,
           tolerance=0.0, nat_mapping=None):
    """Return one of CANDIDATE/REVIEW/REJECT for synthetic metadata.

    Exact match requires a shared Zeek UID, a four-tuple, sshd event label
    and a timestamp inside the independently supplied packet observation
    window. REVIEW never establishes that an authentication occurred.
    """
    if not conn.get("uid") or conn["uid"] in MISSING:
        return REJECT
    if conn["uid"] != ssh.get("uid"):
        return REJECT
    zeek_tuple = _tuple_from_zeek(conn)
    if zeek_tuple is None or zeek_tuple != _tuple_from_zeek(ssh):
        return REJECT
    if event.get("process_name") != "sshd":
        return REJECT
    try:
        timestamp = event.get("timestamp")
        if timestamp is None or isinstance(timestamp, bool):
            return REJECT
        timestamp = float(timestamp)
        start, end = float(capture_start), float(capture_end)
        tol = float(tolerance)
        if not all(map(math.isfinite, (timestamp, start, end, tol))):
            return REJECT
        if start > end or tol < 0:
            return REJECT
    except (TypeError, ValueError, OverflowError):
        return REJECT

    if not start - tol <= timestamp <= end + tol:
        return REJECT

    event_tuple = _tuple_from_event(event)
    if event_tuple == zeek_tuple:
        return CANDIDATE if start <= timestamp <= end else REVIEW

    # A NAT mapping must be supplied explicitly; this does not verify its
    # authority or provenance and cannot produce a positive candidate.
    if nat_mapping is not None and event_tuple is not None:
        if nat_mapping.get(event_tuple) == zeek_tuple:
            return REVIEW

    if event_tuple is None:
        # Missing fields are ambiguous only when all known identifiers agree.
        # A conflicting known value should never be obscured by a missing one.
        comparisons = (
            ("source_ip", zeek_tuple[0]),
            ("source_port", zeek_tuple[1]),
            ("destination_ip", zeek_tuple[2]),
            ("destination_port", zeek_tuple[3]),
        )
        for field, expected in comparisons:
            raw = event.get(field)
            if raw is None or raw in ("", "-", "(empty)"):
                continue
            try:
                actual = str(ip_address(raw)) if field.endswith("_ip") else int(raw)
            except (TypeError, ValueError):
                return REJECT
            if actual != expected:
                return REJECT
        return REVIEW
    return REJECT
