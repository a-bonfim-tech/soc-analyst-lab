"""Synthetic-only, narrow OpenSSH syslog normalizer (proof of concept).

No host logs are accessed. Production ingestion and evidentiary claims are out of
scope. Deliberately rejects unsupported messages and missing time provenance.
"""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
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
    r"(?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+) ssh2$"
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
        port = int(auth["port"])
        if not 1 <= port <= 65535:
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
        "event.parser_version": PARSER_VERSION,
        "event.synthetic": True,
    }


def eligible_for_failed_password_sigma(event):
    """Preprocessing gate; does not change the existing Sigma YAML."""
    return (
        event.get("event.synthetic") is True
        and event.get("event.outcome") == "failure"
        and event.get("event.action") == "ssh_password_auth"
        and event.get("process_name") == "sshd"
        and "Failed password for " in event.get("message", "")
        and isinstance(event.get("source.ip"), str)
        and bool(event["source.ip"])
    )
