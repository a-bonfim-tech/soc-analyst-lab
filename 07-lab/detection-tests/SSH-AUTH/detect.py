#!/usr/bin/env python3
"""Experimental detection over synthetic SSH auth logs."""

import argparse
import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

PATTERN = re.compile(
    r"^(?P<date>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) "
    r"\S+ sshd\[\d+\]: Failed password for "
    r".+ from (?P<ip>\S+) port \d+ ssh2$"
)

WINDOW = timedelta(minutes=5)
THRESHOLD = 3


def detect(lines, year=2026):
    """Return sources with at least three failures in five minutes.

    Scope: synthetic, yearless syslog records assigned one explicit year.
    Malformed matching records fail closed. Mixed December/January
    records are rejected because their year cannot be inferred safely.
    """
    failures = defaultdict(list)
    observed_months = set()

    for line in lines:
        match = PATTERN.match(line.strip())

        if not match:
            continue

        source = str(ipaddress.IPv4Address(match.group("ip")))

        timestamp = datetime.strptime(
            f"{year} {match.group('date')}",
            "%Y %b %d %H:%M:%S"
        )

        observed_months.add(timestamp.month)
        failures[source].append(timestamp)

    if 12 in observed_months and 1 in observed_months:
        raise ValueError(
            "Ambiguous yearless December/January records"
        )

    findings = []

    for source, timestamps in failures.items():
        timestamps.sort()

        for index in range(len(timestamps) - THRESHOLD + 1):
            start = timestamps[index]
            end = timestamps[index + THRESHOLD - 1]

            if end - start <= WINDOW:
                findings.append(source)
                break

    return sorted(findings)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("log", type=Path)
    parser.add_argument("--year", type=int, default=2026)
    args = parser.parse_args()

    findings = detect(
        args.log.read_text(encoding="utf-8").splitlines(),
        year=args.year
    )

    if findings:
        for source in findings:
            print(f"DETECTION: repeated SSH failures from {source}")
    else:
        print("NO DETECTION")


if __name__ == "__main__":
    main()
