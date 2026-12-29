#!/usr/bin/env python3
"""Validate retained synthetic ADX investigation evidence."""

import csv
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = (
    ROOT / "10-evidence/SOC-2026-006"
    / "kql-investigation-validation"
)

EXPECTED = {
    "process-lineage": [
        ["Timestamp", "DeviceName", "AccountName",
         "FileName", "ProcessCommandLine", "ProcessId",
         "InitiatingProcessFileName",
         "InitiatingProcessCommandLine",
         "InitiatingProcessId", "SHA256"],
        ["29/12/2026, 11:00:00", "SOC-LAB-01",
         "labuser", "powershell.exe",
         "powershell.exe -EncodedCommand LAB_MARKER",
         "4.200", "winword.exe", "winword.exe",
         "3.100", ""],
        ["29/12/2026, 10:00:00", "SOC-LAB-01",
         "admin", "powershell.exe",
         "powershell.exe Get-Date", "4.300",
         "explorer.exe", "explorer.exe", "3.200", ""],
    ],
    "command-line-review": [
        ["Timestamp", "AccountName", "FileName",
         "ProcessCommandLine", "InitiatingProcessFileName",
         "InitiatingProcessCommandLine",
         "ProcessIntegrityLevel", "SHA256"],
        ["29/12/2026, 11:00:00", "labuser",
         "powershell.exe",
         "powershell.exe -EncodedCommand LAB_MARKER",
         "winword.exe", "winword.exe", "Medium", ""],
        ["29/12/2026, 10:00:00", "admin",
         "powershell.exe", "powershell.exe Get-Date",
         "explorer.exe", "explorer.exe", "High", ""],
    ],
    "network-connections": [
        ["Timestamp", "DeviceName",
         "InitiatingProcessAccountName",
         "InitiatingProcessFileName",
         "InitiatingProcessCommandLine", "RemoteIP",
         "RemotePort", "RemoteUrl", "LocalIP",
         "LocalPort", "Protocol", "ActionType"],
        ["29/12/2026, 11:00:00", "SOC-LAB-01",
         "labuser", "powershell.exe", "powershell.exe",
         "203.0.113.25", "443", "", "10.0.0.5",
         "51.000", "Tcp", "ConnectionSuccess"],
        ["29/12/2026, 10:00:00", "SOC-LAB-01",
         "admin", "msedge.exe", "msedge.exe",
         "198.51.100.10", "443", "example.com",
         "10.0.0.5", "51.001", "Tcp",
         "ConnectionSuccess"],
    ],
    "windows-logons": [
        ["TimeGenerated", "Computer", "EventID",
         "Activity", "TargetAccount", "TargetDomainName",
         "LogonType", "IpAddress", "WorkstationName",
         "ProcessName"],
        ["29/12/2026, 11:30:00", "SOC-LAB-01",
         "4.624", "Successful logon", "labuser",
         "LAB", "10", "192.0.2.45", "LAB-PC",
         "lsass.exe"],
        ["29/12/2026, 11:00:00", "SOC-LAB-01",
         "4.625", "Failed logon", "labuser",
         "LAB", "10", "192.0.2.45", "LAB-PC",
         "lsass.exe"],
        ["29/12/2026, 10:00:00", "SOC-LAB-01",
         "4.624", "Successful logon", "admin",
         "LAB", "2", "10.0.0.20", "LAB-PC",
         "lsass.exe"],
    ],
}

HASHES = {
    "process-lineage.kql":
        "0a3cd7045d43975a74d0d20218ea0a400fd5a37c49c71c8d5bb4a57fd03e0723",
    "process-lineage.csv":
        "3a53dc2eac1beae28b2218069147cac454826011e6e9f3be7939a7bfe7f331c7",
    "command-line-review.kql":
        "511559b0272389dc25bdfefa4b36f757bdd89ebf61b72504fd4f93163ecde833",
    "command-line-review.csv":
        "908193ce72538fa04d6c5a6bd1b903bffa85ede3338dfb8de01fb2cf2aeade1d",
    "network-connections.kql":
        "1b3cf863b52331ae1122c5016ec76fabe2640f620afab8c26fb34afc086de466",
    "network-connections.csv":
        "6b8941130e441654208fcc545c3e2e7b64342bde1758b6aa208f1b37513b7b03",
    "windows-logons.kql":
        "f3dbbb2bb94bb3b62c5a0c147eca2c97068a88fd27956d3c1524ade75a952b71",
    "windows-logons.csv":
        "1374f7c4e2aa3aa301d250f634066ad0414359851642c85522a9e8e034431d6c",
}


def require(condition, message):
    if not condition:
        raise SystemExit(f"FAIL: {message}")


def main():
    print("=== EVIDENCE INTEGRITY ===")

    for name, expected in HASHES.items():
        path = EVIDENCE / f"gap003-{name}"
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        require(actual == expected, f"Hash mismatch: {name}")
        print(f"PASS: {name}")

    print("\n=== CSV CONTENT VALIDATION ===")

    total = 0

    for name, expected in EXPECTED.items():
        path = EVIDENCE / f"gap003-{name}.csv"

        with path.open(encoding="utf-8-sig", newline="") as handle:
            actual = list(csv.reader(handle, delimiter=","))

        require(actual == expected, f"CSV mismatch: {name}")

        records = len(actual) - 1
        total += records

        print(
            f"PASS: {name}: "
            f"{records} records, {len(actual[0])} columns"
        )

    require(total == 9, "Unexpected total record count")

    print("\nPASS: 8/8 artifact hashes")
    print("PASS: 4/4 CSV datasets")
    print("PASS: 9/9 expected records")
    print("NOTE: retained evidence validation only")
    print("NOTE: no new KQL engine execution performed")
    print("NOTE: Sentinel runtime not revalidated")


if __name__ == "__main__":
    main()
