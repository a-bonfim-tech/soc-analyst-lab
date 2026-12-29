# SOC investigation query pack

These four KQL files are reusable investigation pivots. They are **query templates**, not evidence of execution or production detection coverage.

| Query | Table | Investigation question | Fields to inspect | Important limits |
|---|---|---|---|---|
| [process-lineage.kql](process-lineage.kql) | `DeviceProcessEvents` | Which process started this process, under which account, and with what command line? | `FileName`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, process IDs, SHA256 | Parent/child relationships can be incomplete when endpoint telemetry is missing or retention has expired. |
| [command-line-review.kql](command-line-review.kql) | `DeviceProcessEvents` | Which command lines deserve closer analyst review? | Account, file, command line, initiating process, integrity level, SHA256 | A suspicious-looking string is not a maliciousness verdict. Validate signer, hash, parent, user intent and change context. |
| [network-connections.kql](network-connections.kql) | `DeviceNetworkEvents` | Which remote endpoints were contacted, and which process initiated the connection? | Remote/local IP and port, URL, protocol, action, initiating process and account | DNS, proxy, NAT and sensor visibility can affect attribution. Validate the table schema and telemetry source. |
| [windows-logons.kql](windows-logons.kql) | `SecurityEvent` | Which successful (4624) and failed (4625) logons were recorded? | Account, domain, logon type, source IP, workstation and process | Requires Windows Security event collection into Sentinel's `SecurityEvent` table. Logon type and source context matter; do not infer compromise from failures alone. |

## Before execution

1. Replace the device/host placeholder with an authorized asset identifier.
2. Set a time window appropriate to the alert and the available retention.
3. Confirm the table and projected columns exist in the target workspace.
4. Execute in an authorized Sentinel or Defender environment with the correct table names and permissions.
5. Preserve the exact query, execution time, workspace/table schema, row count, result export and interpretation if claiming runtime validation.

## Interpretation guide

- **Process lineage:** start with the suspicious process, then inspect its initiating process and command line. Follow the chain both upward and downward where telemetry allows.
- **Command line:** assess encoded or obfuscated arguments, script hosts, unusual paths, user context and parent process. Treat indicators as leads, not proof.
- **Network connections:** correlate destination, port, URL and initiating process with the incident timeline, asset role and expected business traffic.
- **Logons:** compare success/failure sequences, account privilege, logon type, source address and baseline. Consider VPN, jump hosts, service accounts and scheduled administration.

## Validation state

**KQL_WRITTEN — not runtime-validated.** No live workspace execution or retained result is claimed for these four templates. The existing SOC-2026-006 and SOC-2026-004 evidence packages have their own distinct execution states and must not be conflated with this query pack.


## Deterministic ADX validation - GAP-003

On 2026-12-29, all four investigation query templates
were exercised using deterministic synthetic datasets
in Azure Data Explorer.

All nine expected result records were confirmed.
Eight original KQL and CSV artifacts are retained
with SHA-256 integrity verification.

See the evidence and reproduction instructions:

[GAP-003 validation evidence](../../../10-evidence/SOC-2026-006/kql-investigation-validation/README.md).

This validation does not establish new native Sentinel
or Defender XDR runtime execution, production schema
compatibility or production detection efficacy.
