# SSH authentication event normalization contract (synthetic design)

**Date:** 2026-12-31  
**Status:** Proposed schema and acceptance criteria; **no real host logs parsed or validated by this document**.  
**Classification:** Synthetic-only design; no physical MacBook/Kali PCAP, real auth log, hostname, username, credential or private identifier.

## Purpose and evidence separation

Define the minimum normalized record needed to test an SSH authentication detector and, separately, to evaluate whether an **independent host event** might correspond to an observed TCP flow. This is a **data contract**, not an implemented parser or evidence that a login occurred.

Existing work has **different evidence classes**:

1. [PR #84](https://github.com/a-bonfim-tech/soc-analyst-lab/pull/84) uses a narrow synthetic yearless syslog format and an independent Python threshold detector. It assumes an explicitly selected year (default 2026); cross-year ambiguity is rejected for recognized December/January cases.
2. The [Sigma fork](https://github.com/a-bonfim-tech/sigma/tree/491994cca6b8ef5126f54b8ab919c0c08506c6df/rules/linux/builtin/sshd), tested by [PR #86](https://github.com/a-bonfim-tech/soc-analyst-lab/pull/86), expects a normalized `process_name`, `message` and `source.ip` field. The Sigma correlation is **3 failed passwords / 5 minutes / same source IP**, based on that synthetic schema.
3. [PR #87](https://github.com/a-bonfim-tech/soc-analyst-lab/pull/87) tests a synthetic metadata-only `CANDIDATE / REVIEW / REJECT` procedure. Zeek 9.0.2 genuinely produced `conn.log` and `ssh.log` from a **separate synthetic banner-only PCAP**, but no real host authentication event is associated with that capture.
4. [Issue #83](https://github.com/a-bonfim-tech/soc-analyst-lab/issues/83) is still **open**: independent, authorized physical network/host triangulation is not complete.

## Proposed normalized host event

The normalized field schema below is a **proposed output** of a future, independently tested parser. Fields should be considered **unknown/unset rather than inferred** when raw evidence does not contain them.

| Field | Type | Required for event validation? | Source / semantics |
| --- | --- | --- | --- |
| `event.time` | RFC 3339 string with timezone offset | Yes | Host-auth event instant, normalized to UTC after documented timezone/year resolution |
| `event.outcome` | enum: `failure`, `success`, `unknown` | Yes | From explicit authentication result; never infer from a TCP handshake or Zeek `SF` |
| `event.action` | enum: `ssh_password_auth`, `ssh_publickey_auth`, `other` | Yes | Parsed auth mechanism, if explicitly present |
| `process_name` | string | Yes | Validated producing process name; expected `sshd` for current Sigma selector |
| `message` | string | Yes | Original normalized message text (preserve observed wording); sanitized *only* for published synthetic fixtures |
| `source.ip` | IP address string | Yes for current Sigma grouping | Parsed remote client IP; never derive from a hostname-only record without an auditable lookup |
| `source.port` | integer 1–65535 or null | No for Sigma; may be required for strong flow association | Remote TCP source port if present in original record |
| `destination.ip` | IP address string or null | No for Sigma | Explicit destination host IP if available from independent host context; **not** necessarily included in syslog |
| `destination.port` | integer 1–65535 or null | No for Sigma | Host listener port if independently known; do not assume port 22 for nonstandard SSH |
| `host.id` | string or null | For real-world multi-host correlation | Authorized, pseudonymized host identity with documented provenance |
| `event.source` | enum: `auth.log`, `journald`, `synthetic` | Yes | Record source and evidence classification |
| `event.original_time` | string | Yes | Source timestamp exactly as parsed; yearless timestamps must retain original ambiguity |
| `event.timezone_basis` | string | Yes | Explicit year/timezone selection and source of that decision |
| `event.parser_version` | string | Yes | Versioned parser contract or implementation identifier |
| `event.synthetic` | boolean | Yes | Must be `true` for all public example fixtures in this document |

**Compatibility projection for the current Sigma hypothesis:** require `process_name == "sshd"`, `event.action == "ssh_password_auth"`, `event.outcome == "failure"`, nonempty `source.ip`, and the documented failed-password message token. Correlation should not group events with missing or invalid source IPs. The current Sigma YAML's actual base selection checks only `process_name` and `message|contains`; these additional outcome/mechanism conditions are **proposed preprocessing gates, not claims about the existing YAML**.

## Synthetic input and proposed normalized output

This syslog line is **fabricated for documentation**, not obtained from a physical machine:

```text
Dec 31 10:00:00 lab-host sshd[100]: Failed password for invalid user test from 192.0.2.10 port 50001 ssh2
```

With a **declared** synthetic year `2026` and timezone `UTC`, a future parser might emit:

```json
{
  "event.time": "2026-12-31T10:00:00Z",
  "event.original_time": "Dec 31 10:00:00",
  "event.timezone_basis": "synthetic year 2026, UTC (explicit assumption)",
  "event.action": "ssh_password_auth",
  "event.outcome": "failure",
  "process_name": "sshd",
  "message": "Failed password for invalid user test from 192.0.2.10 port 50001 ssh2",
  "source.ip": "192.0.2.10",
  "source.port": 50001,
  "destination.ip": null,
  "destination.port": null,
  "host.id": null,
  "event.source": "synthetic",
  "event.parser_version": "proposed-ssh-contract-v1",
  "event.synthetic": true
}
```

The example is intentionally **not timestamp-aligned** with the separate synthetic PCAP at Unix epoch `1700000000.0` (November 2023). It must **not** be joined to that PCAP or described as a co-observed login.

## Parsing, validation and rejection policy

- **Source authenticity:** accept only authorized input sources with an explicit provenance/classification tag. A published synthetic event must never be labelled `auth.log` or `journald` as if directly observed.
- **Timestamp:** require a documented year and UTC offset before normalizing yearless syslog. Reject invalid dates and ambiguity across the year boundary unless additional trusted context resolves it. Never silently assign the current year in a real investigation.
- **IP address:** parse with a standards-compliant IP address library. Reject malformed addresses; normalize consistently (IPv4/IPv6 support must be explicitly tested separately).
- **Port:** reject noninteger, boolean, zero and values above 65535. If the source record omits the remote port, use `null`—do not invent it.
- **Outcome:** match explicit SSH auth result text. `Accepted publickey` is **not** a failed password, and `ssh.log auth_success=-` means **unset**, not failure.
- **Process:** validate `sshd` from the source record; never treat an arbitrary unrelated process containing a similar string as an SSH failure.
- **Unsupported messages:** mark as unsupported/unknown and exclude from the current failure counter; surface counts of excluded records for review, rather than silently claiming complete coverage.
- **No automatic evidentiary join:** Zeek's UID joins Zeek `conn.log` and `ssh.log`, but a normal host syslog record **does not carry that UID**. Any host↔network association depends on independently sourced IP/port, host identity and timestamp evidence.
- **Clock/NAT/partial fields:** report `REVIEW` or `REJECT`, never `CANDIDATE`, when a match depends on hypothetical NAT mappings, tolerated clock skew or absent fields. A fully empty host connection tuple must be `REJECT`. Port conflicts or other known contradictory identifiers must not be hidden by another missing field.
- **Time-window semantics:** the Zeek `conn.log duration` is not identical to the TShark first-to-last packet observation interval. Name and document the chosen time basis and tolerance.

## Proposed synthetic acceptance tests (not yet implemented here)

| Case | Expected normalizer disposition |
| --- | --- |
| Documented failed-password `sshd` line, valid IP/port/time | Valid normalized failure |
| `Accepted publickey` line | Explicit success, excluded from password-failure count |
| Non-SSH process with `Failed password for` text | Excluded |
| Invalid IP or impossible calendar date | Reject with reason |
| Unresolved yearless Dec/Jan crossing | Reject or quarantine pending trusted context |
| Absent remote source port | `source.port=null`, not fabricated |
| Port 0, port 65536, boolean or malformed port | Reject |
| Nonstandard listener port, absent destination IP | Preserve unknowns; no assumption of port 22 |
| Duplicate input record | Apply documented deduplication policy before counting; do not double-count without a key |
| Missing `source.ip` or timestamp | Exclude from Sigma correlation; report validation failure |
| Unknown auth outcome | Exclude from failed-password count |
| NAT or clock-tolerance match with no independent provenance | Require analyst review; no confirmed join |

## Privacy, deployment and completion gate

This proposal adds **documentation only**; it does not introduce an ingest pipeline, new CI test, Zeek execution, authorized production log processing or detected incident. No user identity, real hostname, MAC address, original PCAP, raw authentication log, credentials or sensitive local evidence should be published. Future implementation must use synthetic test fixtures first, validate the contract through unit tests and CI, and obtain an independent review before any approved real-data exercise.

**Remaining Issue #83 requirements:** independent host-authentication correlation and authorized physical-evidence triangulation are pending. Keep the issue open and PRs #84–#87 unmerged until their separate reviews.
