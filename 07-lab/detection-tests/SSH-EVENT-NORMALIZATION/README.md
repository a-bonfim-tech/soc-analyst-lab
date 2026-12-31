# Synthetic SSH host authentication normalizer — executable prototype

This is a **strict, synthetic-only** proof of concept for the [proposed event normalization contract in PR #88](https://github.com/a-bonfim-tech/soc-analyst-lab/pull/88) and [Issue #83](https://github.com/a-bonfim-tech/soc-analyst-lab/issues/83). It is **not** a production syslog parser and does not ingest physical MacBook/Kali logs or PCAPs.

## Supported scope

- One synthetic, single-line, yearless syslog event from a narrowly matched `sshd[pid]` envelope.
- Two exact synthetic message patterns: `Failed password for [invalid user] ... from IP port N ssh2` and `Accepted publickey for ... from IP port N ssh2`.
- Explicit `year` and `utc_offset_minutes`; reject unsupported time envelopes rather than inferring a year from the current date. Convert to UTC.
- Validate a literal client IP and remote TCP port in 1–65535; reject malformed dates, timestamps, ports, IPs, processes and unrelated messages.
- Produce normalized fields such as `event.time`, `event.original_time`, `event.outcome`, `event.action`, `process_name`, `message`, `source.ip`, `source.port` and `event.synthetic=true`. The unobserved destination and host ID remain `null`.
- `event.provenance` explicitly classifies generated fixtures and includes a SHA-256 fingerprint over the synthetic message fields. `classify_event_provenance` returns `SYNTHETIC_ONLY`, `UNVERIFIED` or `CLAIMED_AUTHORIZATION_UNVERIFIED`; a claimed authorized source is never treated as independently verified.
- `eligible_for_failed_password_sigma` requires a consistent synthetic provenance marker and message fingerprint; it does not change the existing Sigma YAML or prove any authentication.

## Verify

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover \
  -s 07-lab/detection-tests/SSH-EVENT-NORMALIZATION \
  -p 'test_*.py' -v
```

The 41 stdlib-only regression cases exercise valid failure/success events, explicit time provenance, UTC conversion, invalid dates/IP/ports, unsupported processes/messages, multiline contamination, and Sigma projection boundaries, including malformed source IPs, source/message discrepancies, source classification, invalid message ports, and normalized source-port/message-port consistency, absent source-port preservation as null, and basic IPv6 address validation, batch reject counts without raw-line retention, and exact-duplicate candidate reporting without automatic deletion, chronological batch validation, and quarantine of ambiguous year-boundary or out-of-order records. The same suite is added to the main repository-validation workflow in this branch.

## Evidence and compatibility limits

The sample failed-password event is timestamped **Dec 31, 2026**, whereas the separate Zeek synthetic capture uses an **artificial November 2023** epoch. They are **not temporally associated** and cannot be correlated as a real or co-observed SSH login.

The proof of concept does **not** read actual `auth.log`/`journald` sources, reconstruct an event from a Zeek UID, infer host IDs or destination addresses, handle full RFC syslog variants, multiline records, replay/deduplication, malicious/untrusted text, or guarantee that a record is authentic. The year and timezone must be supplied by a trusted caller in a real investigation. IPv6 recognition is syntactically narrow, and not a comprehensive coverage claim.

The proposed contract has additional requirements (source provenance assurance, exclusion counts, deduplication policy, cross-year ambiguity decisions, independent mapping of network/host evidence). Those remain **unimplemented** here. Treat any successful test solely as validation of an isolated synthetic example.

This PR must remain separate from #84–#88, and Issue #83 remains open until specifically authorized, independently sourced real evidence can be correlated.

## PR #88 / #89 compatibility review (2026-12-31)

| Contract requirement | Current implementation |
| --- | --- |
| Explicit year and UTC offset | **Implemented**, caller-supplied for the synthetic line only |
| Basic failed-password and accepted-publickey outcomes | **Implemented**, narrow grammar only |
| Source IP and TCP source port | **Implemented**, must be present in the supported source line |
| `source.port=null` when absent from raw record | **Implemented** for the narrow supported message pattern |
| Missing destination/host metadata | **Implemented** as `null`; not inferred |
| Sigma preprocessing gate | **Implemented with additional validation**; checks that the message parses, IPs agree and the event claims a synthetic source. Does **not** make the source trustworthy or change Sigma YAML |
| Unsupported events and exclusion counts | **Implemented for synthetic batches**: rejected line index/reason and aggregate counts; raw rejected line text is not retained |
| Explicit provenance of real sources | **Not implemented**: only `event.source=synthetic` is emitted |
| Year-boundary ambiguity and deduplication policies | **Partial**: caller supplies year; exact duplicate text is flagged as a candidate, never automatically deleted; backwards timestamps are quarantined rather than assigned a new year or reordered; no authoritative event ID or time-window year inference |
| Broad syslog variants, IPv6-specific coverage | **Partial**: basic IPv6 address parsing is tested; broad syslog variants and comprehensive IPv6 coverage are not validated |
| Independent Zeek host/network correlation | **Not implemented**; the unrelated synthetic capture is not contemporaneous |

The compatibility assessment compares the proposed **documentation** in PR #88 with this branch. It does not assert completion of Issue #83 or production safety.


### Provenance gate (synthetic-only)

The prototype labels its own generated fixture as `SYNTHETIC_ONLY` and verifies an internal SHA-256 fingerprint over the parsed result, source IP and exact message. Missing or altered provenance becomes `UNVERIFIED`. A record that merely claims authorized collection becomes `CLAIMED_AUTHORIZATION_UNVERIFIED`; this parser has no access to an authorization registry, signed collection manifest, chain-of-custody record or trusted collector identity, so it cannot independently verify real-source authorization or authenticity. The Sigma demonstration gate accepts only internally consistent synthetic fixtures, never claimed real-source events.
