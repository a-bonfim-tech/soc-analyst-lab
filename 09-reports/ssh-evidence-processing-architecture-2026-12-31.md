# SSH evidence processing architecture — synthetic prototype boundary

**Date:** 2026-12-31  
**Status:** Proposed architecture and component contracts; not a production pipeline.  
**Scope:** Documentation-only consolidation of PRs #88, #89 and #90, with the synthetic Zeek metadata exercise in PR #87.  
**Evidence classification:** No physical PCAP, real auth.log/journald record, private Zeek output, credential or personal identifier is included.

## 1. Executive summary

The work is split into distinct components with different responsibilities:

1. **Evidence manifest verifier (PR #90):** checks whether files under a supplied local evidence root match declared SHA-256 digests and sizes, and whether a declared custody sequence is internally hash-linked and chronologically consistent.
2. **SSH event normalizer (PR #89):** a narrow synthetic-only parser for two OpenSSH syslog message patterns. It emits normalized event fields, explicit synthetic provenance, and batch reject/duplicate-candidate summaries.
3. **SSH event normalization contract (PR #88):** defines the intended event schema, parsing rules and acceptance criteria for a future, independently reviewed parser.
4. **Network metadata candidate matcher (PR #87):** evaluates constructed metadata fixtures using Zeek UID, four-tuple and time window. It does not prove a host authentication occurred.

These components are **not yet integrated into one executable pipeline**. The architecture below describes the intended boundaries and safe future sequence; it must not be read as a claim that real evidence has been collected, authenticated, normalized or correlated.

## 2. Component responsibilities and current status

| Component | Responsibility | Current implementation status | Explicit non-claim |
| --- | --- | --- | --- |
| PR #90 — manifest verifier | File hashes, sizes, safe relative paths, timestamp structure and hash-linked custody consistency | Synthetic-only verifier; 24 CI tests pass at head f04fe2f | Does not authenticate collector, source, authorization, signature, trusted time or actual custody actions |
| PR #89 — normalizer | Parse narrow SSH auth syslog examples into a normalized event | Synthetic-only parser; 41 CI tests pass at head 96e2459 | Not a general syslog parser; no real auth.log/journald ingestion or verified source provenance |
| PR #88 — event contract | Define normalized fields and parsing/validation requirements | Documentation proposal | Not an implemented parser or production schema registry |
| PR #87 — network matcher | Classify synthetic metadata matches as CANDIDATE / REVIEW / REJECT | Synthetic fixture matcher; 30 CI tests passed at head f291123 | No independent host authentication record; no actual host↔network evidentiary join |
| Zeek/TShark exercise | Inspect one synthetic banner-only SSH PCAP and compare connection metadata | Actual tools executed on synthetic capture; Zeek emitted conn.log and ssh.log | No SSH authentication was observed; auth_success was unset |

The test counts above refer to the recorded heads and must be rechecked if any branch changes.

## 3. Intended processing flow

The future flow is deliberately staged. Authorization and acquisition precede parsing; the manifest is not a substitute for either.

    Independent authorization
              |
              v
    Controlled evidence acquisition
              |
              v
    Original bytes + evidence manifest
              |
              v
    Integrity and custody consistency checks
              |
              v
    Read-only parsing / normalization
              |
        +-----+------+
        |            |
        v            v
    Host auth      Network PCAP
    event          Zeek / TShark
        |            |
        v            v
    Normalized     Network metadata
    host event     and Zeek UID
        |            |
        +-----+------+
              |
              v
    Conservative candidate assessment
              |
              v
    Analyst review and documented conclusion

No stage may silently upgrade a declaration into verified provenance. The current repository contains isolated synthetic components, not this end-to-end implementation.

## 4. Data contracts

### 4.1 Evidence manifest

The manifest describes evidence items and custody declarations. Each evidence item has a unique ID, relative path, byte size, SHA-256 digest and collection timestamp. Custody events have sequence numbers, actor/action declarations, timestamps and a hash link to the previous event.

The verifier's PASS means only:
- the referenced local file exists under the supplied evidence root;
- the file size and SHA-256 match the manifest;
- the custody event list is structurally valid, internally hash-linked and within the declared collection/acquisition time bounds.

The verifier intentionally returns:
- collector identity: DECLARED_NOT_INDEPENDENTLY_VERIFIED;
- source authenticity: NOT_VERIFIED;
- digital signature: NOT_PRESENT;
- chain-of-custody authenticity: NOT_INDEPENDENTLY_VERIFIED.

A self-authored hash chain is tamper-evident only relative to the presented manifest; it is not an independently trusted chain of custody.

### 4.2 Normalized SSH host event

The proposed event schema in PR #88 includes:
- event.time, event.original_time and event.timezone_basis;
- event.action and event.outcome;
- process_name and message;
- source.ip and nullable source.port;
- nullable destination.ip, destination.port and host.id;
- event.source, event.parser_version and event.synthetic;
- provenance classification and parser-generated fingerprint in the PR #89 prototype.

PR #89 currently supports only narrow synthetic, single-line OpenSSH messages:
- Failed password;
- Accepted publickey.

It requires an explicit year and UTC offset. It preserves a missing remote source port as null, validates IPv4/IPv6 address syntax through the standard library, rejects unsupported formats, and quarantines backwards timestamps in batch mode. Exact repeated lines are duplicate candidates, not automatically deleted records.

The parser's synthetic fingerprint is not a digital signature, source authentication or proof that a record came from a host.

### 4.3 Network metadata

The synthetic Zeek exercise produced one conn.log record and one ssh.log record sharing a Zeek UID and a four-tuple. That UID joins the two Zeek records; it is not present in ordinary host syslog by default.

The PCAP contained SSH identification banners, not an authentication exchange. Zeek reported auth_success as unset. The separate synthetic host event used by candidate-matching tests was fabricated and is not contemporaneous with that PCAP.

## 5. Candidate assessment policy

The PR #87 prototype uses three outcomes:

| Outcome | Meaning | Permitted interpretation |
| --- | --- | --- |
| CANDIDATE | Constructed metadata tuple and time fields align | A field-level candidate only; not a confirmed join or login |
| REVIEW | Incomplete fields, hypothetical NAT mapping or tolerated clock skew | Requires independent context and analyst review |
| REJECT | Conflicting identifiers, invalid fields or incompatible time | Fails the prototype's stated matching criteria |

A candidate assessment must never be treated as an authentication outcome. A TCP handshake, Zeek conn_state SF, SSH banner or unset auth_success field does not prove a failed or successful login.

For real correlation, independently sourced host identity, timestamp provenance, clock synchronization, NAT translation records, listener port and source/destination fields would need to be evaluated. Missing or contradictory identifiers must not be filled by assumption.

## 6. Trust boundaries and controls

| Boundary | Required control | Current state |
| --- | --- | --- |
| Authorization → acquisition | Independently verifiable written authorization and defined scope | Not implemented |
| Collector → manifest | Authenticated collector identity and signed acquisition record | Not implemented |
| File → manifest verifier | Read-only evidence root, size/hash verification and safe path handling | Synthetic verifier only |
| Manifest → custody | Trusted timestamping, protected append-only storage and independent signatures | Not implemented |
| Raw host log → normalizer | Provenance-aware source adapter and approved collection | Synthetic fixtures only |
| Raw PCAP → Zeek | Authorized offline acquisition and reproducible tool/version record | Synthetic PCAP exercise only |
| Host event → network flow | Independently supported join keys and documented time/NAT semantics | Synthetic candidate matcher only |
| Candidate → conclusion | Human review and explicit uncertainty statement | Not implemented as workflow |

## 7. Recommended integration order

1. Keep PRs #88–#90 separate until their individual checks and human reviews are complete.
2. Freeze the schema version and define a machine-readable JSON Schema for the manifest and normalized event, including unknown/null semantics.
3. Add a synthetic integration fixture where the manifest references a generated synthetic host-event file and a generated synthetic PCAP. The test should verify hashes before parsing, normalize the host fixture, and run metadata matching as a separate step.
4. Ensure the fixture explicitly labels the host event and PCAP as synthetic and does not claim that they are contemporaneous unless the fixture generator deliberately gives them a shared synthetic timeline.
5. Keep real-source ingestion disabled until authorization, collector identity, signed manifests, trusted timestamps, protected storage and independent review exist.
6. Only after independent review, plan a separately authorized and privacy-minimized real-data pilot. Never publish original PCAPs or raw host authentication logs in a public repository.

## 8. Acceptance criteria for a future integrated synthetic test

- A manifest hash/size mismatch stops processing before parsing.
- A custody hash-chain or timestamp inconsistency stops processing.
- A synthetic event is accepted only with the explicit synthetic classification and matching parser-generated fingerprint.
- Missing or invalid event fields are rejected or retained as unknown; no values are invented.
- Duplicate text is flagged for review, not silently removed.
- Ambiguous year rollover and out-of-order events are quarantined.
- Network metadata matching returns CANDIDATE / REVIEW / REJECT without asserting authentication.
- Test output states that source authenticity, authorization and digital signature are not verified.
- No physical PCAP, real auth log, credential or private identifier is used in CI.

## 9. Outstanding gaps

- No general-purpose RFC syslog or journald parser.
- No independent authorization or collector identity verification.
- No digital signature, trusted timestamp or protected append-only custody store.
- No robust deduplication based on authoritative source event IDs.
- No verified timezone/year inference for real yearless syslog.
- No independent host↔network correlation or verified NAT mapping.
- No production ingest pipeline, access control, retention policy or analyst case-management integration.

## 10. Issue and review status

Issue #83 remains open because authorized, independent host-authentication and physical network evidence triangulation has not been completed.

PRs #88, #89 and #90 remain separate Draft proposals/implementations, unmerged and awaiting later human review. PRs #84–#87 are separate work and are not changed by this architecture document.

**Conclusion:** the repository now has useful synthetic building blocks for normalization, integrity checking and metadata candidate assessment. It does not yet have a trusted evidence acquisition or production correlation pipeline, and no real SSH authentication event has been established by these experiments.
