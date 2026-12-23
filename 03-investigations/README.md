# Investigations

Seven documented SOC laboratory investigations. Severity and disposition below are scoped to each exercise; no production incident handling is claimed.

| Case | Evidence provenance | Analyst severity / priority | Disposition |
| --- | --- | --- | --- |
| [001 — SSH authentication](SOC-2026-001/investigation.md) | Sanitized lab log excerpt; acquisition metadata absent | Medium (historical scenario) → High (retrospective lab review) | Tier 2 review recommended; authorization unknown |
| [002 — Cloud identity](SOC-2026-002/investigation.md) | Synthetic fixture; retained Azure Data Explorer KQL execution | Medium recommended; initial severity unknown | Escalation recommended; no actual handoff |
| [003 — Windows endpoint](SOC-2026-003/investigation.md) | Real authorized endpoint telemetry; sanitized derived evidence | Medium → Low | Closed as authorized lab activity |
| [004 — Windows detection](SOC-2026-004/investigation.md) | Synthetic fixtures; bounded detection validation | Medium → High | Tier 2 decision in lab scenario |
| [005 — Network traffic](SOC-2026-005/investigation.md) | Real controlled loopback PCAP; TShark and Zeek | Medium → Informational | Expected authorized activity |
| [006 — EDR/XDR and Sentinel](SOC-2026-006/investigation.md) | Genuine authorized lab platform telemetry; selected public evidence | Medium → Informational | Resolved in Defender XDR; no Tier 2 escalation |
| [007 — Phishing](SOC-2026-007/investigation.md) | Synthetic email and derived artifacts | Medium → Medium | Tier 2 decision in lab scenario |

## Reviewer path

- [006 — analyst ticket](SOC-2026-006/ticket.md) and [incident report](../09-reports/SOC-2026-006/incident-report.md)
- [007 — phishing handover](SOC-2026-007/escalation.md)
- [003 — endpoint case overview](SOC-2026-003/CASE_OVERVIEW.md)
- [004 — detection findings](SOC-2026-004/findings.md)
- [005 — network findings](SOC-2026-005/findings.md) and [retained evidence](../10-evidence/SOC-2026-005/network-traffic/README.md)
- [002 — retrospective handover recommendation](SOC-2026-002/handover-recommendation.md)
- [001 — retained evidence review](SOC-2026-001/evidence-review.md) (read before the historical scenario)

See the [evidence catalog](../10-evidence/README.md) and [severity model](../01-runbooks/evidence-and-severity.md). A recommendation or simulated decision is not evidence that a real Tier 2 team received a case.
