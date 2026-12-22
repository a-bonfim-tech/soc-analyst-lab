# SOC Analyst Lab

<p align="center"><img src="assets/soc-analyst-lab-banner.png" alt="SOC Analyst Lab — practical security investigations" width="100%"></p>

Hands-on **SOC investigation portfolio** showing how I move from an alert or security signal to evidence correlation, timeline reconstruction, severity assessment, disposition and escalation.

**[7 documented SOC investigations](03-investigations/README.md) · 3 Tier 2 escalation decisions ([001](03-investigations/SOC-2026-001/escalation.md), [004](03-investigations/SOC-2026-004/escalation.md), [007](03-investigations/SOC-2026-007/escalation.md)) · [9 evidence/telemetry categories](10-evidence/README.md#evidence-and-telemetry-categories) · Microsoft Defender + Sentinel runtime**

**ALERT → INVESTIGATE → CORRELATE EVIDENCE → ASSESS SEVERITY → ESCALATE / CLOSE**

## See a complete SOC investigation in 3 minutes

**[SOC-2026-006 — EDR-to-SIEM Incident Lifecycle](03-investigations/SOC-2026-006/investigation.md)**

Defender for Endpoint PowerShell-related alerts → Defender XDR incident → Microsoft Sentinel visibility + KQL → severity reassessment → analyst disposition → resolution.

**Analyst decision:** Microsoft/vendor severity `Medium` → final analyst severity `Informational`; authorized laboratory activity; incident resolved as `False alert` without Tier 2 escalation or containment.

[Investigation](03-investigations/SOC-2026-006/investigation.md) → [Analyst ticket](03-investigations/SOC-2026-006/ticket.md) → [Findings](03-investigations/SOC-2026-006/findings.md) → [KQL runtime evidence](04-detection-rules/kql/SOC-2026-006/README.md) → [Incident report](09-reports/SOC-2026-006/incident-report.md)

**Additional strong case:** [SOC-2026-003 — Windows endpoint investigation](03-investigations/SOC-2026-003/CASE_OVERVIEW.md) — real endpoint-generated Windows Security, Sysmon and PowerShell telemetry; severity reassessed from `Medium` to `Low`; closed as authorized benign laboratory activity.

## Five-minute reviewer path

For a focused Tier 1 assessment, review these artifacts in order:

1. **Investigation lifecycle:** [SOC-2026-006 investigation and analyst ticket](03-investigations/SOC-2026-006/investigation.md) — alert intake, endpoint context, Defender XDR disposition and separate Sentinel evidence.
2. **Escalation judgment:** [SOC-2026-007 phishing investigation](03-investigations/SOC-2026-007/investigation.md) — synthetic email evidence, unresolved user impact and a reasoned Tier 2 handoff.
3. **Network analysis:** [SOC-2026-005 investigation](03-investigations/SOC-2026-005/investigation.md) — controlled PCAP, TShark/Zeek correlation and bounded conclusions.
4. **Operational method:** [Tier 1 runbooks](01-runbooks/README.md) — triage, evidence handling, severity and escalation.
5. **Detection knowledge:** [Detection rule catalog](04-detection-rules/README.md) — Sigma/KQL artifacts and their validation boundaries.

Evidence provenance matters: SOC-2026-003 and SOC-2026-006 include real endpoint/platform-generated evidence from authorized disposable labs; SOC-2026-005 is a controlled network lab; SOC-2026-007 is synthetic. Other cases and individual artifacts have their own stated evidence boundaries. This portfolio does not claim production SOC experience. See [interview defense and provenance](INTERVIEW_DEFENSE.md) and [AI usage and authorship](AI_USAGE.md).

## Three cases to review

<p align="center">
  <a href="assets/soc-2026-006/soc-2026-006-xdr-incident.png"><img src="assets/soc-2026-006/soc-2026-006-xdr-incident.png" alt="Microsoft Defender XDR incident for SOC-2026-006 showing Medium severity, Resolved status, False alert classification and two PowerShell-related alerts" width="49%"></a>
  <a href="assets/soc-2026-006/soc-2026-006-sentinel-query.png"><img src="assets/soc-2026-006/soc-2026-006-sentinel-query.png" alt="Microsoft Sentinel SecurityAlert query result for SOC-2026-006 showing two Defender-generated alert records" width="49%"></a>
</p>

<p align="center"><sub>Left: Microsoft Defender XDR incident generated during the authorized SOC-2026-006 laboratory exercise. Right: Microsoft Sentinel <code>SecurityAlert</code> query result from post-closure SOC-2026-006 evidence validation; two Defender-generated alert records were returned.</sub></p>

| Case | What happened | What I did | Outcome |
|---|---|---|---|
| **[SOC-2026-006 — EDR/XDR + Sentinel](03-investigations/SOC-2026-006/investigation.md)** | Defender for Endpoint generated PowerShell-related alerts correlated into a Defender XDR incident, with separate Sentinel visibility | Reviewed endpoint/process context, used Defender Advanced Hunting and Sentinel KQL, and reassessed severity | Authorized lab activity; final analyst severity Informational; incident resolved without Tier 2 escalation |
| **[SOC-2026-007 — Phishing / email](03-investigations/SOC-2026-007/investigation.md)** | Synthetic finance-themed email showed sender/reply/envelope differences, DMARC failure, no DKIM result and an embedded review URL | Performed header/authentication analysis, controlled enrichment and user-impact assessment | Medium severity; escalated to Tier 2 because user interaction, scope and impact remained unresolved |
| **[SOC-2026-005 — Network traffic](03-investigations/SOC-2026-005/investigation.md)** | Controlled loopback PCAP showed repeated HTTP requests followed by file retrieval | Reconstructed the sequence with TShark and Zeek, analyzed timing, verified file hashes and tested competing hypotheses | Authorized controlled-lab activity; no malicious-incident escalation |

## Demonstrated SOC workflow

- **Triage:** establish alert context, source, asset, account and time window.
- **Investigate:** preserve and correlate endpoint, authentication or network evidence.
- **Reconstruct:** build a bounded timeline and test alternative explanations.
- **Decide:** reassess severity and distinguish observations from hypotheses.
- **Act:** document disposition and escalate when the evidence warrants it.

## Additional technical depth

- **Detection engineering:** Sigma rules, KQL analysis, positive/negative controls and documented semantic limitations.
- **Windows investigation:** Security, Sysmon and PowerShell telemetry across host, process and time context.
- **Network analysis:** PCAP review with TShark and Zeek.
- **Authentication analysis:** failed/successful login correlation and privileged-command review.
- **Automation:** Python timeline normalization and bounded event correlation.
- **Engineering:** unit tests, repository validation and GitHub Actions quality gates.

[SOC-2026-004 — Sigma/KQL detection investigation](03-investigations/SOC-2026-004/investigation.md) · [SOC-2026-002 — identity correlation](03-investigations/SOC-2026-002/investigation.md) · [Detection evidence states](04-detection-rules/kql/README.md) · [Reproduction](REPRODUCE.md)

## Evidence scope

This portfolio contains reproducible training and laboratory investigations grounded in retained artifacts. Conclusions are limited to the evidence documented for each case.

AI assistance was used throughout this repository and every part was reviewed by me; see [AI usage and authorship](AI_USAGE.md).

## Technical resources

[Runbooks](01-runbooks/README.md) · [Investigations](03-investigations/README.md) · [Detection rules](04-detection-rules/README.md) · [Automation](05-automation/build_timeline.py) · [Lab](07-lab/README.md) · [Evidence](10-evidence/README.md) · [Reproduction](REPRODUCE.md) · [Governance](00-governance/README.md)

## License

- **Code** — scripts, automation, tests, workflows and Sigma/KQL detection rules: [MIT](LICENSE).
- **Documentation and evidence** — investigation write-ups, runbooks, reports, evidence packages and images: [CC BY 4.0](LICENSE-docs).

Third-party names, trademarks, screenshots of third-party product interfaces and summarized training material (for example TryHackMe room notes) remain the property of their respective owners and are not relicensed here.
