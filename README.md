# SOC Analyst Lab

Hands-on Tier 1 SOC portfolio: alert triage, endpoint and network investigation, evidence correlation, severity assessment, documentation and escalation in controlled laboratories.

**7 documented SOC investigations · 3 Tier 2 escalation decisions ([001](03-investigations/SOC-2026-001/escalation.md), [004](03-investigations/SOC-2026-004/escalation.md), [007](03-investigations/SOC-2026-007/escalation.md)) · 9 evidence/telemetry categories**

**Kurzprofil (DE):** Praktisches SOC-Portfolio mit sieben dokumentierten Laboruntersuchungen, SIEM-/EDR-Analyse, Netzwerkforensik und begründeten Eskalationsentscheidungen. Die Nachweise stammen aus kontrollierten Laboren; produktive SOC-Erfahrung wird nicht behauptet.

## Start here

**[SOC-2026-006 — EDR-to-SIEM lifecycle](03-investigations/SOC-2026-006/investigation.md)**  
Best current SOC operations case: genuine Defender alerts, XDR incident correlation and separate Sentinel KQL evidence. Retrospective review corrected the analyst disposition to **Informational — expected activity**; the original platform label is preserved. [Classification review](03-investigations/SOC-2026-006/classification-review.md).

**[SOC-2026-003 — Windows endpoint investigation](03-investigations/SOC-2026-003/CASE_OVERVIEW.md)**  
Endpoint investigation case: correlated Windows Security 4688, Sysmon and PowerShell 4104 telemetry; reviewed encoded command content; reassessed severity from Medium to Low; documented why the activity was authorized benign lab activity.

**[SOC-2026-007 — phishing investigation](03-investigations/SOC-2026-007/investigation.md)**  
Synthetic phishing evidence; escalated because user interaction, scope and impact remained unresolved.

## Demonstrated capabilities

- **SIEM / EDR:** Microsoft Sentinel, Defender for Endpoint / XDR, KQL and endpoint process telemetry.
- **Triage:** alert validation, severity reassessment, expected-activity classification and Tier 2 escalation.
- **Network:** TShark, Zeek, Suricata, PCAP and HTTP timeline analysis.
- **Detection:** Sigma, KQL, positive/negative controls and documented validation boundaries.
- **Engineering:** Python automation, tests, GitHub Actions and reproducible evidence handling.

## KQL investigation query pack

Four reusable Sentinel investigation queries are provided for process lineage, command-line review, network connections and Windows logons. They are templates, not claims of execution. Replace placeholders and validate table availability and permissions before running.

- [Process lineage](04-detection-rules/kql/investigation-pack/process-lineage.kql)
- [Command-line review](04-detection-rules/kql/investigation-pack/command-line-review.kql)
- [Network connections](04-detection-rules/kql/investigation-pack/network-connections.kql)
- [Windows logons](04-detection-rules/kql/investigation-pack/windows-logons.kql)

## Evidence and authorship

Cases identify whether evidence is platform-generated, real controlled-lab telemetry or synthetic. This repository does not claim production SOC or customer incident-handling experience. AI assistance was used in drafting, queries, analysis and decision support; see [AI usage and authorship](AI_USAGE.md) and [interview defense](INTERVIEW_DEFENSE.md). Be prepared to reproduce and explain each query and decision.

[Investigations](03-investigations/README.md) · [Runbooks](01-runbooks/README.md) · [Detection rules](04-detection-rules/README.md) · [Evidence](10-evidence/README.md) · [Reproduction](REPRODUCE.md)

## License

Code: [MIT](LICENSE). Documentation and evidence: [CC BY 4.0](LICENSE-docs). Third-party trademarks and screenshots remain the property of their respective owners.
