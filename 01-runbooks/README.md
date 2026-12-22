# SOC Analyst Runbooks

Operational procedures and decision aids for the controlled SOC portfolio. These documents describe a training/lab workflow; they are not an employer policy or authority to take production response actions.

## Start here

| Resource | Use it for | Main outputs |
|---|---|---|
| [Alert triage runbook](alert-triage.md) | A repeatable Tier 1 investigation from alert intake through disposition | Alert context, evidence, timeline, hypotheses, decision and escalation package |
| [Evidence, lab severity and Tier 2 escalation](evidence-and-severity.md) | Consistent evidence language, severity assessment and escalation boundaries | Evidence classification, severity rationale, confidence, unknowns and Tier 2 questions |

## Tier 1 workflow

1. **Receive and scope:** record the alert identifier, source, timestamp/time zone, affected asset and account, detection name, and original vendor severity.
2. **Validate:** confirm the alert is supported by available telemetry; check asset identity, time range, data quality and duplicate/related alerts.
3. **Enrich:** collect only authorized context relevant to the hypothesis, such as process ancestry, command line, authentication, network activity, asset criticality and related detections.
4. **Preserve and correlate:** retain source references, record a bounded UTC timeline, and distinguish direct observations from interpretation. Keep sensitive raw evidence private.
5. **Assess:** test plausible malicious and benign explanations; record initial and revised analyst severity separately from vendor severity.
6. **Disposition:** close only when the evidence supports a defensible benign/false-positive explanation within the investigated scope. Otherwise continue monitoring, request evidence or escalate.
7. **Handoff:** give Tier 2 the alert summary, scope, evidence references, timeline, indicators, actions actually performed, hypotheses, severity rationale and unresolved questions.

## Decision and authority boundaries

- Use the evidence vocabulary and severity criteria in [evidence-and-severity.md](evidence-and-severity.md); this is a portfolio model, not a universal severity standard.
- Preserve **UNKNOWN** where evidence is missing. Do not treat absence of evidence as proof of safety.
- A recommendation to isolate, disable, block or delete is not an action taken. Perform containment only when explicitly authorized by the applicable environment's procedure.
- Keep vendor severity, analyst severity, platform disposition and case status as separate fields when their meanings differ.
- Record whether evidence is real controlled-lab, synthetic, training-derived, planned or not verified.

## Related examples

- [SOC-2026-006 — EDR/XDR and Sentinel investigation](../03-investigations/SOC-2026-006/investigation.md)
- [SOC-2026-007 — phishing investigation and Tier 2 escalation](../03-investigations/SOC-2026-007/investigation.md)
- [SOC-2026-005 — network traffic investigation](../03-investigations/SOC-2026-005/investigation.md)
- [Reproduction and validation boundaries](../REPRODUCE.md)

## Scope

These runbooks support portfolio demonstrations and interview discussion. They do not claim production SOC experience, production response authority, or a specific employer's operational policy.
