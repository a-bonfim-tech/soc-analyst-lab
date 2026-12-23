# SOC-2026-002 — Retrospective Tier 2 handover recommendation

**Status:** recommended only; not transmitted or executed. Synthetic identity fixture with retained Azure Data Explorer KQL execution, not a production Sentinel incident.

## Summary

Six failed authentications from the same user and source were followed by a successful Azure Portal sign-in at 20:33:01 UTC and two further successful application sign-ins. The retained KQL result confirms the bounded correlation. The synthetic source is new within the limited fixture history; no production baseline is established.

**Recommended severity:** Medium. Initial severity was not independently recorded. Confidence is high in the fixture correlation, but malicious intent and account compromise are unconfirmed.

## Evidence package

- [Investigation](investigation.md)
- [Timeline](timeline.csv)
- [Synthetic input](../../10-evidence/SOC-2026-002/signinlogs-synthetic.csv)
- [Retained KQL runtime evidence](../../10-evidence/SOC-2026-002/kql-runtime/README.md)
- [Versioned KQL](../../04-detection-rules/kql/SOC-2026-002/repeated-failures-followed-by-success.kql)

## Requested follow-up in a real environment

Verify user authorization, source context, MFA and Conditional Access outcomes, device identity, session/token activity and post-authentication access. Assess affected resources, sensitive data and privilege changes. Consider legitimate travel, VPN use, retries and password-entry errors.

Escalation is recommended because authorization and impact remain unresolved in the exercise. No actual user contact, Tier 2 transfer, containment or credential reset occurred. Follow organizational authority and evidence-preservation procedures for any real response.
