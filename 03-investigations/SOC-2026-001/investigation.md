# SOC-2026-001 — SSH Authentication Investigation

## Current retained-evidence assessment

The [retained evidence review](evidence-review.md) is authoritative. The sanitized excerpt records **eight failed password entries**, one accepted password entry and a sudo-formatted command referencing `/etc/shadow`.

The evidence does not establish 47 failures, a five-minute failure rate, a complete chronology, asset inventory, authorization, command outcome or confirmed compromise.

**Disposition:** Tier 2 review recommended; authorization and compromise unconfirmed.  
**Priority:** High within the retrospective lab rubric; confidence in malicious intent is low.  
**Action:** Preserve evidence and seek original timestamped logs, asset identity, operator authorization and sudo outcome. No containment or real-world escalation is claimed.

## Evidence summary

- Eight failed password records: admin (2), root (2), labuser (4).
- One accepted password record for labuser from the same sanitized source.
- One sudo-formatted record naming USER=root and `cat /etc/shadow`; command output, exit status and disclosure are unproven.
- The excerpt lacks complete acquisition metadata and a complete time-bounded export. Authenticity is not independently established.

## ATT&CK assessment

- T1110.001 — Password Guessing: candidate only; intent is not proven.
- T1021.004 — SSH: mechanism observed in log strings; adversary lateral movement not verified.
- T1078 — Valid Accounts: candidate only.
- T1548.003 — Sudo and Sudo Caching: candidate only.
- T1003.008 — OS Credential Dumping: candidate only; command reference does not prove successful disclosure.

## Evidence and historical context

See [evidence-review.md](evidence-review.md) for source-line mapping, limitations and retrospective triage. The superseded scenario narrative is preserved separately in [historical-scenario-archive.md](historical-scenario-archive.md) for traceability and is not current evidence.
