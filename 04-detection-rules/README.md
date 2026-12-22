# Detection Rules

Detection engineering artifacts used by the SOC Analyst Lab. Each rule or query must be evaluated against its documented data source, fixture, execution engine and limitations. A parsed rule or matching synthetic fixture is not proof of production detection efficacy.

## Start here

| Resource | Purpose | Evidence boundary |
|---|---|---|
| [ATT&CK coverage and SOC-2026-004 detection assessment](ATTACK-COVERAGE.md) | Rule-to-behavior mapping, test status, known semantic gaps | Synthetic fixture scope; explicitly documents translation and runtime limitations |
| [KQL evidence states and runtime evidence](kql/README.md) | Defines what counts as written, tested, executed and retained KQL evidence | Separates Azure Data Explorer/Kusto from Microsoft Sentinel and Defender XDR |
| [Linux sudo access to /etc/shadow](sudo-shadow-access.md) | Experimental Linux privileged-access detection hypothesis | Synthetic fixtures and controlled-lab evidence; not a production SIEM rule |

## Rule inventory

### Sigma

- [Linux sudo access to /etc/shadow](sigma/linux-sudo-shadow-access.yml) — experimental rule; see its [documentation and limitations](sudo-shadow-access.md).
- [SOC-2026-004: suspicious PowerShell](sigma/SOC-2026-004/suspicious-powershell.yml) — narrow encoded-command behavior; variants outside the documented pattern may not match.
- [SOC-2026-004: unusual admin logon](sigma/SOC-2026-004/unusual-admin-logon.yml) — requires explicit account/source enrichment; do not infer safety from missing enrichment.
- [SOC-2026-004: registry Run key](sigma/SOC-2026-004/registry-run-key-persistence.yml) — detects a bounded configuration pattern; does not prove execution or malicious intent.

### KQL

- [SOC-2026-002: repeated authentication failures followed by success](kql/SOC-2026-002/repeated-failures-followed-by-success.kql) — custom SigninLogs-style synthetic fixture.
- [SOC-2026-004: suspicious PowerShell](kql/SOC-2026-004/suspicious-powershell.kql).
- [SOC-2026-004: unusual admin logon](kql/SOC-2026-004/unusual-admin-logon.kql).
- [SOC-2026-004: registry Run key](kql/SOC-2026-004/registry-run-key-persistence.kql).
- [SOC-2026-006: Defender/Sentinel investigation queries and execution evidence](kql/SOC-2026-006/README.md).

## Validation principles

1. Identify the exact source table, schema, fields, time range and required enrichment.
2. Retain positive and negative test inputs and expected outcomes.
3. Separate YAML parsing, local regression tests, backend translation, KQL engine execution and platform runtime evidence.
4. Record known blind spots and benign alternatives; do not describe narrow rules as comprehensive coverage.
5. Preserve failed tests and semantic mismatches. Do not weaken tests or rewrite expected results merely to obtain a pass.
6. Link every runtime claim to the exact query, input, engine, timestamp and retained output.

## Evidence status

The linked documentation describes the current bounded evidence for each case. In particular, SOC-2026-004 includes a confirmed semantic mismatch for the generated registry query and an enrichment-related translation block for the admin rule. These are material limitations, not successful end-to-end detections. See [ATT&CK coverage](ATTACK-COVERAGE.md) and [KQL evidence states](kql/README.md) before making claims.

## Scope

These artifacts are for authorized laboratory and training use. They do not establish production monitoring coverage, a measured false-positive rate, or protection against all variants of the behaviors described.
