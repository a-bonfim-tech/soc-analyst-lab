# GAP-001 - Microsoft XDR Registry Detection Validation

## Objective

Address the documented registry translation mismatch
through a platform-specific Sigma variant.

## Baseline

- Commit: 59e13c8af743c6c00365021a67a3ad64229c41c0
- Python: 3.14.11
- pySigma: 1.5.1
- pysigma-backend-kusto: 1.0.1

## Results

| Environment | Result |
|---|---|
| macOS ARM64 | Translation PASS |
| Physical Kali Linux x86_64 | Translation PASS |
| Cross-platform query SHA-256 | MATCH |
| Azure Data Explorer | 8/8 synthetic tests PASS |

Query SHA-256:

99c1c9d121eaf04f6b3226ab88132b81fb7575eab93b29c4540cb55a8d7ceea5

## Reproduction

Install requirements-sigma-backend.txt in an isolated
Python environment and run:

    python 06-scripts/validate_sigma_xdr_registry.py

Execute semantic-test.kql in an authorized Kusto environment.

The platform directories retain original experimental
translation logs and SHA-256 manifests.

## Limitations

- Kusto results were confirmed by the operator.
- No original Kusto result export was retained.
- Platform logs concern the baseline-derived candidate.
- Defender XDR and Sentinel runtime remain unvalidated.
- Production detection efficacy is not established.
- The upstream backend defect is not fixed.
- The original Sysmon rule remains unchanged.
- Unusual Admin Logon still requires enrichment.
- Registry configuration does not prove execution,
  malicious intent or successful persistence.
