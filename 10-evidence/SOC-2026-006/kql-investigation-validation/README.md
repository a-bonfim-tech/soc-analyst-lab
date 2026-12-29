# GAP-003 - KQL Investigation Runtime Validation

## Objective

Validate four investigation query templates using the
Azure Data Explorer Kusto engine and deterministic
synthetic datasets.

## Baseline

- Date: 2026-12-29
- Commit: 7337d471e588e9404994e62d26e2eb51b84cc883
- Environment: Azure Data Explorer help/Samples
- Reference time: 2026-12-29T12:00:00Z
- Lookback: seven days
- Target: SOC-LAB-01

## Runtime results

| Query | Input rows | Expected | Actual | Result |
|---|---:|---:|---:|---|
| Process lineage | 4 | 2 | 2 | PASS |
| Command-line review | 5 | 2 | 2 | PASS |
| Network connections | 4 | 2 | 2 | PASS |
| Windows logons | 6 | 3 | 3 | PASS |
| Total | 19 | 9 | 9 | PASS |

## Execution chronology

All times are UTC on 2026-12-29.

| Query | Initial execution | Subsequent execution observed |
|---|---|---|
| Process lineage | 17:18 | 17:58 |
| Command-line review | 17:19 | 17:53 |
| Network connections | 17:20 | 17:40 |
| Windows logons | 17:21 | 17:33 |

## Evidence preservation

Four exported KQL files and four exported CSV files
are retained with their original bytes.

SHA256SUMS.txt records their SHA-256 digests.

The original UTF-8 BOM, CSV CRLF line endings and
regional numeric formatting are preserved.

Directory-scoped Git attributes prevent automatic
line-ending conversion.

## Automated verification

Run from the repository root:

    python3 -B 06-scripts/validate_kql_investigation.py

The validator checks all eight artifact hashes,
four CSV schemas, all nine result records, field
values and row ordering.

No external Python dependencies are required.

## SOC relevance

- Parent-child process investigation.
- Command-line review and contextual triage.
- Endpoint network connection investigation.
- Successful and failed Windows logon review.

These queries are investigation pivots rather than
standalone maliciousness verdicts.

## Limitations

- All input datasets are synthetic.
- No new native Microsoft Sentinel execution occurred.
- No new Defender XDR execution occurred.
- Azure subscription access was unavailable.
- Native production table schemas were not verified.
- The 200-row limit was not stress-tested.
- Production detection efficacy is not established.
- Offline CI validates retained evidence only.
- Historical Sentinel evidence remains unchanged.
- Original investigation templates remain unchanged.
