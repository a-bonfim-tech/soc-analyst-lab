# SSH authentication correlation — synthetic Sigma/SQLite validation

**Validation date:** 2026-12-31  
**Classification:** Synthetic detection-engineering experiment; no physical SSH packets or private authentication logs.  
**Status:** Operator-reported manual validation on physical Kali Linux, plus a separate GitHub Actions regression workflow validated in [PR #86](https://github.com/a-bonfim-tech/soc-analyst-lab/pull/86); not production-certified.

## Objective and provenance

Investigate whether a Sigma `event_count` correlation can detect at least three failed OpenSSH password authentications from the same normalized source IP within an inclusive five-minute sliding window.

- Sigma fork: [a-bonfim-tech/sigma](https://github.com/a-bonfim-tech/sigma), branch `feat/linux-sshd-failed-password-detection`, head `491994cca`.
- Base Sigma rule: `rules/linux/builtin/sshd/lnx_sshd_failed_password.yml`, UUID `66bf63b0-55eb-4fb3-b297-d8e5c5dd5487`.
- Correlation: `rules/linux/builtin/sshd/correlation_ssh_failed_password.yml`, UUID `56f10b79-2b46-4911-908a-22fba326fd74`.
- Companion synthetic Python detector: [soc-analyst-lab PR #84](https://github.com/a-bonfim-tech/soc-analyst-lab/pull/84), held separately for human review.
- Executable 10-case SQLite regression: [soc-analyst-lab PR #86](https://github.com/a-bonfim-tech/soc-analyst-lab/pull/86), which passed its GitHub Actions `Repository Validation` job at commit `a48a04e21b19ae1b7339b00abbb21fabe09fe896` on 2026-12-31.

The separate Sigma branch contains **two YAML rule files**. This report does not vendor them into `soc-analyst-lab` or change the prior SSH detector PR.

## Selection and correlation design

The base event selector requires both:

- `process_name: sshd`
- `message|contains: 'Failed password for '`

The correlation references the base rule by `ssh_failed_password_event`, uses `type: event_count`, `group-by: ['source.ip']`, `timespan: 5m`, and `condition: {gte: 3}`.

These field names describe a **synthetic normalized event schema** and are not demonstrated to exist in raw OpenSSH syslog, journald, or a particular SIEM.

## Operator-reported validation

Environment: Kali Linux; Python 3.14.11; Sigma CLI 4.2.0; pySigma 2.6.0; `pySigma-validators-sigmahq` 0.30.0; `pysigma-backend-sqlite` 2.4.0; SQLite library 3.54.1; yamllint 1.38.0.

- `yamllint` on both final YAML files: exit 0.
- Sigma CLI check using `tests/sigma_cli_conf.yml`: **0 errors, 0 condition errors, 0 issues**.
- pySigma `SigmaCollection`: loads a `SigmaRule` and a `SigmaCorrelationRule`.
- Sigma CLI SQLite conversion of the two definitive files: exit 0.
- SQLite execution with a transient in-memory `logs` table: **10/10 synthetic scenarios passed**, including a five-minute inclusive boundary, out-of-order events, independent source IPs, successful authentication suppression, and wrong-process exclusion.
- Git working tree was clean at the time of the reported fork push, after commit `491994cca`.

### Functional test matrix

| Synthetic input | Expected | Operator-reported |
| --- | --- | --- |
| Three failed `sshd` passwords, same IP | Alert | PASS |
| Only two failures | No alert | PASS |
| Three different IPs | No alert | PASS |
| Three events ending exactly five minutes apart | Alert | PASS |
| Events outside five minutes | No alert | PASS |
| Three successful authentications | No alert | PASS |
| Three failures out of order | Alert | PASS |
| One `sshd` failure plus two other-process failures | No alert | PASS |
| Three other-process failures | No alert | PASS |
| Three `sshd` failures plus two other-process failures | Alert | PASS |

### False-positive discovered and repaired

An initial rule using only a keyword selection translated into a query with `message LIKE '%Failed password for %'`, without an explicit `sshd` process predicate. In a synthetic negative test, **one genuine SSH event and two other-process messages yielded an incorrect alert**. A revised base selection requiring `process_name: sshd` removed this false positive in the tested SQLite schema (3/3 focused tests and later 10/10 regression tests).

The translated SQL also used a per-IP time range equivalent to `RANGE BETWEEN 300 PRECEDING AND CURRENT ROW`, and the tested alert condition required `metric >= 3`.

## Reproduction boundary

The original 10/10 result came from one-time commands in an operator's Kali terminal. A **separate, committed regression suite now exists in [PR #86](https://github.com/a-bonfim-tech/soc-analyst-lab/pull/86)** at `07-lab/detection-tests/SSH-SIGMA-CORRELATION/test_sqlite_correlation.py`. Its GitHub Actions workflow fetched the two external Sigma YAMLs by the pinned fork commit, installed isolated versions of Sigma CLI, pySigma and the SQLite backend, and completed `Repository Validation` successfully. This confirms repeatability in that CI environment, not compatibility with other SIEMs. For independent reproduction, use the commands documented in the [PR #86 test README](https://github.com/a-bonfim-tech/soc-analyst-lab/blob/test/ssh-sigma-sqlite-correlation-20261231/07-lab/detection-tests/SSH-SIGMA-CORRELATION/README.md) with a schema containing:

- `timestamp TEXT` (parseable datetime)
- `message TEXT`
- `"source.ip" TEXT`
- `process_name TEXT`

Use documentation-range IPs such as `192.0.2.10`; do not import private PCAPs or physical-host authentication records.

## Limits and next actions

1. **No raw-log-to-normalized-field mapping has been validated.** SSH syslog contains source IP in free text; a parsing/ingestion pipeline is required.
2. **No production SIEM deployment or cross-backend equivalence has been demonstrated.** Conversion/SQLite execution is not proof of alert quality in other systems.
3. **Threshold is intentionally experimental:** three failures over five minutes can occur through user mistakes or stale automation credentials. Operational tuning needs baselines and approval.
4. **No real incident has been inferred.** Synthetic results are not intrusion evidence.
5. The official SigmaHQ maintainers closed [PR #6427](https://github.com/SigmaHQ/sigma/pull/6427) on 2026-10-13, stating that they did not yet host correlation rules. Upstream acceptance must be reconfirmed before proposing this branch. See also closed [PR #5792](https://github.com/SigmaHQ/sigma/pull/5792), where a standalone failed-SSH event rule was considered insufficient.
6. Automated regression tests are now committed in [PR #86](https://github.com/a-bonfim-tech/soc-analyst-lab/pull/86), with a passing CI run. Before promoting this work, establish an explicit raw-log-to-normalized-field mapping contract, review cross-backend behavior, and obtain independent human review. Keep [PR #84](https://github.com/a-bonfim-tech/soc-analyst-lab/pull/84) and [PR #86](https://github.com/a-bonfim-tech/soc-analyst-lab/pull/86) independently reviewable.
