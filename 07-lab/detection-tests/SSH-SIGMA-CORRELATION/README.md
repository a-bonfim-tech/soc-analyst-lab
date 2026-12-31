# OpenSSH Sigma/SQLite correlation — automated synthetic regression

This suite converts the **two external Sigma rules** at a fixed commit in [a-bonfim-tech/sigma](https://github.com/a-bonfim-tech/sigma) and executes the resulting SQL against an in-memory SQLite database. It is intentionally separate from the Python SSH detector in [PR #84](https://github.com/a-bonfim-tech/soc-analyst-lab/pull/84) and the documentation-only [PR #85](https://github.com/a-bonfim-tech/soc-analyst-lab/pull/85).

## Pinned provenance

- Sigma fork commit: `491994cca6b8ef5126f54b8ab919c0c08506c6df`.
- Required external YAMLs, in the same directory:
  - `rules/linux/builtin/sshd/lnx_sshd_failed_password.yml`
  - `rules/linux/builtin/sshd/correlation_ssh_failed_password.yml`
- The CI workflow fetches **only these two files at the exact commit**, rather than a mutable branch.
- CI installs `sigma-cli==4.2.0`, `pysigma==2.6.0`, and `pysigma-backend-sqlite==2.4.0` into a dedicated temporary Python virtual environment, separate from the existing repository's PySigma 1.x backend validation.

## Synthetic schema and hypothesis

SQLite table: `logs(timestamp TEXT, message TEXT, "source.ip" TEXT, process_name TEXT)`. Events contain only documentation-range IP addresses and synthetic messages.

The Sigma base selector matches `process_name: sshd` and `message|contains: 'Failed password for '`. Correlation: at least three events from one `source.ip` in a five-minute window. Ten tests cover the threshold, distinct IPs, inclusive boundary, outside-window events, successful authentication, out-of-order input, other-process exclusion, and mixing authentic/irrelevant process events.

## Local reproduction

Use a **separate** virtual environment (do not reuse the existing Kusto/PySigma 1.x testing environment). With an internet connection and access to the pinned public YAMLs:

1. Download the two YAMLs from `https://raw.githubusercontent.com/a-bonfim-tech/sigma/491994cca6b8ef5126f54b8ab919c0c08506c6df/rules/linux/builtin/sshd/` into a temporary directory.
2. Install the three pinned packages above into an isolated venv.
3. Set `SIGMA_RULES_DIR` to that directory, `SIGMA_CLI` to the venv's `sigma` executable, then run `python -B -m unittest discover -s 07-lab/detection-tests/SSH-SIGMA-CORRELATION -p 'test_*.py' -v`.

The regression is **synthetic and schema-specific**. It does not validate live SSH parsing, raw-syslog source-IP extraction, SIEM ingestion, production alert effectiveness, or other Sigma backends. It must not be interpreted as evidence of a real attack. No real capture, host log, credential, or private evidence belongs in this directory.

## CI failure behavior

Conversion failure, missing files, bad SQL, or assertion failures fail the test job. The existing `Repository Validation` workflow executes this suite as a distinct step. Network or package-index outages can also fail that step and must be distinguished from detection failures.
