# GAP-002 - Physical Linux Authentication Validation

## Environment

- Date: 2026-12-29
- Physical Kali Linux 2026.4, x86_64
- OpenSSH 10.6p2
- macOS ARM64 SSH client
- Sources: auth.log, journald and auditd
- Repository baseline: 0c22759d820c57c3c205f145db3da0f22795d42e

## Acquisition

The controlled authentication window was
15:04:06 to 15:07:50 UTC.

One failed SSH authentication, one successful SSH
authentication and benign privileged execution
were generated on an authorized physical endpoint.

## Results

| Control | Result |
|---|---|
| SSH authentication failure | PASS |
| SSH authentication success | PASS |
| SSH session establishment | PASS |
| Privileged execution correlation | PASS |
| SSH session termination | PASS |
| Historical detection fixtures | 2/2 PASS |
| Real telemetry detection controls | 2/2 PASS |
| Original evidence integrity | 4/4 PASS |
| Pseudonymized audit timeline | 11 records |

## Correlation

Audit session S01 connects the successful SSH
authentication with subsequent sudo activity.

The initial auth.log PID-based verification returned
4/5 matches. The sudo record did not contain a PID.

Supplementary analysis established contextual
correlation using the command, root target and
timestamp, approximately 7.6 milliseconds after
the corresponding audit USER_CMD record.

## Triage disposition

Authorized laboratory activity. No evidence of
compromise was established within the tested scope.

A single failed authentication does not establish
brute force. Successful authentication does not
establish malicious use of valid accounts.

## Evidence handling

The published CSV contains allowlisted fields and
pseudonymized process, account and session references.

Original authentication records remain locally
protected and are not included in this repository.

## Limitations

- Pseudonymization is not irreversible anonymization.
- The CSV contains selected auditd records only.
- Rotated audit logs were not examined.
- The positive detection control printed a sensitive
  file path without reading its contents.
- Text matching does not establish credential dumping.
- Sigma execution in a production SIEM was not tested.
- The SSH session recorder configured in /etc/profile
  encountered a directory permission error.
- No system configuration changes were performed.

## Publication normalization

The derived CSV was normalized from CRLF to LF for repository compatibility. All 11 records were verified unchanged. The original transfer archive remains preserved locally. Its SHA-256 is:

c57d596dba7d59617e31dd6eb8a2a926228268961bf959deef86a10e56be0f37

The publication manifest was regenerated.
