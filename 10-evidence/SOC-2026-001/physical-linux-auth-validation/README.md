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

## 30 December 2026 follow-up — MacBook to physical Kali SSH

This follow-up extends the 29 December physical authentication validation; it is **not a new SOC case or an independent incident**. The operator tested interactive SSH access from macOS ARM64 to the Kali x86_64 host and supplied narrowly time-bounded excerpts from `auth.log`, the SSH service journal and native `auditd` queries. No additional code execution or host configuration changes are represented by this documentation update.

### Three-source correlated timeline

All timestamps are **30 December 2026, CET (UTC+01:00)**. Source precision differs; the journald connection entry is displayed to the second, while the authentication log and auditd record sub-second times.

| Time (CET) | Source | Observed event |
| --- | --- | --- |
| 21:40:55 | journald / SSH service | Inbound SSH connection logged |
| 21:41:07.228 | auditd / `USER_AUTH` | PAM authentication result: success |
| 21:41:07.251842 | auth.log / `sshd-session` | Password authentication accepted |
| 21:41:07.266584 | auth.log / PAM | SSH session opened |
| 21:41:07.312 | auditd / `USER_START` | PAM session-open result: success |
| 21:41:07.344 | auditd / `USER_LOGIN` | Login result: success |
| 21:41:46.257932 | auth.log / SSH | Client disconnected |
| 21:41:46.280 | auditd / `USER_END` | PAM session-close result: success |
| 21:41:46.284398 | auth.log / PAM | SSH session closed |

The cross-source correlation was checked against local account, SSH source address/port, process and audit session identifiers in the operator's original excerpts. **Those identifying fields are deliberately excluded** from the public summary. Audit events linked the same successful login to a single audit session; the account and session identifiers are not reproduced here. The SSH connection lasted approximately **39 seconds from authentication acceptance to disconnection**.

### Status and boundaries

- **PASS:** TCP/22 connectivity, interactive SSH authentication and remote shell commands, clean session exit, and related auth.log, journald and auditd authentication/session records.
- **Not established:** bidirectional reachability (ICMP tests failed), why ICMP failed, full command-level audit, completeness of system log retention, or any production SOC detection.
- **Session recording issue:** the `/etc/profile` login hook attempted to create a privileged directory below `/var/log` as an ordinary account. The directory did not exist, resulting in `Permission denied`, and the `script` utility did not save a terminal transcript. This failure did not prevent successful SSH access.
- **Additional journal observations:** a warning recorded use of a non-post-quantum SSH key exchange; GNOME Keyring PAM diagnostic messages were also present. Neither alone is evidence of malicious activity.
- **Disposition:** authorized cross-platform connectivity and authentication check. No compromise established; no containment, real-world escalation, privileged configuration change or full-session transcript is claimed.
- **Provenance:** summary transcribed from operator-provided terminal output. Raw authentication records, hostnames, usernames, IP addresses, PIDs, interface addresses, session identifiers and other potentially identifying metadata were **not published** as part of this follow-up. No independently retained raw audit export or new SHA-256 manifest is claimed for this session.

### Reproducing a bounded local query

Confirm the host's local timezone and `LC_TIME` format first. On the observed Kali system, `LC_TIME=C date '+%x'` returned `12/30/26`; `ausearch` rejected a four-digit-year date. The working read-only query was:

```sh
LC_TIME=C sudo ausearch \
  -ts 12/30/26 21:40:00 \
  -te 12/30/26 21:43:00 \
  -m USER_AUTH,USER_LOGIN,USER_START,USER_END \
  -i
```

This example refers to the **historical** local-time window on the observed host; it is not portable without adjusting dates, locale and source availability. Keep original results local and review/redact them before any publication.
