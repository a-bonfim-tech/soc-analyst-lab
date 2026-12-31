# Synthetic SSH Authentication Detection Lab

## Scope

Experimental Python detector operating exclusively on synthetic
SSH authentication records.

This is not a production detection rule, SIEM integration,
or evidence of a real-world SSH attack.

## Detection hypothesis

Three or more failed SSH password authentications from the
same IPv4 address within an inclusive five-minute window.

## Input format

Traditional yearless syslog records containing:

- Month, day and time
- Hostname and sshd process identifier
- Failed password for ... from IPv4 port PORT ssh2

Only the documented SSH record format is recognized.

## Timestamp handling

- The CLI defaults to year 2026.
- An explicit year can be supplied with --year.
- Events are sorted by timestamp within each source IP.
- December/January ambiguity is rejected when both months
  occur in recognized matching records.
- No timezone or UTC-offset interpretation.

## Validation

- Seven original regression tests.
- Four robustness tests.
- Positive synthetic control: detection expected.
- Negative synthetic control: no detection expected.

## Limitations

- No real SSH authentication logs are used.
- Unrecognized log formats are ignored.
- Invalid IPv4 addresses and calendar dates in matching
  records raise an error.
- IPv6 is unsupported.
- No account-level correlation or allowlisting.
- No SIEM ingestion, Sigma backend, or alerting integration.
- An alert is not proof of compromise.

## Reproduction

Run from the repository root:

    PYTHONDONTWRITEBYTECODE=1 python3 07-lab/detection-tests/SSH-AUTH/test_detect.py -v

    PYTHONDONTWRITEBYTECODE=1 python3 07-lab/detection-tests/SSH-AUTH/test_robustness.py -v

## Evidence classification

All sample records are synthetic.

Physical Kali/MacBook captures and authentication logs
must not be copied into this directory.
