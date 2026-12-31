# Synthetic Zeek/host metadata candidate matching

This lab provides a conservative **synthetic-only** triage demonstration. It is not evidence that an SSH authentication happened, not an intrusion detector, and not a production log correlation pipeline.

## Provenance and boundary

An operator used TShark and **Zeek 9.0.2** on a synthetic ten-packet PCAP carrying a TCP handshake, SSH identification banners, and TCP close. Zeek emitted one `conn.log` and one `ssh.log` record with a common UID, source/destination tuple and artificial packet timestamps. That independent, local-only experiment is documented in [Issue #83](https://github.com/a-bonfim-tech/soc-analyst-lab/issues/83). **No PCAP, Zeek logs, host authentication records or local JSON were imported here.**

This suite uses reconstructed **synthetic records**, not copies of the output logs. Its fake UID (`SYNTHETIC-ZEEK-UID`), addresses (`192.0.2.0/24`, `198.51.100.0/24`) and epoch timestamps are test fixtures, not physical identifiers.

## Candidate matching contract

`correlate.assess(conn, ssh, event, capture_start, capture_end, tolerance=0, nat_mapping=None)` returns:

- **CANDIDATE:** matching Zeek UID and four-tuple, `sshd` process label, and host-event timestamp inside the independently supplied packet observation window.
- **REVIEW:** possible but unproven association due to clock tolerance, an explicit hypothetical NAT mapping, or incomplete host-event tuple with all remaining fields consistent.
- **REJECT:** incompatible or malformed identifiers, process name, tuple, or time constraints.

A **CANDIDATE** is **not** a confirmed authentication. The SSH `auth_success=-` sentinel means *unset*; the synthetic capture has no auth exchange or key-exchange completion. The hypothetical host event is constructed to match, not observed independently.

The caller supplies the observation window from the packet source; it is **not** inferred by adding Zeek `conn.log duration` to `ts`. TShark measured an overall synthetic packet span of 0.9s and Zeek reported `conn.log duration=0.8s`.

## Regression coverage

30 stdlib-only `unittest` cases cover exact match; incorrect source/destination IPs and ports; timestamp before/after; wrong process; missing IP, port, timestamp or UID; mismatched Zeek UID/tuple; tolerance and clock shifts; NAT with and without a declared mapping; conflicting known fields even if another field is missing; invalid NaN and malformed interval; invalid or out-of-range ports; and entirely absent host tuple identifiers.

Run locally from the repository root:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover \
  -s 07-lab/detection-tests/SSH-ZEEK-METADATA -p 'test_*.py' -v
```

The existing repository GitHub Actions `Repository Validation` runs the same tests using the standard-library Python environment. No Zeek binary, Docker pull, external network data, or sensitive physical-host evidence is required by these tests.

## Outstanding limitations

- No actual OS authentication log was parsed or verified against a network flow.
- NAT mappings, clock skew and missing identifiers are *hypothetical*: `REVIEW` is never proof of a link.
- The prototype does not check trustworthy provenance of the host event, user/session identities, host clock synchronization, NAT translation tables, authentication outcomes, TLS/SSH payloads or source ownership.
- These tests use small reconstructed fixtures and explicit observation intervals; they do not prove general Zeek compatibility, timing accuracy, detector quality or incident occurrence.
- For real-world evidence correlation, secure authorization, independent event sources, timestamp normalization and analyst review are prerequisites. Do not copy private Mac/Kali traces or host log contents into a public repo.

Issue #83 remains open; PRs #84/#85/#86 are separate and must not be merged as part of this test addition.
