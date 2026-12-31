# Synthetic SSH evidence integration test

This isolated integration branch pins source snapshots from three still-unmerged PRs and exercises their interfaces together. It does **not** merge those PRs or claim their code is already present on `main`.

## Pinned component snapshots

| Component | Source PR / branch | Source commit | Local snapshot |
| --- | --- | --- | --- |
| Zeek metadata matcher | PR #87 / `test/ssh-zeek-metadata-correlation-20261231` | `f29112355898fbdf617b98db1b2017a6a714c61c` | `components/correlate.py` |
| SSH normalizer | PR #89 / `test/ssh-event-normalization-contract-20261231` | `96e24590f2249be8c6a7298a66f0fe8be0af602f` | `components/normalize.py` |
| Evidence manifest verifier | PR #90 / `feat/ssh-evidence-manifest-20261231` | `f04fe2f8c603e3e4ddefc95850ca47a72b908602` | `components/verify_manifest.py` |

These are immutable copies for the integration test. If a source PR changes, deliberately refresh the snapshot and update this table; do not silently track branch heads.

## Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover \
  -s 07-lab/detection-tests/SSH-EVIDENCE-INTEGRATION \
  -p 'test_*.py' -v
```

The integration runner creates a temporary synthetic host-event file, builds a matching synthetic manifest, verifies SHA-256/size/custody consistency, reads only the verified path, normalizes the fabricated OpenSSH event, derives the event timestamp from the normalized record, and passes only available metadata into the candidate matcher. The fail-closed runner verifies the manifest **before** reading/normalizing the referenced file, then classifies provenance and assesses network metadata. It tests content tampering, missing evidence, hash mismatch, custody-chain tampering, path traversal, malformed host events, Zeek UID/tuple mismatches, out-of-window timestamps, missing provenance, and invalid time configuration. Normalizer/matcher spies assert that processing does not advance after an earlier-stage failure.

## Expected semantics

- A manifest integrity PASS is **not** source authenticity or proof of authorization.
- The normalized event must classify as `SYNTHETIC_ONLY`.
- The synthetic host event intentionally omits destination IP/port, so matching returns `REVIEW`, not `CANDIDATE`.
- A separately constructed full four-tuple may return `CANDIDATE`, but even that does **not** prove SSH authentication. The fixture's Zeek `auth_success=-` remains unset.
- A modified evidence file must fail manifest verification before parsing.
- No physical PCAP, real auth.log/journald record, private Zeek output or identity is used.

The host event and Zeek metadata here deliberately share a **constructed December 2026 test timeline**. They are generated fixtures, not the previously inspected synthetic PCAP from November 2023 and its real Zeek output. Do not combine those separate exercises as co-observed evidence.

## Limitations

This is a test harness with vendored source snapshots, not a production pipeline. It does not acquire evidence, independently verify collector identity or authorization, create signatures/trusted timestamps, or prove custody actions. The snapshots are not yet integrated with the individual PRs through merges. Human review remains deferred and Issue #83 remains open.


## Structured investigation report

`report.py` creates a deterministic, privacy-minimized JSON report from the synthetic pipeline result. It records manifest integrity, source authenticity status, event provenance, network assessment, missing evidence and limitations. It always fixes `authentication_proven=false`; even a `CANDIDATE` assessment cannot promote authentication to proven.

The report includes only evidence IDs and SHA-256 references supplied by the caller. It deliberately omits raw syslog text, usernames, source IP addresses and credentials. It rejects a failed manifest, unverified/real provenance, unknown network classifications, invalid timestamps, duplicate evidence references and malformed hashes.

Run the report tests:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover \
  -s 07-lab/detection-tests/SSH-EVIDENCE-INTEGRATION \
  -p 'test_report.py' -v
```

This report builder is a synthetic demonstration. It is not a signed forensic report, not a case-management record and not an independent analyst conclusion.


## Pipeline report integration

The test suite now feeds the verified synthetic pipeline result directly into `report.py`. The report references the manifest evidence ID and SHA-256, normalizes its explicitly supplied timestamp to UTC, retains the `REVIEW` classification caused by missing destination fields, and permanently keeps `authentication_proven=false`. Tests confirm that raw syslog message text and source IP are not serialized into the report.

The report is still a synthetic demonstration, not a signed forensic report or independent analyst conclusion.


## Example output

A complete, privacy-minimized synthetic report is checked in at `examples/synthetic-investigation-report.json`. It is a static example of the report contract, not an independently generated real case record. Its evidence ID and SHA-256 refer only to the generated synthetic fixture. The report retains `network_assessment=REVIEW`, `source_authenticity=NOT_VERIFIED`, and `authentication_proven=false`; it lists the missing evidence and limitations explicitly.

The report deliberately excludes the raw syslog line, username and source IP. Do not reuse the example as a real case report or attach real evidence without a separately approved acquisition and review process.
