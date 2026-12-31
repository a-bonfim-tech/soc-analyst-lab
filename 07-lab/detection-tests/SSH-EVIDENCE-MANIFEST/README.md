# Synthetic evidence manifest verifier

A stdlib-only prototype for checking **integrity declarations** and the internal consistency of a hash-linked custody sequence. It is not a forensic acquisition tool and does not authenticate a collector, authorization, source, digital signature or chain-of-custody actor.

## Manifest v1.0

A manifest declares:
- evidence class: `synthetic` or `claimed_real`;
- collector identifier/type and the mandatory status `not_independently_verified`;
- authorization status (`not_applicable_synthetic` or `declared_not_independently_verified`) and a reference field;
- source type, source identifier and collection method;
- acquisition timestamp with timezone;
- evidence item IDs, relative paths, byte sizes, SHA-256 digests and collection timestamps;
- ordered custody events with actor/action/details, timestamp, previous-entry hash and current entry hash.

Custody entry hashes are calculated from canonical JSON excluding `entry_hash`. The first entry links to `null`; each following entry must link to the preceding hash.

## Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover \
  -s 07-lab/detection-tests/SSH-EVIDENCE-MANIFEST \
  -p 'test_*.py' -v
```

Tests use a temporary file containing a synthetic fixture only. They exercise valid manifests, file tampering, size/hash mismatch, path traversal, absolute paths, symlinks, duplicate IDs, timestamps, custody sequence/hash continuity, custody timestamps before collection or after acquisition, claimed-real declarations and rejection of self-certified collector identity.

## What PASS means — and does not mean

A PASS means that the bytes currently found under the supplied evidence root match the declared size and SHA-256, and the manifest/custody hash chain is internally consistent. It does **not** prove:
- who collected the file or whether that identity is genuine;
- that collection was authorized;
- that the source device/log is authentic or complete;
- that the file existed at the declared time;
- that custody actors actually performed the declared actions;
- that a signature or trusted timestamp exists.

The prototype intentionally returns `source_authenticity=NOT_VERIFIED`, `digital_signature=NOT_PRESENT` and `chain_of_custody_authenticity=NOT_INDEPENDENTLY_VERIFIED`. A `claimed_real` manifest remains unverified even when its local hashes pass. Do not treat a self-authored manifest as authorization or independent chain-of-custody proof.

This is synthetic-only test code. It does not collect, copy, inspect or publish physical PCAPs or host authentication logs. Real evidence handling requires a separately authorized acquisition procedure, independently authenticated collector identity, trusted timestamps, signed manifests and protected storage. Issue #83 remains open.
