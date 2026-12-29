#!/usr/bin/env python3
"""Verify the bounded Microsoft XDR registry translation."""

import hashlib
from pathlib import Path
from importlib.metadata import version

from sigma.rule import SigmaRule
from sigma.backends.kusto.kusto import KustoBackend
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline

ROOT = Path(__file__).resolve().parents[1]

RULE = (
    ROOT / "04-detection-rules/sigma/microsoft-xdr/SOC-2026-004"
    / "registry-run-key-persistence-xdr.yml"
)

EXPECTED = (
    "99c1c9d121eaf04f6b3226ab88132b81f"
    "b7575eab93b29c4540cb55a8d7ceea5"
)

assert version("pysigma") == "1.5.1"
assert version("pysigma-backend-kusto") == "1.0.1"

backend = KustoBackend(
    processing_pipeline=microsoft_xdr_pipeline()
)

queries = backend.convert_rule(
    SigmaRule.from_yaml(RULE.read_text())
)

assert len(queries) == 1
query = queries[0]

digest = hashlib.sha256(
    query.encode("utf-8")
).hexdigest()

print(query)
print("Query SHA-256:", digest)

assert digest == EXPECTED, "Unexpected translation"
assert 'ActionType =~ "RegistryValueSet"' in query
assert "Run*" not in query

print("PASS: XDR registry translation")
print("NOTE: No KQL engine execution performed")
