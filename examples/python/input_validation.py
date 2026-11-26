"""Defensive Python SDK usage: validate input locally before any HTTP call.

Run with: PYTHONPATH=sdk/python python3 examples/python/input_validation.py
"""

from __future__ import annotations

from kenya_compliance_vault import (
    ComplianceVaultClient,
    canonicalize_value,
    normalize_choice,
)

print("normalized classification:", normalize_choice(
    "classification",
    "PHI",
    ["public", "internal", "personal", "sensitive_health"],
    {"phi": "sensitive_health"},
))
print("canonical document type:", canonicalize_value("Will Codicil"))

try:
    ComplianceVaultClient("postgress://localhost")
except ValueError:
    print("base URL rejected: True")

client = ComplianceVaultClient("http://localhost:8090")
try:
    client.create_envelope({
        "tenant_id": "gck",
        "document_id": "doc_1",
        "title": "Will",
        "document_type": "Will Codicil",
        "signers": [{"name": "Jane", "email": "jane@example.ke"}],
    })
except ValueError as err:
    print("KICA §83B exclusion blocked locally:", "KICA" in str(err))
