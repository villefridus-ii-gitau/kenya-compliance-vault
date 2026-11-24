"""Python SDK quickstart for Kenya Compliance Vault.

Start the server first:
    ./bin/kenya-compliance-vault serve --addr :8090

Then run:
    PYTHONPATH=sdk/python python3 examples/python/quickstart.py
"""

from __future__ import annotations

import os
from kenya_compliance_vault import ComplianceVaultClient, redact_kenya_pii


def main() -> None:
    # Local PII scrubbing (DPA §25) works even offline
    scrubbed = redact_kenya_pii({
        "full_name": "Jane Wanjiku",
        "phone": "0712345678",
        "note": "Patient ID 32109876 KRA A012345678Z",
    })
    print("1. Local Kenya PII redaction:", scrubbed)

    base_url = os.environ.get("KCV_URL")
    if not base_url:
        print("2. Set KCV_URL=http://localhost:8090 to exercise live server calls.")
        return

    client = ComplianceVaultClient(base_url)
    print("2. Health:", client.health())
    print("3. Verification:", client.run_verification("python-quickstart")["passed"])


if __name__ == "__main__":
    main()
