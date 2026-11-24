"""Zero-dependency Python SDK for Kenya Compliance Vault."""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

PREDEFINED_ROUTES: Dict[str, str] = {
    "vault.health": "/health",
    "vault.routes": "/v1/routes",
    "vault.readiness": "/v1/compliance/readiness",
    "vault.documents": "/v1/documents",
    "vault.redact": "/v1/redact",
    "vault.verify.run": "/v1/verify/run",
    "esign.envelopes": "/v1/envelopes",
    "esign.signudoc.webhook": "/v1/webhooks/signudoc",
    "consent.grant": "/v1/consents",
    "consent.check": "/v1/consents/check",
    "dsar.submit": "/v1/dsar",
    "dsar.portability": "/v1/dsar/portability",
    "breach.report": "/v1/breaches",
    "transfer.evaluate": "/v1/transfers/evaluate",
    "retention.policies": "/v1/retention/policies",
    "retention.due": "/v1/retention/due",
    "licenses": "/v1/licenses",
    "licenses.expiring": "/v1/licenses/expiring",
    "audit.list": "/v1/audit",
    "audit.verify": "/v1/audit/verify",
}

KICA_EXCLUDED_DOCUMENT_TYPES = {
    "will_codicil",
    "will",
    "codicil",
    "negotiable_instrument",
    "promissory_note",
    "bill_of_exchange",
    "cheque",
    "document_of_title",
    "title_deed",
}

_SENSITIVE_KEYS = {
    "name", "full_name", "national_id", "id_number", "sha_number", "nhif",
    "phone", "mobile", "email", "address", "birth_date", "diagnosis",
    "medication", "password", "token", "secret", "kra_pin", "guardian_name", "guardian_id",
}


def redact_kenya_pii(payload: Any) -> Any:
    """Recursively mask Kenya PII keys and phone/email/KRA/ID patterns."""
    if isinstance(payload, dict):
        out: Dict[str, Any] = {}
        for k, v in payload.items():
            if str(k).lower().strip() in _SENSITIVE_KEYS:
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_kenya_pii(v)
        return out
    if isinstance(payload, list):
        return [redact_kenya_pii(x) for x in payload]
    if isinstance(payload, str):
        s = re.sub(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", "[REDACTED_EMAIL]", payload)
        s = re.sub(r"(\+?254|0)(7|1)\d{8}\b", "[REDACTED_PHONE]", s)
        s = re.sub(r"\b[AP]\d{9}[A-Z]\b", "[REDACTED_KRA_PIN]", s)
        s = re.sub(r"\b\d{8}\b", "[REDACTED_ID]", s)
        return s
    return payload


class ComplianceVaultClient:
    """HTTP client for Kenya Compliance Vault (`kenya-compliance-vault serve`)."""

    def __init__(self, base_url: str = "http://localhost:8090") -> None:
        self.base_url = base_url.rstrip("/")

    def health(self) -> Dict[str, Any]:
        return self._request("GET", PREDEFINED_ROUTES["vault.health"])

    def list_routes(self) -> Dict[str, Any]:
        return self._request("GET", PREDEFINED_ROUTES["vault.routes"])

    def upload_document(
        self,
        tenant_id: str,
        owner_id: str,
        file_name: str,
        content: bytes,
        category: str = "general",
        classification: str = "personal",
    ) -> Dict[str, Any]:
        return self._request("POST", PREDEFINED_ROUTES["vault.documents"], {
            "tenant_id": tenant_id,
            "owner_id": owner_id,
            "category": category,
            "file_name": file_name,
            "classification": classification,
            "data_base64": base64.b64encode(content).decode("ascii"),
        })

    def grant_consent(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", PREDEFINED_ROUTES["consent.grant"], payload)

    def check_consent(self, tenant_id: str, subject_id: str, purpose: str) -> Dict[str, Any]:
        qs = urllib.parse.urlencode({"tenant_id": tenant_id, "subject_id": subject_id, "purpose": purpose})
        return self._request("GET", f"{PREDEFINED_ROUTES['consent.check']}?{qs}")

    def create_envelope(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        doc_type = str(payload.get("document_type", "")).lower().strip()
        if doc_type in KICA_EXCLUDED_DOCUMENT_TYPES:
            raise ValueError(f"KICA §83B prohibits e-signatures on document_type={doc_type!r}")
        return self._request("POST", PREDEFINED_ROUTES["esign.envelopes"], payload)

    def send_envelope(self, tenant_id: str, envelope_id: str, actor_id: str = "api") -> Dict[str, Any]:
        return self._request(
            "POST",
            f"{PREDEFINED_ROUTES['esign.envelopes']}/{envelope_id}/send?tenant_id={urllib.parse.quote(tenant_id)}",
            {"tenant_id": tenant_id, "actor_id": actor_id},
        )

    def sign_envelope(self, envelope_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", f"{PREDEFINED_ROUTES['esign.envelopes']}/{envelope_id}/sign", payload)

    def verify_seal(self, tenant_id: str, envelope_id: str) -> Dict[str, Any]:
        return self._request(
            "GET",
            f"{PREDEFINED_ROUTES['esign.envelopes']}/{envelope_id}/verify?tenant_id={urllib.parse.quote(tenant_id)}",
        )

    def submit_dsar(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", PREDEFINED_ROUTES["dsar.submit"], payload)

    def report_breach(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", PREDEFINED_ROUTES["breach.report"], payload)

    def evaluate_transfer(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", PREDEFINED_ROUTES["transfer.evaluate"], payload)

    def verify_audit_chain(self, tenant_id: str = "") -> Dict[str, Any]:
        qs = f"?tenant_id={urllib.parse.quote(tenant_id)}" if tenant_id else ""
        return self._request("GET", f"{PREDEFINED_ROUTES['audit.verify']}{qs}")

    def readiness_check(self, tenant_id: str = "") -> Dict[str, Any]:
        qs = f"?tenant_id={urllib.parse.quote(tenant_id)}" if tenant_id else ""
        return self._request("GET", f"{PREDEFINED_ROUTES['vault.readiness']}{qs}")

    def run_verification(self, tenant_id: str = "python-verify") -> Dict[str, Any]:
        return self._request("POST", PREDEFINED_ROUTES["vault.verify.run"], {"tenant_id": tenant_id})

    def _request(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method=method,
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
