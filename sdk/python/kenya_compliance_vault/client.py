"""Zero-dependency Python SDK for Kenya Compliance Vault.

Input is validated locally (before any HTTP request) so misspelled providers,
statutory enum values and malformed identifiers fail fast with actionable errors
instead of being silently sent to the server or producing path traversal.
"""

from __future__ import annotations

import base64
import difflib
import json
import math
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Mapping, Optional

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
    "will_codicil", "will", "codicil", "last_will", "will_and_codicil",
    "negotiable_instrument", "negotiable", "promissory_note", "bill_of_exchange",
    "bill", "cheque", "cheques", "document_of_title", "title_deed", "title_deeds",
    "land_title", "title",
}

_DOCUMENT_TYPE_ALIASES = {
    "last_will_and_testament": "last_will",
    "testament": "will",
    "deed": "document_of_title",
    "property_title": "document_of_title",
    "promissory": "promissory_note",
    "cheque_instrument": "cheque",
}

_SENSITIVE_KEYS = {
    "name", "full_name", "fullname", "given_name", "family_name",
    "national_id", "id_number", "id", "id_no", "nin", "ssn", "tin",
    "passport", "passport_number", "sha_number", "nhif", "nhif_number", "huduma_number",
    "phone", "phone_number", "mobile", "mobile_number", "guardian_phone", "emergency_contact",
    "email", "email_address", "address", "physical_address", "postal_address",
    "birth_date", "birthdate", "dob", "diagnosis", "icd10", "medication", "clinical_notes",
    "password", "token", "access_token", "refresh_token", "signing_token",
    "secret", "api_key", "authorization", "kra_pin", "bank_account",
    "mpesa_number", "contact", "guardian_name", "guardian_id", "patient_name", "client_name",
}

_CLASSIFICATIONS = ("public", "internal", "personal", "sensitive_health")
_CLASSIFICATION_ALIASES = {
    "open": "public", "confidential": "internal", "pii": "personal",
    "sensitive": "sensitive_health", "health": "sensitive_health", "phi": "sensitive_health",
}
_SUBJECT_TYPES = ("patient", "child", "caregiver", "guardian", "franchisee", "customer", "data_subject", "organization", "staff")
_LAWFUL_BASES = ("consent", "contract", "legal_obligation", "vital_interest", "public_task", "legitimate_interest")
_PROOF_METHODS = ("checkbox", "esign", "paper_scan", "otp", "explicit_affirmative", "web_form", "verbal")
_ROUTING_MODES = ("sequential", "parallel")
_ROUTING_ALIASES = {"seq": "sequential", "s": "sequential", "p": "parallel", "concurrent": "parallel"}
_VERIFICATION_METHODS = ("link", "otp", "pin", "biometric")
_VERIFICATION_ALIASES = {
    "one_time_password": "otp", "sms": "otp", "code": "otp", "password": "pin", "email_link": "link",
}
_FIELD_TYPES = ("signature", "initials", "date", "text", "number", "checkbox", "dropdown", "radio")
_FIELD_TYPE_ALIASES = {
    "sig": "signature", "sign": "signature", "init": "initials", "check": "checkbox",
    "select": "dropdown", "numeric": "number",
}

MAX_DOCUMENT_BYTES = 32 * 1024 * 1024
_MAX_REQUEST_BODY_BYTES = 32 * 1024 * 1024
_COMPACT_SENSITIVE_KEYS = {key.replace("_", "") for key in _SENSITIVE_KEYS}


def canonicalize_value(value: Any) -> str:
    """Lowercase, trim and collapse punctuation: 'Will-Codicil' -> 'will_codicil'."""
    return re.sub(r"[^a-z0-9]+", "_", str(value).strip().lower()).strip("_")


def normalize_choice(
    field: str,
    value: Any,
    allowed: Any,
    aliases: Optional[Dict[str, str]] = None,
) -> str:
    """Normalize an enum-like value or raise ValueError with a helpful hint."""
    if value is None or str(value).strip() == "":
        raise ValueError(f"{field} is required")
    candidate = canonicalize_value(value)
    aliases = aliases or {}
    if candidate in aliases:
        candidate = canonicalize_value(aliases[candidate])
    for option in allowed:
        if canonicalize_value(option) == candidate:
            return str(option)
    hint = ""
    matches = difflib.get_close_matches(candidate, [canonicalize_value(o) for o in allowed], n=1, cutoff=0.6)
    if matches:
        original = next(o for o in allowed if canonicalize_value(o) == matches[0])
        hint = f' — did you mean "{original}"?'
    raise ValueError(f'invalid {field} {value!r} (expected one of: {", ".join(allowed)})' + hint)


def require_text(field: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} is required and must be a non-empty string")
    return value.strip()


def _envelope_segment(value: str) -> str:
    envelope_id = require_text("envelope_id", value)
    if envelope_id in (".", ".."):
        raise ValueError("envelope_id must be a record identifier")
    return urllib.parse.quote(envelope_id, safe="")


def require_object(field: str, value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be a JSON object")
    return value


def _looks_like_email(value: str) -> bool:
    at = value.find("@")
    domain = value[at + 1:]
    return at > 0 and at == value.rfind("@") and "." in domain and not domain.startswith(".") and not domain.endswith(".")


def redact_kenya_pii(payload: Any, _seen: Optional[set] = None) -> Any:
    """Recursively mask Kenya PII keys and phone/email/KRA/ID patterns.

    Cyclic references and structures past the nesting limit are cleared.
    """
    if _seen is None:
        _seen = set()
    if len(_seen) >= 256:
        return None
    if isinstance(payload, dict):
        ident = id(payload)
        if ident in _seen:
            return None
        _seen.add(ident)
        try:
            out: Dict[str, Any] = {}
            for k, v in payload.items():
                if canonicalize_value(k).replace("_", "") in _COMPACT_SENSITIVE_KEYS:
                    out[k] = "[REDACTED]"
                else:
                    out[k] = redact_kenya_pii(v, _seen)
            return out
        finally:
            _seen.discard(ident)
    if isinstance(payload, (list, tuple, set)):
        ident = id(payload)
        if ident in _seen:
            return None
        _seen.add(ident)
        try:
            return [redact_kenya_pii(x, _seen) for x in payload]
        finally:
            _seen.discard(ident)
    if isinstance(payload, str):
        s = re.sub(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", "[REDACTED_EMAIL]", payload)
        s = re.sub(r"(\+?254|0)(7|1)\d{8}\b", "[REDACTED_PHONE]", s)
        s = re.sub(r"\b[AP]\d{9}[A-Z]\b", "[REDACTED_KRA_PIN]", s, flags=re.IGNORECASE)
        s = re.sub(r"\b\d{8}\b", "[REDACTED_ID]", s)
        return s
    return payload


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ComplianceVaultClient:
    """HTTP client for Kenya Compliance Vault (`kenya-compliance-vault serve`)."""

    def __init__(
        self,
        base_url: str = "http://localhost:8090",
        *,
        headers: Optional[Mapping[str, str]] = None,
        timeout: float = 15,
    ) -> None:
        if not isinstance(base_url, str) or not base_url.strip():
            raise ValueError("base_url is required")
        address = base_url.strip()
        if any(ord(char) <= 32 or ord(char) == 127 for char in address):
            raise ValueError("base_url is not a valid URL")
        try:
            parsed = urllib.parse.urlsplit(address)
            parsed.port  # Validate the port before making requests.
        except ValueError:
            raise ValueError("base_url is not a valid URL") from None
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("base_url must be an absolute http:// or https:// URL")
        if parsed.username is not None or "?" in address or "#" in address:
            raise ValueError("base_url must not contain credentials, a query, or a fragment")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be positive and finite")
        self.base_url = address.rstrip("/")
        self._headers = dict(headers or {})
        self._timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect())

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
        tenant = require_text("tenant_id", tenant_id)
        owner = require_text("owner_id", owner_id)
        name = require_text("file_name", file_name)
        if not isinstance(content, (bytes, bytearray)):
            raise ValueError("content must be bytes")
        if len(content) == 0:
            raise ValueError("document data must not be empty")
        if 4 * ((len(content) + 2) // 3) >= _MAX_REQUEST_BODY_BYTES:
            raise ValueError("document cannot fit in the 32 MiB HTTP request limit as base64")
        return self._request("POST", PREDEFINED_ROUTES["vault.documents"], {
            "tenant_id": tenant,
            "owner_id": owner,
            "category": category or "general",
            "file_name": name,
            "classification": normalize_choice("classification", classification, _CLASSIFICATIONS, _CLASSIFICATION_ALIASES),
            "data_base64": base64.b64encode(content).decode("ascii"),
        })

    def grant_consent(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        data = require_object("consent payload", payload)
        out = dict(data)
        out["subject_id"] = require_text("subject_id", data.get("subject_id"))
        out["purpose"] = require_text("purpose", data.get("purpose"))
        out["policy_version"] = require_text("policy_version", data.get("policy_version"))
        if "subject_type" in data:
            out["subject_type"] = normalize_choice("subject_type", data["subject_type"], _SUBJECT_TYPES, {"minor": "child"})
        if data.get("is_minor") is True or out.get("subject_type") == "child":
            for field in ("guardian_id", "guardian_name", "guardian_relation"):
                out[field] = require_text(field, data.get(field))
        if "lawful_basis" in data:
            out["lawful_basis"] = normalize_choice("lawful_basis", data["lawful_basis"], _LAWFUL_BASES)
        if "proof_method" in data:
            out["proof_method"] = normalize_choice("proof_method", data["proof_method"], _PROOF_METHODS)
        return self._request("POST", PREDEFINED_ROUTES["consent.grant"], out)

    def check_consent(self, tenant_id: str, subject_id: str, purpose: str) -> Dict[str, Any]:
        qs = urllib.parse.urlencode({
            "tenant_id": require_text("tenant_id", tenant_id),
            "subject_id": require_text("subject_id", subject_id),
            "purpose": require_text("purpose", purpose),
        })
        return self._request("GET", f"{PREDEFINED_ROUTES['consent.check']}?{qs}")

    def create_envelope(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        data = require_object("envelope payload", payload)
        out = dict(data)
        doc_type = canonicalize_value(data.get("document_type", ""))
        if doc_type in _DOCUMENT_TYPE_ALIASES:
            doc_type = _DOCUMENT_TYPE_ALIASES[doc_type]
        out["document_type"] = doc_type
        if doc_type in KICA_EXCLUDED_DOCUMENT_TYPES:
            raise ValueError(f"KICA §83B prohibits e-signatures on document_type={data.get('document_type')!r}")
        out["document_id"] = require_text("document_id", data.get("document_id"))
        out["title"] = require_text("title", data.get("title"))
        out["routing_mode"] = normalize_choice(
            "routing_mode", data.get("routing_mode", "sequential"), _ROUTING_MODES, _ROUTING_ALIASES,
        )
        signers = data.get("signers")
        if not isinstance(signers, (list, tuple)) or not 1 <= len(signers) <= 10:
            raise ValueError("signers must contain between 1 and 10 entries")
        normalized_signers = []
        for i, raw in enumerate(signers):
            signer = require_object(f"signers[{i}]", raw)
            item = dict(signer)
            item["name"] = require_text(f"signers[{i}].name", signer.get("name"))
            email = require_text(f"signers[{i}].email", signer.get("email"))
            if not _looks_like_email(email):
                raise ValueError(f"signers[{i}].email {email!r} is not a valid email")
            item["email"] = email
            if "verification_method" in signer:
                item["verification_method"] = normalize_choice(
                    f"signers[{i}].verification_method", signer["verification_method"],
                    _VERIFICATION_METHODS, _VERIFICATION_ALIASES,
                )
            normalized_signers.append(item)
        out["signers"] = normalized_signers
        if "fields" in data:
            if not isinstance(data["fields"], (list, tuple)):
                raise ValueError("fields must be an array")
            normalized_fields = []
            for i, raw in enumerate(data["fields"]):
                field = require_object(f"fields[{i}]", raw)
                item = dict(field)
                item["type"] = normalize_choice(
                    f"fields[{i}].type", field.get("type"), _FIELD_TYPES, _FIELD_TYPE_ALIASES,
                )
                require_text(f"fields[{i}].signer_id", field.get("signer_id"))
                normalized_fields.append(item)
            out["fields"] = normalized_fields
        return self._request("POST", PREDEFINED_ROUTES["esign.envelopes"], out)

    def send_envelope(self, tenant_id: str, envelope_id: str, actor_id: str = "api") -> Dict[str, Any]:
        tenant = require_text("tenant_id", tenant_id)
        env_id = _envelope_segment(envelope_id)
        return self._request(
            "POST",
            f"{PREDEFINED_ROUTES['esign.envelopes']}/{env_id}/send"
            f"?tenant_id={urllib.parse.quote(tenant, safe='')}",
            {"tenant_id": tenant, "actor_id": actor_id},
        )

    def sign_envelope(self, envelope_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        env_id = _envelope_segment(envelope_id)
        data = require_object("sign payload", payload)
        out = dict(data)
        out["signer_id"] = require_text("signer_id", data.get("signer_id"))
        return self._request("POST", f"{PREDEFINED_ROUTES['esign.envelopes']}/{env_id}/sign", out)

    def verify_seal(self, tenant_id: str, envelope_id: str) -> Dict[str, Any]:
        tenant = require_text("tenant_id", tenant_id)
        env_id = _envelope_segment(envelope_id)
        return self._request(
            "GET",
            f"{PREDEFINED_ROUTES['esign.envelopes']}/{env_id}/verify"
            f"?tenant_id={urllib.parse.quote(tenant, safe='')}",
        )

    def submit_dsar(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", PREDEFINED_ROUTES["dsar.submit"], require_object("DSAR payload", payload))

    def report_breach(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", PREDEFINED_ROUTES["breach.report"], require_object("breach payload", payload))

    def evaluate_transfer(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", PREDEFINED_ROUTES["transfer.evaluate"], require_object("transfer payload", payload))

    def verify_audit_chain(self, tenant_id: str = "") -> Dict[str, Any]:
        qs = f"?tenant_id={urllib.parse.quote(tenant_id, safe='')}" if tenant_id else ""
        return self._request("GET", f"{PREDEFINED_ROUTES['audit.verify']}{qs}")

    def readiness_check(self, tenant_id: str = "") -> Dict[str, Any]:
        qs = f"?tenant_id={urllib.parse.quote(tenant_id, safe='')}" if tenant_id else ""
        return self._request("GET", f"{PREDEFINED_ROUTES['vault.readiness']}{qs}")

    def run_verification(self, tenant_id: str = "python-verify") -> Dict[str, Any]:
        return self._request("POST", PREDEFINED_ROUTES["vault.verify.run"], {"tenant_id": require_text("tenant_id", tenant_id)})

    def _request(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        data = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8") if payload is not None else None
        if data is not None and len(data) > _MAX_REQUEST_BODY_BYTES:
            raise ValueError("JSON exceeds the 32 MiB HTTP request limit")
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={**self._headers, "Content-Type": "application/json", "Accept": "application/json"},
            method=method,
        )
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            with exc:
                body = exc.read(8192).decode("utf-8", errors="replace")
            raise RuntimeError(f"{method} {path.partition('?')[0]} failed ({exc.code}): {body}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"{method} {path.partition('?')[0]} failed: {exc.reason}") from exc
