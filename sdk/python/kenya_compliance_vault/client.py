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
_PROOF_METHODS = ("checkbox", "esign", "paper_scan", "otp", "explicit_affirmative", "web_form", "verbal", "unspecified")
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



_DSAR_RIGHTS = ("access", "rectification", "erasure", "objection", "restriction", "portability")
_DSAR_RIGHT_ALIASES = {
    "access_request": "access", "subject_access": "access", "delete": "erasure",
    "erasure_request": "erasure", "rectify": "rectification", "correction": "rectification",
    "object": "objection", "restrict": "restriction", "portability_request": "portability",
}
_RISK_LEVELS = ("low", "medium", "high", "critical")
_RISK_LEVEL_ALIASES = {"moderate": "medium", "severe": "high", "low_risk": "low", "high_risk": "high", "critical_risk": "critical"}
_BREACH_ROLES = ("controller", "processor")
_BREACH_ROLE_ALIASES = {"data_controller": "controller", "data_processor": "processor"}
_TRANSFER_MECHANISMS = (
    "domestic", "adequate_safeguards", "standard_contractual_clauses", "binding_corporate_rules",
    "explicit_consent", "contract_necessity", "public_interest", "legal_claims",
)
_TRANSFER_MECHANISM_ALIASES = {
    "scc": "standard_contractual_clauses", "bcr": "binding_corporate_rules",
    "adequacy": "adequate_safeguards", "safeguards": "adequate_safeguards", "adequate": "adequate_safeguards",
    "explicit": "explicit_consent", "contract": "contract_necessity", "public": "public_interest", "legal": "legal_claims",
}
_COUNTRY_ALIASES = {
    "kenya": "KE", "uganda": "UG", "tanzania": "TZ", "rwanda": "RW", "burundi": "BI",
    "south_sudan": "SS", "ethiopia": "ET", "somalia": "SO", "usa": "US", "u_s_a": "US",
    "united_states": "US", "america": "US", "uk": "UK", "united_kingdom": "UK",
    "britain": "UK", "england": "UK", "germany": "DE", "france": "FR", "netherlands": "NL",
    "ireland": "IE", "india": "IN", "china": "CN", "japan": "JP", "canada": "CA",
    "australia": "AU", "uae": "AE", "united_arab_emirates": "AE", "south_africa": "ZA",
    "nigeria": "NG", "ghana": "GH", "egypt": "EG", "morocco": "MA",
}


def _reject_unknown_keys(field: str, data: Dict[str, Any], allowed: Any) -> None:
    allowed_set = set(allowed)
    for key in data:
        if key not in allowed_set:
            hint = ""
            matches = difflib.get_close_matches(str(key), sorted(allowed_set), n=1, cutoff=0.6)
            if matches:
                hint = f' — did you mean "{matches[0]}"?'
            raise ValueError(f"{field} contains unknown field {key!r}{hint} (allowed: {', '.join(sorted(allowed_set))})")


def _kica_excluded_label(doc_type: str) -> Optional[str]:
    """Mirror the server's §83B matching: singularized tokens, word rules, fuzzy."""
    tokens = [tok[:-1] if len(tok) > 3 and tok.endswith("s") and not tok.endswith("ss") else tok
              for tok in doc_type.split("_") if tok]
    singular = "_".join(tokens)
    if singular in _DOCUMENT_TYPE_ALIASES:
        singular = _DOCUMENT_TYPE_ALIASES[singular]
    if singular in KICA_EXCLUDED_DOCUMENT_TYPES or doc_type in KICA_EXCLUDED_DOCUMENT_TYPES:
        return singular
    token_set = set(tokens)
    if token_set & {"will", "codicil", "testament", "cheque", "negotiable", "promissory"}:
        return singular
    if "title" in token_set and token_set & {"deed", "document", "land", "property"}:
        return singular
    matches = difflib.get_close_matches(singular, sorted(KICA_EXCLUDED_DOCUMENT_TYPES), n=1, cutoff=0.75)
    return matches[0] if matches else None


def _normalize_category(category: Any) -> str:
    if category is None:
        return "general"
    if not isinstance(category, str):
        raise ValueError("category must be a string")
    return category.strip() or "general"


def _normalize_country(field: str, value: Any) -> str:
    text = require_text(field, value)
    code = _COUNTRY_ALIASES.get(canonicalize_value(text), text.upper())
    if len(code) != 2 or not code.isalpha() or not code.isascii():
        raise ValueError(f"{field} must be an ISO 3166-1 alpha-2 code or a known country name (got {value!r})")
    return code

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
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError("timeout must be a number of seconds")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be positive and finite")
        if headers is not None and not isinstance(headers, Mapping):
            raise ValueError("headers must be a mapping of header names to values")
        if headers is not None:
            for h_name, h_value in headers.items():
                if not isinstance(h_name, str) or not isinstance(h_value, str):
                    raise ValueError("header names and values must be strings")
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
            "category": _normalize_category(category),
            "file_name": name,
            "classification": normalize_choice("classification", classification, _CLASSIFICATIONS, _CLASSIFICATION_ALIASES),
            "data_base64": base64.b64encode(content).decode("ascii"),
        })

    def grant_consent(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        data = require_object("consent payload", payload)
        _reject_unknown_keys("consent payload", data, {
            "tenant_id", "subject_id", "subject_type", "is_minor", "guardian_id", "guardian_name",
            "guardian_relation", "purpose", "lawful_basis", "policy_version", "scope", "expires_in_days",
            "proof_ip", "proof_user_agent", "proof_method", "proof_signature", "actor_id", "metadata",
        })
        if "is_minor" in data and not isinstance(data["is_minor"], bool):
            raise ValueError("is_minor must be a boolean")
        out = dict(data)
        if "tenant_id" in data:
            out["tenant_id"] = require_text("tenant_id", data["tenant_id"])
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
        _reject_unknown_keys("envelope payload", data, {
            "tenant_id", "document_id", "title", "document_type", "routing_mode", "signers",
            "fields", "expires_days", "created_by", "metadata",
        })
        raw_doc_type = require_text("document_type", data.get("document_type"))
        doc_type = canonicalize_value(raw_doc_type)
        if doc_type in _DOCUMENT_TYPE_ALIASES:
            doc_type = _DOCUMENT_TYPE_ALIASES[doc_type]
        out["document_type"] = doc_type
        if label := _kica_excluded_label(canonicalize_value(raw_doc_type)):
            raise ValueError(f"KICA §83B prohibits e-signatures on document_type={data.get('document_type')!r} (matched excluded type {label!r})")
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
                item["signer_id"] = require_text(f"fields[{i}].signer_id", field.get("signer_id"))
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
            {"tenant_id": tenant, "actor_id": require_text("actor_id", actor_id)},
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
        data = require_object("DSAR payload", payload)
        _reject_unknown_keys("DSAR payload", data, {"tenant_id", "subject_id", "right_type", "details", "actor_id"})
        out = dict(data)
        out["tenant_id"] = require_text("tenant_id", data.get("tenant_id"))
        out["subject_id"] = require_text("subject_id", data.get("subject_id"))
        out["right_type"] = normalize_choice("right_type", data.get("right_type"), _DSAR_RIGHTS, _DSAR_RIGHT_ALIASES)
        return self._request("POST", PREDEFINED_ROUTES["dsar.submit"], out)

    def report_breach(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        data = require_object("breach payload", payload)
        _reject_unknown_keys("breach payload", data, {
            "tenant_id", "reported_by_role", "title", "description", "data_categories", "sensitive_data",
            "affected_count", "risk_level", "discovered_at", "mitigation_measures", "actor_id",
        })
        out = dict(data)
        out["tenant_id"] = require_text("tenant_id", data.get("tenant_id"))
        out["title"] = require_text("title", data.get("title"))
        out["description"] = require_text("description", data.get("description"))
        if "risk_level" in data:
            out["risk_level"] = normalize_choice("risk_level", data["risk_level"], _RISK_LEVELS, _RISK_LEVEL_ALIASES)
        if "reported_by_role" in data:
            out["reported_by_role"] = normalize_choice("reported_by_role", data["reported_by_role"], _BREACH_ROLES, _BREACH_ROLE_ALIASES)
        if "affected_count" in data:
            count = data["affected_count"]
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise ValueError("affected_count must be a non-negative integer")
        return self._request("POST", PREDEFINED_ROUTES["breach.report"], out)

    def evaluate_transfer(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        data = require_object("transfer payload", payload)
        _reject_unknown_keys("transfer payload", data, {
            "tenant_id", "source_country", "destination_country", "recipient_name", "subject_id",
            "data_categories", "sensitive_data", "mechanism", "consent_id", "dpia_id",
            "safeguards_reference", "purpose", "actor_id",
        })
        out = dict(data)
        out["tenant_id"] = require_text("tenant_id", data.get("tenant_id"))
        out["destination_country"] = _normalize_country("destination_country", data.get("destination_country"))
        if "source_country" in data and data["source_country"] is not None:
            out["source_country"] = _normalize_country("source_country", data["source_country"])
        if out["destination_country"] != "KE":
            out["recipient_name"] = require_text("recipient_name", data.get("recipient_name"))
        if "mechanism" in data and data["mechanism"] is not None:
            out["mechanism"] = normalize_choice("mechanism", data["mechanism"], _TRANSFER_MECHANISMS, _TRANSFER_MECHANISM_ALIASES)
        return self._request("POST", PREDEFINED_ROUTES["transfer.evaluate"], out)

    def verify_audit_chain(self, tenant_id: str = "") -> Dict[str, Any]:
        tenant = require_text("tenant_id", tenant_id)
        return self._request("GET", f"{PREDEFINED_ROUTES['audit.verify']}?tenant_id={urllib.parse.quote(tenant, safe='')}")

    def readiness_check(self, tenant_id: str = "") -> Dict[str, Any]:
        tenant = require_text("tenant_id", tenant_id)
        return self._request("GET", f"{PREDEFINED_ROUTES['vault.readiness']}?tenant_id={urllib.parse.quote(tenant, safe='')}")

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
                raw = resp.read()
                try:
                    return json.loads(raw.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    raise RuntimeError(
                        f"{method} {path.partition('?')[0]} failed ({resp.status}): response is not valid JSON"
                    ) from exc
        except urllib.error.HTTPError as exc:
            with exc:
                body = exc.read(8192).decode("utf-8", errors="replace")
            raise RuntimeError(f"{method} {path.partition('?')[0]} failed ({exc.code}): {body}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"{method} {path.partition('?')[0]} failed: {exc.reason}") from exc
