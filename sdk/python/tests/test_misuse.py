import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from kenya_compliance_vault import (
    MAX_DOCUMENT_BYTES,
    ComplianceVaultClient,
    canonicalize_value,
    normalize_choice,
    redact_kenya_pii,
)


class _RecordingHandler(BaseHTTPRequestHandler):
    requests = []

    def _handle(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else None
        _RecordingHandler.requests.append((self.command, self.path, body))
        if self.path == "/prefix/health":
            self.send_response(307 if self.headers.get("Authorization") == "Bearer sdk-test-credential" else 401)
            self.send_header("Location", "/other")
            self.end_headers()
            return
        code = 422 if self.path == "/fail" else 200
        raw = json.dumps({"error": "blocked"} if code != 200 else {"id": "ok", "valid": True}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = _handle
    do_POST = _handle

    def log_message(self, format, *args):
        return


class TestPythonSDKMisuse(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _RecordingHandler.requests = []
        cls.server = HTTPServer(("127.0.0.1", 0), _RecordingHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_base_url_and_enum_helpers(self):
        for bad in ("", "   ", "localhost:8090", "ftp://example.com", "http://",
                    "https://user:secret@example.com", "https://example.com/?key=secret"):
            with self.assertRaises(ValueError):
                ComplianceVaultClient(bad)
        self.assertEqual(canonicalize_value("  Will-Codicil "), "will_codicil")
        self.assertEqual(
            normalize_choice("classification", "PHI", ["public", "personal", "sensitive_health"],
                             {"phi": "sensitive_health"}),
            "sensitive_health",
        )
        with self.assertRaisesRegex(ValueError, 'did you mean "sensitive_health"'):
            normalize_choice("classification", "sensitiv_health", ["public", "personal", "sensitive_health"])

    def test_upload_document_validation(self):
        c = ComplianceVaultClient(self.base_url)
        with self.assertRaises(ValueError):
            c.upload_document(" ", "P1", "a.pdf", b"%PDF")
        with self.assertRaises(ValueError):
            c.upload_document("gck", "P1", "", b"%PDF")
        with self.assertRaises(ValueError):
            c.upload_document("gck", "P1", "a.pdf", b"")
        with self.assertRaises(ValueError):
            c.upload_document("gck", "P1", "a.pdf", b"x" * (MAX_DOCUMENT_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "expected one of"):
            c.upload_document("gck", "P1", "a.pdf", b"%PDF", classification="top_secret")
        self.assertEqual(c.upload_document("gck", "P1", "a.pdf", b"%PDF", classification="PHI")["id"], "ok")
        last = _RecordingHandler.requests[-1][2]
        self.assertEqual(last["classification"], "sensitive_health")

    def test_envelope_validation_and_normalization(self):
        c = ComplianceVaultClient(self.base_url)
        for doc_type in ("Will Codicil", "WILL-CODICIL", "Last Will and Testament", "title deed"):
            with self.assertRaisesRegex(ValueError, "KICA"):
                c.create_envelope({
                    "document_type": doc_type, "document_id": "doc_1", "title": "x",
                    "signers": [{"name": "A", "email": "a@example.ke"}],
                })
        with self.assertRaises(ValueError):
            c.create_envelope({"document_type": "care_agreement", "document_id": "d", "title": "x", "signers": []})
        with self.assertRaises(ValueError):
            c.create_envelope({
                "document_type": "care_agreement", "document_id": "d", "title": "x",
                "signers": [{"name": "A", "email": "bad-email"}],
            })
        with self.assertRaises(ValueError):
            c.create_envelope({
                "document_type": "care_agreement", "document_id": "d", "title": "x",
                "signers": [{"name": "A", "email": "a@example.ke"}],
                "routing_mode": "paralel",
            })
        result = c.create_envelope({
            "document_type": "Care Agreement", "document_id": "d", "title": "x",
            "routing_mode": "SEQ",
            "signers": [{"name": "A", "email": "a@example.ke", "verification_method": "OTP"}],
            "fields": [{"signer_id": "s1", "type": "Sig"}],
        })
        self.assertEqual(result["id"], "ok")
        sent = _RecordingHandler.requests[-1][2]
        self.assertEqual(sent["document_type"], "care_agreement")
        self.assertEqual(sent["routing_mode"], "sequential")
        self.assertEqual(sent["signers"][0]["verification_method"], "otp")
        self.assertEqual(sent["fields"][0]["type"], "signature")

    def test_consent_guardian_and_path_escaping(self):
        c = ComplianceVaultClient(self.base_url)
        with self.assertRaises(ValueError):
            c.grant_consent({"subject_id": "P1", "purpose": "care"})
        with self.assertRaisesRegex(ValueError, "guardian_id"):
            c.grant_consent({"subject_id": "child", "purpose": "care", "policy_version": "v1", "is_minor": True})
        with self.assertRaises(ValueError):
            c.check_consent("gck", "", "care")
        with self.assertRaises(ValueError):
            c.send_envelope("gck", "  ")
        with self.assertRaises(ValueError):
            c.verify_seal("", "env_1")
        c.send_envelope("gck & co", "env/1?x")
        self.assertIn("env%2F1%3Fx/send", _RecordingHandler.requests[-1][1])
        self.assertIn("tenant_id=gck%20%26%20co", _RecordingHandler.requests[-1][1])

    def test_http_errors_are_readable(self):
        c = ComplianceVaultClient(self.base_url)
        with self.assertRaisesRegex(RuntimeError, r"\(422\).*blocked"):
            c._request("GET", "/fail")

    def test_redaction_handles_key_spellings_and_cycles(self):
        raw = {"Full Name": "Jane", "full-name": "Jane", "Phone Number": "0712345678", "note": "call 0712345678"}
        redacted = redact_kenya_pii(raw)
        self.assertEqual(redacted["Full Name"], "[REDACTED]")
        self.assertEqual(redacted["full-name"], "[REDACTED]")
        self.assertEqual(redacted["Phone Number"], "[REDACTED]")
        self.assertIn("[REDACTED_PHONE]", redacted["note"])
        cyclic = {"phone": "0712345678"}
        cyclic["self"] = cyclic
        result = redact_kenya_pii(cyclic)
        self.assertEqual(result["phone"], "[REDACTED]")
        self.assertIsNone(result["self"])

    def test_authenticated_mounted_requests_stop_at_redirects(self):
        c = ComplianceVaultClient(self.base_url + "/prefix/", headers={"Authorization": "Bearer sdk-test-credential"})
        before = len(_RecordingHandler.requests)
        with self.assertRaisesRegex(RuntimeError, r"GET /health failed \(307\)"):
            c.health()
        self.assertEqual(_RecordingHandler.requests[before:], [("GET", "/prefix/health", None)])
        with self.assertRaises(ValueError):
            c.send_envelope("gck", "..")


if __name__ == "__main__":
    unittest.main()


class TestBatch7LocalValidation(unittest.TestCase):
    def setUp(self):
        # Port 9 (discard) is unroutable/fast-refused: any local-validation
        # miss would surface as a connection RuntimeError, not ValueError.
        self.client = ComplianceVaultClient("http://127.0.0.1:9")

    def test_dsar_breach_transfer_validate_locally(self):
        with self.assertRaises(ValueError):
            self.client.submit_dsar({"tenant_id": "gck", "subject_id": "P1", "right_type": "acces"})
        with self.assertRaises(ValueError):
            self.client.submit_dsar({"tenant_id": "gck", "subject_id": "P1", "right_typ": "access"})
        with self.assertRaises(ValueError):
            self.client.submit_dsar({"right_type": "access"})
        with self.assertRaises(ValueError):
            self.client.report_breach({"tenant_id": "gck", "title": "t", "description": "d", "affected_count": -1})
        with self.assertRaises(ValueError):
            self.client.report_breach({"tenant_id": "gck", "title": "t", "description": "d", "risk_lvel": "low"})
        with self.assertRaises(ValueError):
            self.client.evaluate_transfer({"tenant_id": "gck", "destination_country": "Nowherelandia"})
        with self.assertRaises(ValueError):
            self.client.evaluate_transfer({"tenant_id": "gck", "destination_country": "US", "mechanism": "scc"})

    def test_consent_and_envelope_edges(self):
        with self.assertRaises(ValueError):
            self.client.grant_consent({"subject_id": "P1", "purpose": "x", "policy_version": "v1", "is_minor": "true"})
        with self.assertRaises(ValueError):
            self.client.grant_consent({"subject_id": "P1", "purpose": "x", "policy_version": "v1", "subject_typ": "child"})
        with self.assertRaises(ValueError):
            self.client.create_envelope({"document_type": "wills", "document_id": "d", "title": "t",
                                         "signers": [{"name": "A", "email": "a@b.co"}]})
        with self.assertRaises(ValueError):
            self.client.create_envelope({"document_id": "d", "title": "t",
                                         "signers": [{"name": "A", "email": "a@b.co"}]})
        with self.assertRaises(ValueError):
            self.client.send_envelope("gck", "env_1", actor_id="  ")
        with self.assertRaises(ValueError):
            self.client.verify_audit_chain("  ")
        with self.assertRaises(ValueError):
            ComplianceVaultClient("http://127.0.0.1:9", timeout=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ComplianceVaultClient("http://127.0.0.1:9", timeout="15")  # type: ignore[arg-type]


class TestHeaderTypes(unittest.TestCase):
    def test_non_string_header_values_rejected(self):
        with self.assertRaises(ValueError):
            ComplianceVaultClient("http://127.0.0.1:9", headers={"X-N": 1})  # type: ignore[dict-item]
