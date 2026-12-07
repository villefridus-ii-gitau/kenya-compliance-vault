import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from kenya_compliance_vault import (
    KICA_EXCLUDED_DOCUMENT_TYPES,
    PREDEFINED_ROUTES,
    ComplianceVaultClient,
    redact_kenya_pii,
)


class _RecordingHandler(BaseHTTPRequestHandler):
    requests = []

    def do_GET(self):
        _RecordingHandler.requests.append(("GET", self.path, None))
        if self.path.startswith(PREDEFINED_ROUTES["vault.health"]):
            self._send(200, {"status": "ok"})
        elif self.path.startswith(PREDEFINED_ROUTES["vault.routes"]):
            self._send(200, {"routes": [{"id": "vault.health", "path": "/health"}]})
        elif self.path.startswith(PREDEFINED_ROUTES["consent.check"]):
            self._send(200, {"valid": True})
        elif self.path.split("?", 1)[0].endswith("/verify") and "/envelopes/" in self.path:
            self._send(200, {"valid": True})
        elif self.path.startswith(PREDEFINED_ROUTES["audit.verify"]):
            self._send(200, {"valid": True, "checked": 4})
        elif self.path.startswith(PREDEFINED_ROUTES["vault.readiness"]):
            self._send(200, {"compliant": True, "score": 100})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        _RecordingHandler.requests.append(("POST", self.path, body))
        if self.path.startswith(PREDEFINED_ROUTES["esign.envelopes"]):
            self._send(201, {"id": "env_py_1", "status": "completed"})
        elif self.path.startswith(PREDEFINED_ROUTES["vault.verify.run"]):
            self._send(200, {"passed": True, "total": 10})
        else:
            self._send(201, {"id": "rec_py_1", "approved": True})

    def log_message(self, format, *args):
        return

    def _send(self, code, obj):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class TestPythonSDK(unittest.TestCase):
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

    def test_redact_kenya_pii_and_kica_exclusions(self):
        raw = {
            "national_id": "29384756",
            "phone": "+254712345678",
            "note": "Email jane@example.ke KRA A001234567B Tel 0722112233",
        }
        redacted = redact_kenya_pii(raw)
        self.assertEqual(redacted["national_id"], "[REDACTED]")
        self.assertEqual(redacted["phone"], "[REDACTED]")
        self.assertIn("[REDACTED_EMAIL]", redacted["note"])
        self.assertIn("[REDACTED_KRA_PIN]", redacted["note"])
        self.assertIn("[REDACTED_PHONE]", redacted["note"])

        client = ComplianceVaultClient(self.base_url)
        for doc_type in ("will_codicil", "negotiable_instrument", "title_deed"):
            self.assertIn(doc_type, KICA_EXCLUDED_DOCUMENT_TYPES)
            with self.assertRaises(ValueError):
                client.create_envelope({"document_type": doc_type})

    def test_client_requests(self):
        client = ComplianceVaultClient(self.base_url)
        self.assertEqual(client.health()["status"], "ok")
        self.assertEqual(len(client.list_routes()["routes"]), 1)
        self.assertEqual(client.upload_document("gck", "P1", "agree.pdf", b"%PDF")["id"], "rec_py_1")
        self.assertEqual(
            client.grant_consent({"tenant_id": "gck", "subject_id": "P1", "purpose": "care", "policy_version": "v1"})["id"],
            "rec_py_1",
        )
        self.assertTrue(client.check_consent("gck", "P1", "care")["valid"])
        self.assertEqual(
            client.create_envelope({
                "document_type": "care_agreement", "document_id": "doc_1", "title": "Care Agreement",
                "signers": [{"id": "s1", "name": "Jane", "email": "jane@example.ke"}],
            })["id"],
            "env_py_1",
        )
        self.assertEqual(client.send_envelope("gck", "env_py_1")["status"], "completed")
        self.assertEqual(client.sign_envelope("env_py_1", {"signer_id": "s1"})["status"], "completed")
        self.assertTrue(client.verify_seal("gck", "env_py_1")["valid"])
        self.assertEqual(client.submit_dsar({"tenant_id": "gck", "subject_id": "P1", "right_type": "access"})["id"], "rec_py_1")
        self.assertEqual(client.report_breach({"tenant_id": "gck", "title": "test", "description": "test breach"})["id"], "rec_py_1")
        self.assertTrue(client.evaluate_transfer({"tenant_id": "gck", "destination_country": "KE"})["approved"])
        self.assertTrue(client.verify_audit_chain("gck")["valid"])
        self.assertTrue(client.readiness_check("gck")["compliant"])
        self.assertTrue(client.run_verification("gck")["passed"])


if __name__ == "__main__":
    unittest.main()
