package crypto

import (
	"bytes"
	"strings"
	"testing"
)

func TestAESGCMRoundTripAndTamperRejection(t *testing.T) {
	key, err := GenerateAESKey()
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("Kenya DPA 2019 confidential patient agreement PDF bytes")
	ct, err := EncryptAESGCM(key, plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ct, plain) {
		t.Fatalf("ciphertext must not equal plaintext")
	}
	got, err := DecryptAESGCM(key, ct)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("DecryptAESGCM failed: err=%v got=%q", err, string(got))
	}

	// Tamper one byte -> must fail authentication
	ct[len(ct)-1] ^= 0xff
	if _, err := DecryptAESGCM(key, ct); err == nil {
		t.Fatalf("expected tampered ciphertext to fail GCM verification")
	}

	// Invalid key length
	if _, err := EncryptAESGCM([]byte("short"), plain); err != ErrInvalidKeySize {
		t.Fatalf("expected ErrInvalidKeySize, got %v", err)
	}
}

func TestRandomIDAndHashEqual(t *testing.T) {
	ids := make(map[string]bool)
	for i := 0; i < 100; i++ {
		id := RandomID("doc")
		if !strings.HasPrefix(id, "doc_") || ids[id] {
			t.Fatalf("RandomID produced invalid or duplicate id %q", id)
		}
		ids[id] = true
	}
	if id := RandomID("../evil"); strings.Contains(id, "/") || strings.Contains(id, "..") {
		t.Fatalf("untrusted prefix leaked into generated ID: %q", id)
	}
	expected := SHA256Hex([]byte("token"))
	if !HashEqual(expected, expected) || HashEqual(expected, SHA256Hex([]byte("other"))) {
		t.Fatal("HashEqual must compare digests correctly")
	}
}

func TestEd25519AndWebhookHMAC(t *testing.T) {
	pub, priv, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("docSHA|transcriptSHA")
	sig := SignEd25519(priv, msg)
	if !VerifyEd25519(pub, msg, sig) {
		t.Fatalf("expected valid Ed25519 signature")
	}
	if VerifyEd25519(pub, []byte("tampered"), sig) {
		t.Fatalf("expected tampered payload to fail Ed25519 verification")
	}

	secret := "whsec_kenya_signudoc_test"
	body := []byte(`{"event":"envelope.completed","envelope_id":"env_1"}`)
	mac := SignWebhookHMAC(secret, body)
	if !VerifyWebhookHMAC(secret, body, mac) || !VerifyWebhookHMAC(secret, body, "sha256="+mac) {
		t.Fatalf("expected valid HMAC signature")
	}
	if VerifyWebhookHMAC(secret, body, "sha256=deadbeef") {
		t.Fatalf("expected invalid HMAC signature to fail")
	}
}
