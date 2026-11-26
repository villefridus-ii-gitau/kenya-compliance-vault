package crypto

import (
	"crypto/ed25519"
	"errors"
	"testing"
)

func TestInvalidKeyNeverPanics(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("SignEd25519 panicked on a malformed key: %v", r)
		}
	}()
	if got := SignEd25519(nil, []byte("payload")); got != "" {
		t.Fatalf("expected empty signature for nil key, got %q", got)
	}
	if got := SignEd25519(ed25519.PrivateKey{1, 2, 3}, []byte("payload")); got != "" {
		t.Fatalf("expected empty signature for short key, got %q", got)
	}
	if _, err := SignEd25519Checked(nil, []byte("payload")); !errors.Is(err, ErrInvalidSigningKey) {
		t.Fatalf("expected ErrInvalidSigningKey, got %v", err)
	}
	pub, _, _ := GenerateSigningKeyPair()
	if VerifyEd25519(pub, []byte("payload"), "") {
		t.Fatal("empty signature must never verify")
	}
}

func TestRandomTokenBoundsAndWebhookPrefixVariants(t *testing.T) {
	if _, err := RandomToken(1 << 30); !errors.Is(err, ErrTokenTooLarge) {
		t.Fatalf("expected ErrTokenTooLarge, got %v", err)
	}
	if tok, err := RandomToken(0); err != nil || len(tok) != 48 {
		t.Fatalf("default token length changed: %q %v", tok, err)
	}
	secret, body := "s3cret", []byte(`{"event":"x"}`)
	mac := SignWebhookHMAC(secret, body)
	for _, header := range []string{mac, "sha256=" + mac, "SHA256=" + mac, "sha256:" + mac} {
		if !VerifyWebhookHMAC(secret, body, header) {
			t.Errorf("valid signature header %q rejected", header)
		}
	}
}
