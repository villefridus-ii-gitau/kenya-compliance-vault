package esign

import (
	"context"
	"errors"
	"testing"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/audit"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store/nosql"
)

func TestWebhookRequiresConfiguredSecret(t *testing.T) {
	ctx := context.Background()
	st := nosql.NewMemoryStore()
	body := []byte(`{"event":"envelope.completed","envelope_id":"env_1"}`)

	unconfigured := NewSignuDocClient(SignuDocConfig{}, st, audit.NewLogger(st))
	if _, err := unconfigured.VerifyAndIngestWebhook(ctx, "", body); !errors.Is(err, ErrWebhookNotConfigured) {
		t.Fatalf("unsigned webhook must be rejected when no secret is configured, got %v", err)
	}

	secret := "legacy_webhook_secret"
	configured := NewSignuDocClient(SignuDocConfig{WebhookSecret: secret}, st, audit.NewLogger(st))
	if _, err := configured.VerifyAndIngestWebhook(ctx, "", body); !errors.Is(err, ErrInvalidWebhookSignature) {
		t.Fatalf("missing signature must be rejected, got %v", err)
	}
	if _, err := configured.VerifyAndIngestWebhook(ctx, "sha256="+crypto.SignWebhookHMAC(secret, body), body); errors.Is(err, ErrInvalidWebhookSignature) {
		t.Fatalf("correctly signed webhook must pass HMAC verification, got %v", err)
	}
}
