package esign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
)

// ErrWebhookPersistence indicates that a webhook's durable follow-up could not be stored.
var ErrWebhookPersistence = errors.New("could not persist the webhook and its follow-up")

// WebhookFollowUpKind identifies SignuDoc follow-up jobs written to the outbox.
const WebhookFollowUpKind = "esign.webhook.followup"

type webhookFollowUp struct {
	EnvelopeID string               `json:"envelope_id"`
	Status     store.EnvelopeStatus `json:"status"`
	Event      string               `json:"event"`
	BodySHA256 string               `json:"body_sha256"`
}

// VerifyAndEnqueueWebhookDelivery verifies a webhook and commits its envelope
// update and follow-up in the same transaction. Identical replays return the
// original job ID. A webhook.test delivery returns nil and an empty ID.
func (c *SignuDocClient) VerifyAndEnqueueWebhookDelivery(ctx context.Context, headers http.Header, body []byte) (*store.Envelope, string, error) {
	ctx = safeCtx(ctx)
	if c == nil {
		return nil, "", store.ErrNotConfigured
	}
	delivery, err := c.verifyWebhookDelivery(headers, body)
	if err != nil || delivery == nil {
		return nil, "", err
	}
	db, err := store.TransactionalOutbox(c.store)
	if err != nil {
		return nil, "", err
	}
	bodyHash := crypto.SHA256Hex(body)
	key := bodyHash // Exact raw-body replay for the legacy protocol.
	if delivery.id != "" {
		key = crypto.SHA256Hex([]byte("signudoc-webhook:" + delivery.id))
	}

	var env *store.Envelope
	var jobID string
	var changed bool
	err = db.InTx(ctx, func(tx store.Store) error {
		var err error
		env, err = getWebhookEnvelope(ctx, tx, delivery)
		if err != nil {
			return err
		}
		jobs, ok := tx.(interface {
			store.OutboxStore
			store.OutboxLookup
		})
		if !ok {
			return store.ErrTransactionalOutboxRequired
		}
		jobID, err = findFollowUp(ctx, jobs, env.TenantID, key, bodyHash)
		if !errors.Is(err, store.ErrOutboxNotFound) {
			return err
		}
		changed, err = applyWebhook(ctx, tx, env, delivery)
		if err != nil {
			return err
		}
		payload, err := json.Marshal(webhookFollowUp{
			EnvelopeID: env.ID, Status: env.Status, Event: delivery.event.Event, BodySHA256: bodyHash,
		})
		if err != nil {
			return err
		}
		jobID = crypto.RandomID("job")
		return jobs.EnqueueOutbox(ctx, &store.OutboxJob{
			ID: jobID, TenantID: env.TenantID, Kind: WebhookFollowUpKind, IdempotencyKey: key, Payload: payload,
		})
	})
	if errors.Is(err, store.ErrOutboxConflict) && env != nil {
		// A concurrent delivery may have committed first. The failed transaction
		// rolled back its envelope update, so check the persisted job and state.
		jobID, err = findFollowUp(ctx, db, env.TenantID, key, bodyHash)
		if err == nil {
			env, err = getWebhookEnvelope(ctx, db, delivery)
			changed = false
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrNotFound),
			errors.Is(err, errInvalidWebhookEvent), errors.Is(err, store.ErrTransactionalOutboxRequired):
		default:
			err = errors.Join(ErrWebhookPersistence, err)
		}
		return nil, "", err
	}
	if changed {
		c.auditWebhook(ctx, env, delivery.event)
	}
	return env, jobID, nil
}

func findFollowUp(ctx context.Context, jobs store.OutboxLookup, tenantID, key, bodyHash string) (string, error) {
	job, err := jobs.GetOutboxByKey(ctx, tenantID, key)
	if errors.Is(err, store.ErrOutboxNotFound) && key != bodyHash {
		// Releases before Standard Webhooks deduplication used the raw body hash.
		job, err = jobs.GetOutboxByKey(ctx, tenantID, bodyHash)
	}
	if err != nil {
		return "", err
	}
	var saved webhookFollowUp
	if job.Kind != WebhookFollowUpKind || json.Unmarshal(job.Payload, &saved) != nil {
		return "", ErrWebhookPersistence
	}
	if saved.BodySHA256 != "" && !crypto.HashEqual(saved.BodySHA256, bodyHash) {
		return "", fmt.Errorf("webhook delivery ID was already used with different content: %w", store.ErrConflict)
	}
	return job.ID, nil
}
