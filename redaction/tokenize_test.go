package redaction

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
)

func testTokenizer(t *testing.T, ttl time.Duration) *Tokenizer {
	t.Helper()
	tk, err := NewTokenizer([]byte("0123456789abcdef0123456789abcdef"), ttl)
	if err != nil {
		t.Fatalf("NewTokenizer: %v", err)
	}
	return tk
}

func testScope() TokenScope {
	return TokenScope{TenantID: "gck", ActorID: "admin", OperationID: "op-1"}
}

func TestTokenizeRoundTrip(t *testing.T) {
	tk := testTokenizer(t, time.Minute)
	input := "Call 0712345678 or jane@example.co.ke; ID 28374651, KRA A123456789Z"
	result, err := tk.Tokenize(testScope(), input)
	if err != nil {
		t.Fatalf("Tokenize: %v", err)
	}
	if result.ID == "" || len(result.Tokens) != 4 {
		t.Fatalf("expected a handle and 4 tokens, got %q and %d", result.ID, len(result.Tokens))
	}
	for _, token := range result.Tokens {
		if !strings.HasPrefix(token, tokenPrefix) {
			t.Fatalf("token %q is not opaque", token)
		}
	}
	for _, pii := range []string{"0712345678", "jane@example.co.ke", "28374651", "A123456789Z"} {
		if strings.Contains(result.Text, pii) {
			t.Fatalf("tokenized text still contains %q", pii)
		}
	}
	restored, err := tk.Restore(result, testScope(), result.Text)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if restored != input {
		t.Fatalf("round trip mismatch:\n got %q\nwant %q", restored, input)
	}
}

func TestRestoreHandleRoundTrip(t *testing.T) {
	tk := testTokenizer(t, time.Minute)
	input := "call 0712345678 or jane@example.co.ke"
	result, err := tk.Tokenize(testScope(), input)
	if err != nil {
		t.Fatalf("Tokenize: %v", err)
	}
	restored, err := tk.RestoreHandle(result.ID, testScope(), result.Text)
	if err != nil || restored != input {
		t.Fatalf("RestoreHandle: %q, %v", restored, err)
	}
	if _, err := tk.RestoreHandle(result.ID, testScope(), result.Text); err != ErrTokenNotFound {
		t.Fatalf("handle must be single use, got %v", err)
	}
	if _, err := tk.RestoreHandle(result.ID, TokenScope{TenantID: "other", ActorID: "admin", OperationID: "op-1"}, result.Text); err != ErrTokenNotFound {
		t.Fatalf("wrong scope after consumption: %v", err)
	}
}

func TestTokenizeWithoutPIIHasNoHandle(t *testing.T) {
	tk := testTokenizer(t, time.Minute)
	result, err := tk.Tokenize(testScope(), "no sensitive identifiers here")
	if err != nil {
		t.Fatalf("Tokenize: %v", err)
	}
	if result.ID != "" || result.Text != "no sensitive identifiers here" || len(result.Tokens) != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if tk.Len() != 0 {
		t.Fatalf("expected no stored mappings, got %d", tk.Len())
	}
	restored, err := tk.Restore(result, testScope(), result.Text)
	if err != nil || restored != result.Text {
		t.Fatalf("restore of empty result: %q, %v", restored, err)
	}
}

func TestTokenizeRejectsEmptyScope(t *testing.T) {
	tk := testTokenizer(t, time.Minute)
	for _, scope := range []TokenScope{
		{ActorID: "admin", OperationID: "op-1"},
		{TenantID: "gck", OperationID: "op-1"},
		{TenantID: "gck", ActorID: "admin"},
	} {
		if _, err := tk.Tokenize(scope, "call 0712345678"); err != ErrEmptyTokenScope {
			t.Fatalf("expected ErrEmptyTokenScope for %+v, got %v", scope, err)
		}
	}
}

func TestRestoreRequiresMatchingScope(t *testing.T) {
	tk := testTokenizer(t, time.Minute)
	result, err := tk.Tokenize(testScope(), "call 0712345678")
	if err != nil {
		t.Fatalf("Tokenize: %v", err)
	}
	for name, scope := range map[string]TokenScope{
		"other tenant":    {TenantID: "other", ActorID: "admin", OperationID: "op-1"},
		"other actor":     {TenantID: "gck", ActorID: "other", OperationID: "op-1"},
		"other operation": {TenantID: "gck", ActorID: "admin", OperationID: "op-2"},
	} {
		if _, err := tk.Restore(result, scope, result.Text); err != ErrTokenScopeMismatch {
			t.Fatalf("%s: expected scope mismatch, got %v", name, err)
		}
	}
	// A failed restore must not consume the token.
	if _, err := tk.Restore(result, testScope(), result.Text); err != nil {
		t.Fatalf("restore after rejected attempts: %v", err)
	}
}

func TestRestoreIsSingleUse(t *testing.T) {
	tk := testTokenizer(t, time.Minute)
	result, err := tk.Tokenize(testScope(), "jane@example.co.ke")
	if err != nil {
		t.Fatalf("Tokenize: %v", err)
	}
	if _, err := tk.Restore(result, testScope(), result.Text); err != nil {
		t.Fatalf("first Restore: %v", err)
	}
	if _, err := tk.Restore(result, testScope(), result.Text); err != ErrTokenNotFound {
		t.Fatalf("replayed Restore: expected ErrTokenNotFound, got %v", err)
	}
}

func TestTokenizerEnforcesInputMappingAndOutputLimits(t *testing.T) {
	tk := testTokenizer(t, time.Minute)
	if _, err := tk.Tokenize(testScope(), strings.Repeat("x", MaxTokenTextBytes+1)); err != ErrTokenTextTooLarge {
		t.Fatalf("tokenization text limit: %v", err)
	}
	if _, err := tk.Tokenize(testScope(), strings.Repeat("0712345678 ", maxTokenMatches+1)); err != ErrTooManyTokens {
		t.Fatalf("token mapping limit: %v", err)
	}
	if tk.Len() != 0 {
		t.Fatal("rejected requests created token mappings")
	}
	original := strings.Repeat("x", 250) + "@test.invalid"
	value, err := tk.Tokenize(testScope(), original)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tk.RestoreHandle(value.ID, testScope(), strings.Repeat(value.Text+" ", 300)); err != ErrTokenTextTooLarge {
		t.Fatalf("restoration output limit: %v", err)
	}
}

func TestRestoreRejectsUnknownAndTamperedHandles(t *testing.T) {
	tk := testTokenizer(t, time.Minute)
	result, err := tk.Tokenize(testScope(), "call 0712345678")
	if err != nil {
		t.Fatalf("Tokenize: %v", err)
	}
	unknown := result
	unknown.ID = "unknown-handle"
	if _, err := tk.Restore(unknown, testScope(), unknown.Text); err != ErrTokenNotFound {
		t.Fatalf("unknown handle: expected ErrTokenNotFound, got %v", err)
	}
	tampered := result
	tampered.Tokens = append([]string(nil), result.Tokens...)
	tampered.Tokens[0] = tokenPrefix + "not-a-real-token" + tokenSuffix
	if _, err := tk.Restore(tampered, testScope(), tampered.Text); err != ErrTokenNotFound {
		t.Fatalf("tampered token: expected ErrTokenNotFound, got %v", err)
	}
}

func TestTokenExpiryAndPurge(t *testing.T) {
	tk := testTokenizer(t, 50*time.Millisecond)
	now := time.Now()
	tk.now = func() time.Time { return now }
	result, err := tk.Tokenize(testScope(), "call 0712345678")
	if err != nil {
		t.Fatalf("Tokenize: %v", err)
	}
	if tk.Len() != 1 {
		t.Fatalf("expected one live token, got %d", tk.Len())
	}
	now = now.Add(time.Second)
	if _, err := tk.Restore(result, testScope(), result.Text); err != ErrTokenExpired {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
	if tk.Len() != 0 {
		t.Fatalf("expired token was not purged")
	}
}

func TestPurgeRemovesOnlyExpiredMappings(t *testing.T) {
	tk := testTokenizer(t, time.Minute)
	now := time.Now()
	tk.now = func() time.Time { return now }
	first, err := tk.Tokenize(testScope(), "0712345678")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	second, err := tk.Tokenize(testScope(), "0723456789")
	if err != nil {
		t.Fatal(err)
	}
	tk.Purge()
	if tk.Len() != 1 {
		t.Fatalf("expected one live token after purge, got %d", tk.Len())
	}
	if _, err := tk.RestoreHandle(first.ID, testScope(), first.Text); err != ErrTokenNotFound {
		t.Fatalf("purged token should be gone, got %v", err)
	}
	if restored, err := tk.RestoreHandle(second.ID, testScope(), second.Text); err != nil || restored != "0723456789" {
		t.Fatalf("live token was purged: %q, %v", restored, err)
	}
}

func TestTokenizerKeyValidation(t *testing.T) {
	for _, key := range [][]byte{nil, make([]byte, 16), make([]byte, 33)} {
		if _, err := NewTokenizer(key, time.Minute); err != ErrInvalidTokenizerKey {
			t.Fatalf("key of %d bytes: expected ErrInvalidTokenizerKey, got %v", len(key), err)
		}
	}
	key, err := crypto.GenerateAESKey()
	if err != nil {
		t.Fatalf("GenerateAESKey: %v", err)
	}
	if _, err := NewTokenizer(key, 0); err != nil {
		t.Fatalf("default TTL with valid key: %v", err)
	}
}

func TestTokenizerIsRandomAndConcurrentSafe(t *testing.T) {
	tk := testTokenizer(t, time.Minute)
	text := "call 0712345678 or jane@example.co.ke"
	first, err := tk.Tokenize(testScope(), text)
	if err != nil {
		t.Fatalf("first Tokenize: %v", err)
	}
	second, err := tk.Tokenize(testScope(), text)
	if err != nil {
		t.Fatalf("second Tokenize: %v", err)
	}
	if first.ID == second.ID || strings.Join(first.Tokens, "") == strings.Join(second.Tokens, "") {
		t.Fatal("tokens must be random and non-reusable")
	}

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := tk.Tokenize(testScope(), text)
			if err != nil {
				errs <- err
				return
			}
			restored, err := tk.Restore(result, testScope(), result.Text)
			if err != nil {
				errs <- err
				return
			}
			if restored != text {
				errs <- errors.New("restored text does not match input")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent tokenize/restore: %v", err)
	}
	if _, err := tk.Restore(first, testScope(), first.Text); err != nil {
		t.Fatalf("original handle should still be live: %v", err)
	}
}
