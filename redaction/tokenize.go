// Package redaction — reversible tokenization for outbound calls.
//
// RedactString is deliberately one-way: audit evidence must never be
// reversible. Some outbound integrations (screening vendors, signing links,
// notification providers) need the original value back in the response. This
// file provides that boundary without weakening the audit path: tokens are
// random, encrypted at rest, bound to a tenant/actor/operation, short-lived,
// and single-use.
package redaction

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/mwangigitau/kenya-compliance-vault/crypto"
)

var (
	// ErrInvalidTokenizerKey is returned when the AES-256 key is not 32 bytes.
	ErrInvalidTokenizerKey = errors.New("tokenizer key must be 32 bytes")
	// ErrEmptyTokenScope is returned when a scope field is empty.
	ErrEmptyTokenScope = errors.New("token scope requires tenant, actor and operation")
	// ErrTokenNotFound is returned for unknown, already-restored or purged tokens.
	ErrTokenNotFound = errors.New("token not found")
	// ErrTokenExpired is returned when the token lifetime has elapsed.
	ErrTokenExpired = errors.New("token expired")
	// ErrTokenScopeMismatch is returned when restoring under a different identity.
	ErrTokenScopeMismatch = errors.New("token scope mismatch")
	// ErrTokenizerFull is returned when the in-flight token table is full.
	ErrTokenizerFull = errors.New("token table is full")
)

const (
	defaultTokenTTL  = 10 * time.Minute
	maxTokenEntries  = 4096
	tokenPrefix      = "[PII_"
	tokenSuffix      = "]"
	tokenRandomBytes = 16
	tokenHandleBytes = 24
)

// piiTokenPattern matches the same Kenyan personal identifiers as RedactString.
var piiTokenPattern = regexp.MustCompile(
	`(?:\+?254|0)(?:7|1)\d{8}\b|[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}|(?i:\b[AP]\d{9}[A-Z]\b)|\b\d{8}\b`,
)

// TokenScope binds a token to the request that created it. Empty fields are
// rejected so a token can never be restored by an unrelated caller.
type TokenScope struct {
	TenantID    string
	ActorID     string
	OperationID string
}

func (s TokenScope) valid() bool {
	return s.TenantID != "" && s.ActorID != "" && s.OperationID != ""
}

func (s TokenScope) same(other TokenScope) bool {
	return crypto.HashEqual(s.TenantID, other.TenantID) &&
		crypto.HashEqual(s.ActorID, other.ActorID) &&
		crypto.HashEqual(s.OperationID, other.OperationID)
}

// TokenizeResult is the tokenized text plus an opaque handle. The handle is
// safe to pass alongside a request but must not be logged with PII.
type TokenizeResult struct {
	ID     string
	Scope  TokenScope
	Text   string
	Tokens []string
}

type tokenEntry struct {
	scope   TokenScope
	values  map[string][]byte // token -> AES-GCM encrypted original
	created time.Time
}

// Tokenizer holds encrypted, short-lived, single-use token mappings in memory.
// It is safe for concurrent use.
type Tokenizer struct {
	mu      sync.Mutex
	key     []byte
	ttl     time.Duration
	now     func() time.Time
	entries map[string]*tokenEntry
}

// NewTokenizer creates a tokenizer with the supplied AES-256 key and TTL.
// A non-positive TTL uses the ten-minute default.
func NewTokenizer(key []byte, ttl time.Duration) (*Tokenizer, error) {
	if len(key) != 32 {
		return nil, ErrInvalidTokenizerKey
	}
	if ttl <= 0 {
		ttl = defaultTokenTTL
	}
	return &Tokenizer{
		key:     append([]byte(nil), key...),
		ttl:     ttl,
		now:     time.Now,
		entries: make(map[string]*tokenEntry),
	}, nil
}

// Tokenize replaces detected PII in text with random opaque tokens. Text
// without PII is returned unchanged and produces no stored mapping.
func (t *Tokenizer) Tokenize(scope TokenScope, text string) (TokenizeResult, error) {
	if !scope.valid() {
		return TokenizeResult{}, ErrEmptyTokenScope
	}
	matches := piiTokenPattern.FindAllStringIndex(text, -1)
	if len(matches) == 0 {
		return TokenizeResult{Scope: scope, Text: text}, nil
	}

	values := make(map[string][]byte, len(matches))
	tokens := make([]string, 0, len(matches))
	var out strings.Builder
	out.Grow(len(text) + len(matches)*16)
	last := 0
	for _, match := range matches {
		original := text[match[0]:match[1]]
		random, err := crypto.RandomToken(tokenRandomBytes)
		if err != nil {
			return TokenizeResult{}, fmt.Errorf("generating token: %w", err)
		}
		token := tokenPrefix + random + tokenSuffix
		ciphertext, err := crypto.EncryptAESGCM(t.key, []byte(original))
		if err != nil {
			return TokenizeResult{}, fmt.Errorf("encrypting token value: %w", err)
		}
		values[token] = ciphertext
		tokens = append(tokens, token)
		out.WriteString(text[last:match[0]])
		out.WriteString(token)
		last = match[1]
	}
	out.WriteString(text[last:])

	handle, err := crypto.RandomToken(tokenHandleBytes)
	if err != nil {
		return TokenizeResult{}, fmt.Errorf("generating token handle: %w", err)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	t.purgeLocked()
	if len(t.entries) >= maxTokenEntries {
		return TokenizeResult{}, ErrTokenizerFull
	}
	t.entries[handle] = &tokenEntry{scope: scope, values: values, created: t.now()}
	return TokenizeResult{ID: handle, Scope: scope, Text: out.String(), Tokens: tokens}, nil
}

// RestoreHandle restores text using only the opaque handle and scope. It is
// the HTTP-facing form: callers never need to see or echo the token list.
func (t *Tokenizer) RestoreHandle(id string, scope TokenScope, text string) (string, error) {
	if !scope.valid() {
		return "", ErrTokenScopeMismatch
	}
	t.mu.Lock()
	entry, ok := t.entries[id]
	if !ok {
		t.mu.Unlock()
		return "", ErrTokenNotFound
	}
	if t.now().Sub(entry.created) >= t.ttl {
		delete(t.entries, id)
		t.mu.Unlock()
		return "", ErrTokenExpired
	}
	if !entry.scope.same(scope) {
		t.mu.Unlock()
		return "", ErrTokenScopeMismatch
	}
	delete(t.entries, id)
	t.mu.Unlock()

	tokens := make([]string, 0, len(entry.values))
	for token := range entry.values {
		tokens = append(tokens, token)
	}
	return t.restoreWithEntry(entry, tokens, text)
}

// Restore substitutes tokens with their original values. A handle can be used
// once only: the entry is deleted on success, so a replay cannot recover PII.
func (t *Tokenizer) Restore(result TokenizeResult, scope TokenScope, text string) (string, error) {
	if !scope.valid() || !result.Scope.valid() || !result.Scope.same(scope) {
		return "", ErrTokenScopeMismatch
	}
	if result.ID == "" {
		return text, nil
	}

	t.mu.Lock()
	entry, ok := t.entries[result.ID]
	if !ok {
		t.mu.Unlock()
		return "", ErrTokenNotFound
	}
	if t.now().Sub(entry.created) >= t.ttl {
		delete(t.entries, result.ID)
		t.mu.Unlock()
		return "", ErrTokenExpired
	}
	if !entry.scope.same(scope) {
		t.mu.Unlock()
		return "", ErrTokenScopeMismatch
	}
	delete(t.entries, result.ID)
	t.mu.Unlock()

	return t.restoreWithEntry(entry, result.Tokens, text)
}

func (t *Tokenizer) restoreWithEntry(entry *tokenEntry, tokens []string, text string) (string, error) {
	out := text
	for _, token := range tokens {
		ciphertext, exists := entry.values[token]
		if !exists {
			return "", ErrTokenNotFound
		}
		original, err := crypto.DecryptAESGCM(t.key, ciphertext)
		if err != nil {
			return "", fmt.Errorf("decrypting token value: %w", err)
		}
		out = strings.ReplaceAll(out, token, string(original))
	}
	return out, nil
}

// Purge removes expired mappings. Call it periodically when the tokenizer is
// long-lived so stale PII is not retained in memory.
func (t *Tokenizer) Purge() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.purgeLocked()
}

// Len reports the number of live token mappings.
func (t *Tokenizer) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.purgeLocked()
	return len(t.entries)
}

func (t *Tokenizer) purgeLocked() {
	now := t.now()
	for id, entry := range t.entries {
		if now.Sub(entry.created) >= t.ttl {
			delete(t.entries, id)
		}
	}
}
