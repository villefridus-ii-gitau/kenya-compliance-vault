package redaction

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
)

var (
	// ErrInvalidTokenizerKey is returned when the AES-256 key is not 32 bytes.
	ErrInvalidTokenizerKey = errors.New("tokenizer key must be 32 bytes")
	// ErrEmptyTokenScope is returned when a scope field is empty.
	ErrEmptyTokenScope = errors.New("token scope requires tenant, actor and operation of 1 to 128 bytes each")
	// ErrTokenNotFound is returned for unknown, already-restored or purged tokens.
	ErrTokenNotFound = errors.New("token not found")
	// ErrTokenExpired is returned when the token lifetime has elapsed.
	ErrTokenExpired = errors.New("token expired")
	// ErrTokenScopeMismatch is returned when restoring under a different identity.
	ErrTokenScopeMismatch = errors.New("token scope mismatch")
	// ErrTokenizerFull is returned when the in-flight token table is full.
	ErrTokenizerFull = errors.New("token table is full")
	// ErrTokenTextTooLarge is returned when a tokenization input or output exceeds MaxTokenTextBytes.
	ErrTokenTextTooLarge = errors.New("tokenization text exceeds 64 KiB")
	// ErrTooManyTokens bounds the number of mappings created by one request.
	ErrTooManyTokens = errors.New("tokenization matches more than 128 values")
)

// MaxTokenTextBytes bounds both input and output of reversible tokenization.
const MaxTokenTextBytes = 64 << 10

const (
	defaultTokenTTL  = 10 * time.Minute
	maxTokenEntries  = 4096
	maxTokenMatches  = 128
	tokenPrefix      = "[PII_"
	tokenSuffix      = "]"
	tokenRandomBytes = 16
	tokenHandleBytes = 24
)

// piiTokenPattern matches the same Kenyan personal identifiers as RedactString.
var piiTokenPattern = regexp.MustCompile(
	`(?:\+?254|0)(?:7|1)\d{8}\b|[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}|(?i:\b[AP]\d{9}[A-Z]\b)|\b\d{8}\b`,
)
var tokenPlaceholderPattern = regexp.MustCompile(`\[PII_[a-f0-9]{32}\]`)

// TokenScope binds a token to the request that created it. Empty fields are
// rejected so a token can never be restored by an unrelated caller.
type TokenScope struct {
	TenantID    string
	ActorID     string
	OperationID string
}

func (s TokenScope) valid() bool {
	for _, part := range []string{s.TenantID, s.ActorID, s.OperationID} {
		if len(part) > 128 || strings.TrimSpace(part) == "" {
			return false
		}
	}
	return true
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
// configured reports whether the tokenizer is usable, so a nil receiver
// (ignored constructor error) or a zero-value Tokenizer fails loudly
// instead of silently returning clean text or panicking on PII.
func (t *Tokenizer) configured() bool {
	return t != nil && len(t.key) == 32 && t.entries != nil
}

func (t *Tokenizer) nowTime() time.Time {
	if t != nil && t.now != nil {
		return t.now()
	}
	return time.Now()
}

func NewTokenizer(key []byte, ttl time.Duration) (*Tokenizer, error) {
	normalized, err := crypto.NormalizeAESKey(key)
	if err != nil {
		return nil, ErrInvalidTokenizerKey
	}
	key = normalized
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
	if !t.configured() {
		return TokenizeResult{}, ErrInvalidTokenizerKey
	}
	if !scope.valid() {
		return TokenizeResult{}, ErrEmptyTokenScope
	}
	if len(text) > MaxTokenTextBytes {
		return TokenizeResult{}, ErrTokenTextTooLarge
	}
	matches := piiTokenPattern.FindAllStringIndex(text, maxTokenMatches+1)
	if len(matches) > maxTokenMatches {
		return TokenizeResult{}, ErrTooManyTokens
	}
	if len(matches) == 0 {
		return TokenizeResult{Scope: scope, Text: text}, nil
	}

	values := make(map[string][]byte, len(matches))
	tokens := make([]string, 0, len(matches))
	size := len(text)
	for _, match := range matches {
		size += len(tokenPrefix) + tokenRandomBytes*2 + len(tokenSuffix) - (match[1] - match[0])
	}
	if size > MaxTokenTextBytes {
		return TokenizeResult{}, ErrTokenTextTooLarge
	}
	var out strings.Builder
	out.Grow(size)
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
	if len(t.entries) >= maxTokenEntries {
		t.purgeLocked()
		if len(t.entries) >= maxTokenEntries {
			return TokenizeResult{}, ErrTokenizerFull
		}
	}
	t.entries[handle] = &tokenEntry{scope: scope, values: values, created: t.nowTime()}
	return TokenizeResult{ID: handle, Scope: scope, Text: out.String(), Tokens: tokens}, nil
}

// RestoreHandle restores text using only the opaque handle and scope. It is
// the HTTP-facing form: callers never need to see or echo the token list.
func (t *Tokenizer) RestoreHandle(id string, scope TokenScope, text string) (string, error) {
	return t.restore(id, scope, nil, text)
}

// Restore substitutes tokens with their original values. A handle can be used
// once only: the entry is deleted on success, so a replay cannot recover PII.
func (t *Tokenizer) Restore(result TokenizeResult, scope TokenScope, text string) (string, error) {
	if !t.configured() {
		return "", ErrInvalidTokenizerKey
	}
	if !scope.valid() || !result.Scope.valid() || !result.Scope.same(scope) {
		return "", ErrTokenScopeMismatch
	}
	if len(text) > MaxTokenTextBytes {
		return "", ErrTokenTextTooLarge
	}
	if result.ID == "" {
		return text, nil
	}
	return t.restore(result.ID, scope, result.Tokens, text)
}

func (t *Tokenizer) restore(id string, scope TokenScope, tokens []string, text string) (string, error) {
	if !t.configured() {
		return "", ErrInvalidTokenizerKey
	}
	if !scope.valid() {
		return "", ErrTokenScopeMismatch
	}
	if len(text) > MaxTokenTextBytes {
		return "", ErrTokenTextTooLarge
	}
	if len(id) != tokenHandleBytes*2 || len(tokens) > maxTokenMatches {
		return "", ErrTokenNotFound
	}
	values, err := t.consume(id, scope, tokens)
	if err != nil {
		return "", err
	}
	return t.restoreText(values, text)
}

func (t *Tokenizer) consume(id string, scope TokenScope, tokens []string) (map[string][]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry, ok := t.entries[id]
	if !ok {
		return nil, ErrTokenNotFound
	}
	if t.nowTime().Sub(entry.created) >= t.ttl {
		delete(t.entries, id)
		return nil, ErrTokenExpired
	}
	if !entry.scope.same(scope) {
		return nil, ErrTokenScopeMismatch
	}
	values := entry.values
	if tokens != nil {
		values = make(map[string][]byte, len(tokens))
		for _, token := range tokens {
			ciphertext, ok := entry.values[token]
			if !ok {
				return nil, ErrTokenNotFound
			}
			values[token] = ciphertext
		}
	}
	delete(t.entries, id)
	return values, nil
}

func (t *Tokenizer) restoreText(values map[string][]byte, text string) (string, error) {
	var out strings.Builder
	originals := make(map[string][]byte, len(values))
	last := 0
	for _, match := range tokenPlaceholderPattern.FindAllStringIndex(text, -1) {
		token := text[match[0]:match[1]]
		ciphertext, ok := values[token]
		if !ok {
			continue
		}
		original, ok := originals[token]
		if !ok {
			var err error
			original, err = crypto.DecryptAESGCM(t.key, ciphertext)
			if err != nil {
				return "", fmt.Errorf("decrypting token value: %w", err)
			}
			originals[token] = original
		}
		if out.Len()+match[0]-last+len(original) > MaxTokenTextBytes {
			return "", ErrTokenTextTooLarge
		}
		out.WriteString(text[last:match[0]])
		out.Write(original)
		last = match[1]
	}
	if last == 0 {
		return text, nil
	}
	if out.Len()+len(text)-last > MaxTokenTextBytes {
		return "", ErrTokenTextTooLarge
	}
	out.WriteString(text[last:])
	return out.String(), nil
}

// Purge removes expired mappings. Call it periodically when the tokenizer is
// long-lived so stale PII is not retained in memory.
func (t *Tokenizer) Purge() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.purgeLocked()
}

// Len reports the number of live token mappings.
func (t *Tokenizer) Len() int {
	if t == nil || t.entries == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.purgeLocked()
	return len(t.entries)
}

func (t *Tokenizer) purgeLocked() {
	if t.entries == nil {
		return
	}
	now := t.nowTime()
	for id, entry := range t.entries {
		if now.Sub(entry.created) >= t.ttl {
			delete(t.entries, id)
		}
	}
}
