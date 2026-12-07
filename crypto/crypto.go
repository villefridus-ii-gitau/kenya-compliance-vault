// Package crypto provides cryptographic primitives for Kenya Compliance Vault:
//   - AES-256-GCM authenticated encryption at rest for vaulted documents
//   - Ed25519 digital signatures & verification for KICA Section 83P advanced e-signatures
//   - SHA-256 integrity hashing and cryptographically random tokens/IDs
//   - Constant-time HMAC-SHA256 webhook signing and verification (SignuDoc compatible)
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidKeySize is returned when an AES key is not 32 bytes (AES-256).
var ErrInvalidKeySize = errors.New("AES-256 key must be exactly 32 bytes")

// ErrCiphertextTooShort is returned when encrypted payload is malformed or truncated.
var ErrCiphertextTooShort = errors.New("ciphertext shorter than AES-GCM nonce")

// ErrInvalidSigningKey is returned when an Ed25519 signing key has the wrong
// size or when the supplied public key does not match the private key.
var ErrInvalidSigningKey = errors.New("invalid Ed25519 signing key")

// ErrTokenTooLarge is returned when a requested random token is unreasonably large.
var ErrTokenTooLarge = errors.New("requested random token is too large")

// maxTokenBytes bounds direct RandomToken calls so a typo (or hostile input)
// cannot trigger a multi-gigabyte allocation.
const maxTokenBytes = 1 << 20

// NormalizeAESKey resolves a caller-supplied AES key to its raw 32 bytes.
// A raw 32-byte key is used as-is; the common encodings people paste from
// key generators are also accepted — 64 hex characters or a 44-character
// base64 value (standard, raw, or URL-safe) decoding to 32 bytes. Anything
// else is ErrInvalidKeySize.
func NormalizeAESKey(key []byte) ([]byte, error) {
	switch len(key) {
	case 32:
		return append([]byte(nil), key...), nil
	case 64:
		if dec, err := hex.DecodeString(strings.TrimSpace(string(key))); err == nil && len(dec) == 32 {
			return dec, nil
		}
	case 43, 44: // 44 = padded base64, 43 = raw (unpadded) base64 of 32 bytes
		s := strings.TrimSpace(string(key))
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if dec, err := enc.DecodeString(s); err == nil && len(dec) == 32 {
				return dec, nil
			}
		}
	}
	return nil, fmt.Errorf("%w: got %d bytes (expected 32 raw bytes, or hex/base64 encoding of a 32-byte key)", ErrInvalidKeySize, len(key))
}

// GenerateAESKey returns a cryptographically random 32-byte AES-256 key.
func GenerateAESKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generating AES-256 key: %w", err)
	}
	return key, nil
}

// EncryptAESGCM encrypts plaintext using AES-256-GCM with a random 12-byte nonce prepended.
func EncryptAESGCM(key, plaintext []byte) ([]byte, error) {
	normalized, err := NormalizeAESKey(key)
	if err != nil {
		return nil, err
	}
	key = normalized
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// DecryptAESGCM decrypts a ciphertext produced by EncryptAESGCM.
func DecryptAESGCM(key, ciphertext []byte) ([]byte, error) {
	normalized, err := NormalizeAESKey(key)
	if err != nil {
		return nil, err
	}
	key = normalized
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns {
		return nil, ErrCiphertextTooShort
	}
	nonce, body := ciphertext[:ns], ciphertext[ns:]
	pt, err := gcm.Open(nil, nonce, body, nil)
	if err != nil {
		return nil, fmt.Errorf("AES-GCM decryption failed: %w", err)
	}
	return pt, nil
}

// SHA256Hex returns the lowercase hexadecimal SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// RandomToken generates a URL-safe hex token of nBytes random bytes.
func RandomToken(nBytes int) (string, error) {
	if nBytes < 0 {
		return "", fmt.Errorf("token size must not be negative (got %d bytes)", nBytes)
	}
	if nBytes == 0 {
		nBytes = 24
	}
	if nBytes > maxTokenBytes {
		return "", fmt.Errorf("%w: %d bytes (maximum %d)", ErrTokenTooLarge, nBytes, maxTokenBytes)
	}
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// RandomID generates a prefixed unique identifier such as "env_a1b2c3d4...".
//
// A failure of crypto/rand is unrecoverable for a compliance system: the old
// behaviour of returning "<prefix>_fallback" could silently create colliding,
// predictable document and envelope identifiers, so it now panics instead.
// Callers that need to handle entropy failures gracefully should use
// RandomToken directly.
func RandomID(prefix string) string {
	tok, err := RandomToken(12)
	if err != nil {
		panic("crypto/rand unavailable while generating identifier: " + err.Error())
	}
	if prefix == "" {
		return tok
	}
	// Keep generated identifiers safe to embed in paths, filenames and URLs
	// even when a caller passes an untrusted prefix.
	var b strings.Builder
	for _, r := range prefix {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	clean := strings.Trim(b.String(), "_-")
	if clean == "" {
		return tok
	}
	return clean + "_" + tok
}

// HashEqual compares two hex-encoded digests (for example a signing token hash)
// in constant time, avoiding timing leaks in token checks.
func HashEqual(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}

// GenerateSigningKeyPair creates a fresh Ed25519 key pair for KICA Section 83P sealing.
func GenerateSigningKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generating Ed25519 key pair: %w", err)
	}
	return pub, priv, nil
}

// SignEd25519Checked signs payload with priv and returns a standard
// base64-encoded signature. Unlike the legacy SignEd25519 helper it reports a
// malformed key instead of panicking, so it is safe for data that came from a
// config file, HTTP request or SDK caller.
func SignEd25519Checked(priv ed25519.PrivateKey, payload []byte) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("%w: private key is %d bytes, want %d", ErrInvalidSigningKey, len(priv), ed25519.PrivateKeySize)
	}
	sig := ed25519.Sign(priv, payload)
	return base64.StdEncoding.EncodeToString(sig), nil
}

// SignEd25519 signs payload with priv and returns a standard base64-encoded signature.
// An invalid key returns an empty string (and VerifyEd25519 will reject the
// result) rather than panicking: ed25519.Sign panics on malformed keys, which a
// public library must never do because of caller-supplied configuration.
func SignEd25519(priv ed25519.PrivateKey, payload []byte) string {
	sig, err := SignEd25519Checked(priv, payload)
	if err != nil {
		return ""
	}
	return sig
}

// VerifyEd25519 verifies a base64-encoded Ed25519 signature against pub and payload.
func VerifyEd25519(pub ed25519.PublicKey, payload []byte, sigB64 string) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	rawSig, ok := decodeSignature(sigB64)
	if !ok {
		return false
	}
	return ed25519.Verify(pub, payload, rawSig)
}

// decodeSignature accepts the encodings external systems actually emit:
// standard/raw/URL-safe base64 (padded or not) and hex.
func decodeSignature(sig string) ([]byte, bool) {
	s := strings.TrimSpace(sig)
	if len(s) == ed25519.SignatureSize*2 {
		if dec, err := hex.DecodeString(s); err == nil && len(dec) == ed25519.SignatureSize {
			return dec, true
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if dec, err := enc.DecodeString(s); err == nil && len(dec) == ed25519.SignatureSize {
			return dec, true
		}
	}
	return nil, false
}

// SignWebhookHMAC computes a lowercase hex HMAC-SHA256 signature for webhook payloads.
func SignWebhookHMAC(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhookHMAC verifies an HMAC-SHA256 webhook signature in constant time,
// accepting raw hex or the common "sha256=<hex>", "sha256:<hex>" and
// "SHA256=<hex>" header spellings.
func VerifyWebhookHMAC(secret string, body []byte, sig string) bool {
	clean := strings.TrimSpace(sig)
	for _, prefix := range []string{"sha256=", "SHA256=", "Sha256=", "sha256:", "SHA256:"} {
		clean = strings.TrimPrefix(clean, prefix)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	expected := mac.Sum(nil)
	if got, err := hex.DecodeString(clean); err == nil && hmac.Equal(got, expected) {
		return true
	}
	// Some providers send the same HMAC base64-encoded instead of hex.
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if got, err := enc.DecodeString(clean); err == nil && hmac.Equal(got, expected) {
			return true
		}
	}
	return false
}
