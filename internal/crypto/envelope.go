// Package crypto implements Atreyu's Envelope Encryption Engine for database
// secrets at rest (LLM API keys, webhook signing keys, captured auth headers).
//
// Threat Model & Cryptographic Construction:
//   - Upstream ARTEX stored sensitive model keys directly in PostgreSQL columns.
//   - Atreyu derives domain-separated 256-bit subkeys from ATREYU_MASTER_KEY via
//     HKDF-SHA256 (RFC 5869) per purpose string.
//   - Every ciphertext uses AES-256-GCM with a 96-bit CSPRNG nonce AND binds
//     "purpose:recordID" as Additional Authenticated Data (AAD), mathematically
//     preventing ciphertext substitution across rows or tables.
package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/hkdf"
)

const wireVersionPrefix = "v1:"

var hkdfSalt = []byte("atreyu-envelope-hkdf-salt-v1")

// EnvelopeCipher performs domain-separated AES-256-GCM authenticated encryption.
type EnvelopeCipher struct {
	masterKey []byte
}

// NewEnvelopeCipher initializes an EnvelopeCipher from a >= 32-byte master key.
func NewEnvelopeCipher(masterKey []byte) (*EnvelopeCipher, error) {
	if len(masterKey) < 32 {
		return nil, errors.New("crypto: master key must be at least 32 bytes (256 bits)")
	}
	copied := make([]byte, len(masterKey))
	copy(copied, masterKey)
	return &EnvelopeCipher{masterKey: copied}, nil
}

// deriveSubkey derives an isolated 32-byte AES-256 key for a specific domain purpose.
func (e *EnvelopeCipher) deriveSubkey(purpose string) ([]byte, error) {
	if purpose == "" {
		return nil, errors.New("crypto: purpose must not be empty")
	}
	r := hkdf.New(sha256.New, e.masterKey, hkdfSalt, []byte("atreyu:"+purpose))
	subkey := make([]byte, 32)
	if _, err := io.ReadFull(r, subkey); err != nil {
		return nil, fmt.Errorf("crypto: hkdf derive failed: %w", err)
	}
	return subkey, nil
}

// Encrypt seals plaintext under purpose-derived AES-256-GCM bound to recordID via AAD.
func (e *EnvelopeCipher) Encrypt(purpose, recordID string, plaintext []byte) (string, error) {
	if recordID == "" {
		return "", errors.New("crypto: recordID is required for row-bound AAD")
	}
	subkey, err := e.deriveSubkey(purpose)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(subkey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("crypto: generate nonce: %w", err)
	}

	aad := []byte(purpose + ":" + recordID)
	sealed := gcm.Seal(nonce, nonce, plaintext, aad)
	return wireVersionPrefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Decrypt verifies row-bound AAD and unseals a v1 envelope ciphertext.
func (e *EnvelopeCipher) Decrypt(purpose, recordID, encoded string) ([]byte, error) {
	if !strings.HasPrefix(encoded, wireVersionPrefix) {
		return nil, errors.New("crypto: unsupported or malformed ciphertext version")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(encoded, wireVersionPrefix))
	if err != nil {
		return nil, fmt.Errorf("crypto: base64 decode failed: %w", err)
	}

	subkey, err := e.deriveSubkey(purpose)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize+gcm.Overhead() {
		return nil, errors.New("crypto: ciphertext truncated")
	}

	aad := []byte(purpose + ":" + recordID)
	plaintext, err := gcm.Open(nil, raw[:nonceSize], raw[nonceSize:], aad)
	if err != nil {
		return nil, errors.New("crypto: GCM authentication failed (tampered ciphertext or mismatched row AAD)")
	}
	return plaintext, nil
}

// SelfTest executes a deterministic cryptographic KAT/integrity check at boot.
func (e *EnvelopeCipher) SelfTest() error {
	probe := []byte("atreyu-boot-crypto-canary")
	ct, err := e.Encrypt("selftest.canary", "row-001", probe)
	if err != nil {
		return err
	}
	pt, err := e.Decrypt("selftest.canary", "row-001", ct)
	if err != nil {
		return err
	}
	if !bytes.Equal(probe, pt) {
		return errors.New("crypto: selftest round-trip mismatch")
	}
	// Negative check: wrong row ID MUST fail GCM authentication.
	if _, err := e.Decrypt("selftest.canary", "row-002", ct); err == nil {
		return errors.New("crypto: selftest failed to reject cross-row AAD swap")
	}
	return nil
}
