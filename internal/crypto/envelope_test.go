package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestEnvelopeCipherRoundTripAndAAD(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	enc, err := NewEnvelopeCipher(key)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}

	if err := enc.SelfTest(); err != nil {
		t.Fatalf("SelfTest failed: %v", err)
	}

	secret := []byte("sk-live-super-sensitive-model-key")
	ct, err := enc.Encrypt("llm_profiles.api_key", "prof-123", secret)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	got, err := enc.Decrypt("llm_profiles.api_key", "prof-123", ct)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(secret, got) {
		t.Fatalf("expected %q, got %q", secret, got)
	}

	// Cross-row swap attack MUST be rejected
	if _, err := enc.Decrypt("llm_profiles.api_key", "prof-999", ct); err == nil {
		t.Fatal("expected error on mismatched recordID AAD, got nil")
	}

	// Cross-table purpose swap attack MUST be rejected
	if _, err := enc.Decrypt("webhooks.secret", "prof-123", ct); err == nil {
		t.Fatal("expected error on mismatched purpose AAD, got nil")
	}
}
