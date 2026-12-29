// Package oast implements EchoPost, Atreyu's pure-stdlib Out-of-Band Application
// Security Testing (OAST) HMAC token minter and :8789 callback receiver.
//
// Security Design:
//   - Every EchoPost token embeds a 128-bit CSPRNG nonce + 64-bit HMAC-SHA256 tag
//     ("<32-hex-nonce>.<16-hex-hmac>"). Random port scanners hitting :8789 cannot
//     forge valid probe callbacks without possessing ATREYU_MASTER_KEY.
package oast

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	maxBufferedInteractions = 256
	maxCallbackBodyPreview  = 1024
)

// Interaction records a single inbound out-of-band callback caught by EchoPost (:8789).
type Interaction struct {
	Token       string    `json:"token"`
	Method      string    `json:"method"`
	Path        string    `json:"path"`
	Query       string    `json:"query"`
	RemoteIP    string    `json:"remote_ip"`
	UserAgent   string    `json:"user_agent"`
	BodyPreview string    `json:"body_preview"`
	ReceivedAt  time.Time `json:"received_at"`
}

// MintToken generates an unspoofable "<32-hex-nonce>.<16-hex-hmac>" correlation token.
func MintToken(secretKey []byte) (string, error) {
	if len(secretKey) < 16 {
		return "", errors.New("oast: secretKey must be at least 16 bytes")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	nonceHex := hex.EncodeToString(nonce[:])
	tagHex := computeTag(secretKey, nonceHex)
	return nonceHex + "." + tagHex, nil
}

// VerifyToken checks in constant time whether token was minted under secretKey.
func VerifyToken(secretKey []byte, token string) bool {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 2 || len(parts[0]) != 32 || len(parts[1]) != 16 {
		return false
	}
	expected := computeTag(secretKey, parts[0])
	return hmac.Equal([]byte(strings.ToLower(parts[1])), []byte(expected))
}

func computeTag(secretKey []byte, nonceHex string) string {
	mac := hmac.New(sha256.New, secretKey)
	mac.Write([]byte("atreyu-echopost-v1:" + nonceHex))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:8])
}

// Receiver is the bounded, thread-safe HTTP listener hosted inside atreyu-runner (:8789).
type Receiver struct {
	mu   sync.Mutex
	hits []Interaction
}

// NewReceiver creates a bounded EchoPost HTTP callback receiver.
func NewReceiver() *Receiver {
	return &Receiver{
		hits: make([]Interaction, 0, 32),
	}
}

// ServeHTTP captures callbacks sent to "/c/<token>[/...]" and returns a minimal 200 OK.
func (rec *Receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	trimmed := strings.TrimPrefix(r.URL.Path, "/c/")
	if trimmed == r.URL.Path || trimmed == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	seg := strings.SplitN(trimmed, "/", 2)[0]
	if len(seg) != 49 || !strings.Contains(seg, ".") {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, maxCallbackBodyPreview))
	_ = r.Body.Close()

	remoteIP := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remoteIP = h
	}

	hit := Interaction{
		Token:       strings.ToLower(seg),
		Method:      r.Method,
		Path:        r.URL.Path,
		Query:       r.URL.RawQuery,
		RemoteIP:    remoteIP,
		UserAgent:   r.Header.Get("User-Agent"),
		BodyPreview: string(bodyBytes),
		ReceivedAt:  time.Now().UTC(),
	}

	rec.mu.Lock()
	if len(rec.hits) >= maxBufferedInteractions {
		rec.hits = rec.hits[1:]
	}
	rec.hits = append(rec.hits, hit)
	rec.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

// Drain atomically returns and clears up to maxCount buffered callback interactions.
func (rec *Receiver) Drain(maxCount int) []Interaction {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.hits) == 0 {
		return nil
	}
	if maxCount <= 0 || maxCount >= len(rec.hits) {
		out := rec.hits
		rec.hits = nil
		return out
	}
	out := make([]Interaction, maxCount)
	copy(out, rec.hits[:maxCount])
	rec.hits = rec.hits[maxCount:]
	return out
}

// MarshalHit serializes an Interaction to JSONB-ready bytes.
func MarshalHit(h Interaction) []byte {
	b, err := json.Marshal(h)
	if err != nil {
		return []byte(`{}`)
	}
	return b
}
