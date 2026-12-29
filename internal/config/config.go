// Package config loads and validates runtime environment configuration for Atreyu.
//
// Security Invariants:
//   - Fails closed at boot if cryptographic keys (ATREYU_MASTER_KEY, ATREYU_SESSION_KEY)
//     have fewer than 256 bits (32 bytes) of decoded entropy.
//   - Never exposes raw DSNs, tokens, or keys in string/log representations.
package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config holds validated, immutable startup parameters for atreyu-core.
type Config struct {
	ListenAddr          string
	PKIDir              string
	RunnerPingURL       string
	DatabaseURL         string
	MasterKey           []byte
	SessionKey          []byte
	BootstrapToken      string
	BasicAuthUser       string
	BasicAuthPass       string
	DefaultTaskTokens   int
	DefaultTaskTurns    int
	DefaultIntentTokens int
	DefaultIntentTurns  int
}

// Load parses environment variables and enforces strict entropy invariants.
func Load() (*Config, error) {
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dbURL == "" {
		return nil, errors.New("config: DATABASE_URL is required")
	}

	masterKey, err := decodeHexKey("ATREYU_MASTER_KEY", 32)
	if err != nil {
		return nil, err
	}

	sessionKey, err := decodeHexKey("ATREYU_SESSION_KEY", 32)
	if err != nil {
		return nil, err
	}

	bootstrapToken := strings.TrimSpace(os.Getenv("ATREYU_BOOTSTRAP_TOKEN"))
	if len(bootstrapToken) < 20 {
		return nil, errors.New("config: ATREYU_BOOTSTRAP_TOKEN must be at least 20 characters")
	}

	return &Config{
		ListenAddr:          envOr("ATREYU_CORE_ADDR", ":8787"),
		PKIDir:              envOr("ATREYU_PKI_DIR", "/pki"),
		RunnerPingURL:       envOr("ATREYU_RUNNER_URL", "https://atreyu-runner:9443/v1/ping"),
		DatabaseURL:         dbURL,
		MasterKey:           masterKey,
		SessionKey:          sessionKey,
		BootstrapToken:      bootstrapToken,
		BasicAuthUser:       strings.TrimSpace(os.Getenv("ATREYU_BASIC_AUTH_USER")),
		BasicAuthPass:       os.Getenv("ATREYU_BASIC_AUTH_PASS"),
		DefaultTaskTokens:   envInt("ATREYU_TASK_BUDGET_TOKENS", 300000),
		DefaultTaskTurns:    envInt("ATREYU_TASK_BUDGET_TURNS", 50),
		DefaultIntentTokens: envInt("ATREYU_INTENT_BUDGET_TOKENS", 80000),
		DefaultIntentTurns:  envInt("ATREYU_INTENT_BUDGET_TURNS", 10),
	}, nil
}

func decodeHexKey(envName string, minBytes int) ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv(envName))
	if raw == "" {
		return nil, fmt.Errorf("config: %s is unset (run .\\scripts\\bootstrap.ps1)", envName)
	}
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) < minBytes {
		return nil, fmt.Errorf("config: %s must be valid hex of at least %d bytes", envName, minBytes)
	}
	return b, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}
