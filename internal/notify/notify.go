// Package notify dispatches secret-redacted, SSRF-hardened outbound alerts to
// US/standard enterprise channels (Slack, Microsoft Teams, Discord, PagerDuty
// Events v2, and HMAC-SHA256 Signed Webhooks) — replacing upstream ARTEX's
// DingTalk, Feishu, and WeCom integrations.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"atreyu/internal/llm"
)

// ChannelKind enumerates supported US/standard outbound notification formats.
type ChannelKind string

const (
	ChannelWebhookHMAC ChannelKind = "webhook_hmac"
	ChannelSlack       ChannelKind = "slack"
	ChannelTeams       ChannelKind = "teams"
	ChannelDiscord     ChannelKind = "discord"
	ChannelPagerDuty   ChannelKind = "pagerduty"
)

// AlertConfig defines a destination webhook endpoint and optional signing secret.
type AlertConfig struct {
	Channel          ChannelKind `json:"channel"`
	WebhookURL       string      `json:"webhook_url"`
	SigningSecret    string      `json:"signing_secret,omitempty"`
	RoutingKey       string      `json:"routing_key,omitempty"` // PagerDuty v2 integration key
	AllowPinnedLocal bool        `json:"allow_pinned_local,omitempty"`
}

// AlertEvent represents a security finding or operational state alert.
type AlertEvent struct {
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	WorkspaceID string `json:"workspace_id"`
	Summary     string `json:"summary"`
}

// ComputeHMACSignature returns "sha256=<hex>" for webhook authenticity verification.
func ComputeHMACSignature(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Dispatch formats, scrubs secrets, signs, and delivers ev over an SSRF-hardened client.
func Dispatch(ctx context.Context, cfg AlertConfig, ev AlertEvent) (int, error) {
	client, err := llm.NewHardenedHTTPClient(cfg.WebhookURL, cfg.AllowPinnedLocal, 10*time.Second)
	if err != nil {
		return 0, err
	}

	cleanTitle := llm.ScrubString(ev.Title, cfg.SigningSecret, cfg.RoutingKey)
	cleanSummary := llm.ScrubString(ev.Summary, cfg.SigningSecret, cfg.RoutingKey)
	sevUpper := strings.ToUpper(strings.TrimSpace(ev.Severity))
	if sevUpper == "" {
		sevUpper = "INFO"
	}

	var payload any
	switch cfg.Channel {
	case ChannelSlack:
		payload = map[string]any{
			"text": fmt.Sprintf("*[ATREYU // %s]* %s\n%s", sevUpper, cleanTitle, cleanSummary),
		}
	case ChannelTeams:
		payload = map[string]any{
			"@type":      "MessageCard",
			"@context":   "http://schema.org/extensions",
			"summary":    cleanTitle,
			"themeColor": "C89B3C",
			"title":      fmt.Sprintf("[ATREYU // %s] %s", sevUpper, cleanTitle),
			"text":       cleanSummary,
		}
	case ChannelDiscord:
		payload = map[string]any{
			"content": fmt.Sprintf("**[ATREYU // %s]** %s — %s", sevUpper, cleanTitle, cleanSummary),
		}
	case ChannelPagerDuty:
		if strings.TrimSpace(cfg.RoutingKey) == "" {
			return 0, errors.New("pagerduty requires routing_key")
		}
		pdSev := "info"
		if sevUpper == "CRITICAL" || sevUpper == "HIGH" || sevUpper == "WARNING" {
			pdSev = strings.ToLower(sevUpper)
		}
		payload = map[string]any{
			"routing_key":  cfg.RoutingKey,
			"event_action": "trigger",
			"payload": map[string]any{
				"summary":  cleanTitle,
				"source":   "atreyu-control-plane",
				"severity": pdSev,
				"custom_details": map[string]string{
					"workspace_id": ev.WorkspaceID,
					"details":      cleanSummary,
				},
			},
		}
	case ChannelWebhookHMAC:
		payload = map[string]any{
			"application":  "Atreyu",
			"severity":     sevUpper,
			"title":        cleanTitle,
			"workspace_id": ev.WorkspaceID,
			"summary":      cleanSummary,
			"timestamp":    time.Now().UTC().Format(time.RFC3339),
		}
	default:
		return 0, fmt.Errorf("unsupported notification channel %q", cfg.Channel)
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.WebhookURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Atreyu-Security-Notifier/1.0")
	if strings.TrimSpace(cfg.SigningSecret) != "" {
		req.Header.Set("X-Atreyu-Signature-256", ComputeHMACSignature(cfg.SigningSecret, bodyBytes))
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return resp.StatusCode, fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}
