package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"atreyu/internal/crypto"
	"atreyu/internal/db"
	"atreyu/internal/graph"
	"atreyu/internal/guard"
    "atreyu/internal/recon"
)

const (
	extTokenPrefix  = "atreyu-ext-"
	extSettingKey   = "extension_ingest_tokens"
	extHeaderEncUse = "traffic_records.sensitive_headers"
)

var sensitiveExtHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"x-csrf-token":        true,
}

// StoredExtensionToken stores ONLY the SHA-256 hash of a workspace-scoped extension token.
type StoredExtensionToken struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	WorkspaceID string `json:"workspace_id"`
	TokenSHA256 string `json:"token_sha256"`
	CreatedAt   string `json:"created_at"`
}

// ExtensionTrafficItem represents a single HTTP exchange captured by the Chrome/Edge extension.
type ExtensionTrafficItem struct {
	URL             string            `json:"url"`
	Method          string            `json:"method"`
	StatusCode      int               `json:"status_code"`
	DurationMS      int               `json:"duration_ms"`
	RequestHeaders  map[string]string `json:"request_headers"`
	RequestBody     string            `json:"request_body"`
	ResponseHeaders map[string]string `json:"response_headers"`
	ResponseBody    string            `json:"response_body"`
}

// ExtensionBatchResult summarizes accepted vs. ROE-blocked items in an ingest batch.
type ExtensionBatchResult struct {
	Accepted           int      `json:"accepted"`
	BlockedOutOfScope  int      `json:"blocked_out_of_scope"`
	BlockedReasons     []string `json:"blocked_reasons,omitempty"`
	DiscoveredAssetIDs []string `json:"discovered_asset_ids,omitempty"`
}

// SanitizeAndFilterExtensionBatch validates every captured URL against Workspace ROE
// (`guard.EvaluateTargetScope`), strips sensitive headers for AES-256-GCM sealing,
// and prepares wire-dump blobs. Pure helper also directly testable without Postgres.
func SanitizeAndFilterExtensionBatch(
	items []ExtensionTrafficItem,
	rules []guard.ScopeRule,
) ([]validatedExtItem, ExtensionBatchResult) {
	var valid []validatedExtItem
	var summary ExtensionBatchResult

	for _, raw := range items {
		allowed, reason := guard.EvaluateTargetScope(raw.URL, rules)
		if !allowed {
			summary.BlockedOutOfScope++
			if len(summary.BlockedReasons) < 10 {
				summary.BlockedReasons = append(summary.BlockedReasons, reason)
			}
			continue
		}

		u, err := url.Parse(strings.TrimSpace(raw.URL))
		if err != nil || u.Hostname() == "" {
			summary.BlockedOutOfScope++
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			summary.BlockedOutOfScope++
			continue
		}
		host, port, err := guard.ParseTargetHostPort(raw.URL)
		if err != nil {
			summary.BlockedOutOfScope++
			continue
		}

		method := strings.ToUpper(strings.TrimSpace(raw.Method))
		if method == "" {
			method = "GET"
		}
		pathAndQuery := u.Path
		if pathAndQuery == "" {
			pathAndQuery = "/"
		}
		if u.RawQuery != "" {
			pathAndQuery += "?" + u.RawQuery
		}

		sensitive := make(map[string]string)
		reqDump := formatSanitizedWireRequest(method, pathAndQuery, net.JoinHostPort(host, strconv.Itoa(port)), raw.RequestHeaders, raw.RequestBody, sensitive)
		respDump := formatSanitizedWireResponse(raw.StatusCode, raw.ResponseHeaders, raw.ResponseBody, sensitive)

		valid = append(valid, validatedExtItem{
			scheme:           scheme,
			host:             host,
			port:             port,
			method:           method,
			pathAndQuery:     pathAndQuery,
			canonicalEndpoint: fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)), u.Path),
			statusCode:       raw.StatusCode,
			durationMS:       raw.DurationMS,
			reqBytes:         []byte(reqDump),
			respBytes:        []byte(respDump),
			sensitiveHeaders: sensitive,
		})
		summary.Accepted++
	}
	return valid, summary
}

type validatedExtItem struct {
	scheme            string
	host              string
	port              int
	method            string
	pathAndQuery      string
	canonicalEndpoint string
	statusCode        int
	durationMS        int
	reqBytes          []byte
	respBytes         []byte
	sensitiveHeaders  map[string]string
}

func formatSanitizedWireRequest(method, path, hostHdr string, hdrs map[string]string, body string, sensitive map[string]string) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\n", method, path, hostHdr))
	for k, v := range hdrs {
		if strings.EqualFold(k, "host") {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if sensitiveExtHeaders[lk] {
			sensitive["req."+lk] = v
			sb.WriteString(fmt.Sprintf("%s: [ENCRYPTED_AT_REST]\r\n", k))
		} else {
			sb.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
		}
	}
	sb.WriteString("\r\n")
	if len(body) > 256*1024 {
		body = body[:256*1024]
	}
	sb.WriteString(body)
	return sb.String()
}

func formatSanitizedWireResponse(status int, hdrs map[string]string, body string, sensitive map[string]string) string {
	if status <= 0 {
		status = 200
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("HTTP/1.1 %d Captured\r\n", status))
	for k, v := range hdrs {
		lk := strings.ToLower(strings.TrimSpace(k))
		if sensitiveExtHeaders[lk] {
			sensitive["resp."+lk] = v
			sb.WriteString(fmt.Sprintf("%s: [ENCRYPTED_AT_REST]\r\n", k))
		} else {
			sb.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
		}
	}
	sb.WriteString("\r\n")
	if len(body) > 256*1024 {
		body = body[:256*1024]
	}
	sb.WriteString(body)
	return sb.String()
}

// MintExtensionToken generates a workspace-locked CSPRNG token and persists ONLY its SHA-256 hash.
func MintExtensionToken(ctx context.Context, store *db.Store, workspaceID, label string) (string, StoredExtensionToken, error) {
	if store == nil {
		return "", StoredExtensionToken{}, errors.New("database store unavailable")
	}
	var rawBytes [24]byte
	if _, err := rand.Read(rawBytes[:]); err != nil {
		return "", StoredExtensionToken{}, err
	}
	plainToken := extTokenPrefix + hex.EncodeToString(rawBytes[:])
	sum := sha256.Sum256([]byte(plainToken))

	var idBytes [8]byte
	_, _ = rand.Read(idBytes[:])
	rec := StoredExtensionToken{
		ID:          "ext-" + hex.EncodeToString(idBytes[:]),
		Label:       strings.TrimSpace(label),
		WorkspaceID: workspaceID,
		TokenSHA256: hex.EncodeToString(sum[:]),
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	if rec.Label == "" {
		rec.Label = "Chrome/Edge Session Capture"
	}

	existing := loadExtensionTokens(ctx, store)
	existing = append(existing, rec)
	blob, err := json.Marshal(existing)
	if err != nil {
		return "", StoredExtensionToken{}, err
	}

	_, err = store.Pool.Exec(
		ctx,
		`INSERT INTO system_settings (setting_key, value_json, updated_at)
		 VALUES (
		     $1,
		     $2::jsonb,
		     NOW()
		 )
		 ON CONFLICT (setting_key)
		 DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = NOW()`,
		extSettingKey,
		string(blob),
	)
	return plainToken, rec, err
}

// VerifyExtensionToken checks an "atreyu-ext-..." token in constant time and returns its bound workspace_id.
func VerifyExtensionToken(ctx context.Context, store *db.Store, rawToken string) (string, bool) {
	if store == nil || !strings.HasPrefix(rawToken, extTokenPrefix) {
		return "", false
	}
	sum := sha256.Sum256([]byte(rawToken))
	candidateHex := hex.EncodeToString(sum[:])

	for _, t := range loadExtensionTokens(ctx, store) {
		if subtle.ConstantTimeCompare([]byte(candidateHex), []byte(t.TokenSHA256)) == 1 {
			return t.WorkspaceID, true
		}
	}
	return "", false
}

func loadExtensionTokens(ctx context.Context, store *db.Store) []StoredExtensionToken {
	var raw string
	err := store.Pool.QueryRow(
		ctx,
		`SELECT value_json::text FROM system_settings WHERE setting_key = $1`,
		extSettingKey,
	).Scan(&raw)
	if err != nil {
		return nil
	}
	var list []StoredExtensionToken
	_ = json.Unmarshal([]byte(raw), &list)
	return list
}

// PersistExtensionBatch writes ROE-approved browser captures into evidence_blobs,
// traffic_records (AES-256-GCM sealed headers), and upserts discovered endpoints into assets.
func PersistExtensionBatch(
	ctx context.Context,
	store *db.Store,
	cipher *crypto.EnvelopeCipher,
	repo graph.Repository,
	workspaceID, operationID string,
	valid []validatedExtItem,
	baseResult ExtensionBatchResult,
) (ExtensionBatchResult, error) {
	var assetInputs []graph.AssetInput
	for _, it := range valid {
		reqSum := sha256.Sum256(it.reqBytes)
		reqSHA := hex.EncodeToString(reqSum[:])
		respSum := sha256.Sum256(it.respBytes)
		respSHA := hex.EncodeToString(respSum[:])

		if store != nil {
			_, _ = store.Pool.Exec(
				ctx,
				`INSERT INTO evidence_blobs (sha256_hex, media_type, compression, byte_size, content_bytes)
				 VALUES (
				     $1,
				     'application/http-request',
				     'none',
				     $2,
				     $3
				 ) ON CONFLICT (sha256_hex) DO NOTHING`,
				reqSHA,
				int64(len(it.reqBytes)),
				it.reqBytes,
			)
			_, _ = store.Pool.Exec(
				ctx,
				`INSERT INTO evidence_blobs (sha256_hex, media_type, compression, byte_size, content_bytes)
				 VALUES (
				     $1,
				     'application/http-response',
				     'none',
				     $2,
				     $3
				 ) ON CONFLICT (sha256_hex) DO NOTHING`,
				respSHA,
				int64(len(it.respBytes)),
				it.respBytes,
			)

			var opPtr *string
			if operationID != "" {
				opPtr = &operationID
			}
			var recID string
			err := store.Pool.QueryRow(
				ctx,
				`INSERT INTO traffic_records (
				     workspace_id, operation_id, capture_source, scheme, host, port,
				     method, path_and_query, status_code, duration_ms, req_blob_sha256, resp_blob_sha256
				 ) VALUES (
				     $1,
				     $2,
				     'browser_ext',
				     $3,
				     $4,
				     $5,
				     $6,
				     $7,
				     $8,
				     $9,
				     $10,
				     $11
				 ) RETURNING id::text`,
				workspaceID,
				opPtr,
				it.scheme,
				it.host,
				it.port,
				it.method,
				it.pathAndQuery,
				it.statusCode,
				it.durationMS,
				reqSHA,
				respSHA,
			).Scan(&recID)

			if err == nil && len(it.sensitiveHeaders) > 0 && cipher != nil {
				rawSens, _ := json.Marshal(it.sensitiveHeaders)
				if sealed, encErr := cipher.Encrypt(extHeaderEncUse, recID, rawSens); encErr == nil {
					_, _ = store.Pool.Exec(
						ctx,
						`UPDATE traffic_records
						 SET sensitive_headers_enc = $2
						 WHERE id = $1`,
						recID,
						sealed,
					)
				}
			}
		}

		_, _ = recon.AnalyzeAndPersistPG(ctx, store, workspaceID, operationID, "", recon.ExchangeInput{Scheme: it.scheme, Host: it.host, Port: it.port, Path: it.pathAndQuery, RawRequest: it.reqBytes, RawResponse: it.respBytes, SensitiveHeaders: it.sensitiveHeaders})
        portCopy := it.port
		assetInputs = append(assetInputs, graph.AssetInput{
			AssetType:      "endpoint",
			CanonicalValue: it.canonicalEndpoint,
			Host:           it.host,
			Port:           &portCopy,
			Fingerprint: map[string]any{
				"source": "browser_ext",
				"method": it.method,
				"status": it.statusCode,
			},
		})
	}

	if len(assetInputs) > 0 && repo != nil {
		inserted, err := repo.UpsertAssets(ctx, workspaceID, assetInputs)
		if err == nil {
			for _, a := range inserted {
				baseResult.DiscoveredAssetIDs = append(baseResult.DiscoveredAssetIDs, a.ID)
			}
		}
	}
	return baseResult, nil
}
