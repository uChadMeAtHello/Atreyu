// Package ingest provides XXE-hardened importers for US/global industry-standard
// reconnaissance and vulnerability formats (Nmap XML, ProjectDiscovery Subfinder/
// Httpx/Nuclei JSON/JSONL, HAR v1.2, and Burp Suite XML).
package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"atreyu/internal/graph"
)

const maxIngestPayloadBytes = 4 * 1024 * 1024 // 4 MiB import limit

var (
	ErrXXEDetected = errors.New("xxe_shield: XML DOCTYPE and ENTITY declarations are strictly forbidden")
	reBrokenJSONKey = regexp.MustCompile(`"([A-Za-z0-9_\-/:.?=&]+)\r?\n\s+([A-Za-z0-9_\-/:.?=&]+)"`)
)

type IngestSummary struct {
	Format           string `json:"format"`
	AssetsImported   int    `json:"assets_imported"`
	FindingsImported int    `json:"findings_imported"`
}

func RejectXXE(raw []byte) error {
	if len(raw) > maxIngestPayloadBytes {
		return errors.New("ingest: payload exceeds 4 MiB limit")
	}
	upper := strings.ToUpper(string(raw))
	if strings.Contains(upper, "<!DOCTYPE") || strings.Contains(upper, "<!ENTITY") {
		return ErrXXEDetected
	}
	return nil
}

func Ingest(ctx context.Context, repo graph.Repository, workspaceID, operationID, format string, raw []byte) (IngestSummary, error) {
	if len(raw) > maxIngestPayloadBytes {
		return IngestSummary{}, errors.New("ingest: payload exceeds 4 MiB limit")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return IngestSummary{}, errors.New("ingest: scan payload is empty")
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "nmap_xml":
		return IngestNmapXML(ctx, repo, workspaceID, raw)
	case "pd_jsonl":
		return IngestProjectDiscoveryJSONL(ctx, repo, workspaceID, operationID, raw)
	case "har_json":
		return IngestHAR(ctx, repo, workspaceID, raw)
	case "burp_xml":
		return IngestBurpXML(ctx, repo, workspaceID, raw)
	default:
		return IngestSummary{}, fmt.Errorf("unsupported ingest format %q", format)
	}
}

func IngestNmapXML(ctx context.Context, repo graph.Repository, workspaceID string, raw []byte) (IngestSummary, error) {
	if err := RejectXXE(raw); err != nil {
		return IngestSummary{}, err
	}

	type nmapRun struct {
		Hosts []struct {
			Addresses []struct {
				Addr     string `xml:"addr,attr"`
				AddrType string `xml:"addrtype,attr"`
			} `xml:"address"`
			Hostnames struct {
				Names []struct {
					Name string `xml:"name,attr"`
				} `xml:"hostname"`
			} `xml:"hostnames"`
			Ports struct {
				PortList []struct {
					Protocol string `xml:"protocol,attr"`
					PortID   int    `xml:"portid,attr"`
					State    struct {
						State string `xml:"state,attr"`
					} `xml:"state"`
					Service struct {
						Name    string `xml:"name,attr"`
						Product string `xml:"product,attr"`
						Version string `xml:"version,attr"`
					} `xml:"service"`
				} `xml:"port"`
			} `xml:"ports"`
		} `xml:"host"`
	}

	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	dec.Entity = map[string]string{}

	var parsed nmapRun
	if err := dec.Decode(&parsed); err != nil {
		return IngestSummary{}, fmt.Errorf("nmap_xml parse error: %w", err)
	}

	var toInsert []graph.AssetInput
	for _, h := range parsed.Hosts {
		primaryHost := ""
		for _, a := range h.Addresses {
			if a.AddrType == "ipv4" || a.AddrType == "ipv6" {
				primaryHost = a.Addr
				toInsert = append(toInsert, graph.AssetInput{
					AssetType:      "ip",
					CanonicalValue: a.Addr,
					Host:           a.Addr,
				})
			}
		}
		for _, hn := range h.Hostnames.Names {
			if hn.Name != "" {
				primaryHost = strings.ToLower(hn.Name)
				toInsert = append(toInsert, graph.AssetInput{
					AssetType:      "subdomain",
					CanonicalValue: strings.ToLower(hn.Name),
					Host:           strings.ToLower(hn.Name),
				})
			}
		}
		if primaryHost == "" {
			continue
		}
		for _, p := range h.Ports.PortList {
			if p.State.State != "open" || p.PortID < 1 || p.PortID > 65535 {
				continue
			}
			portCopy := p.PortID
			canon := fmt.Sprintf("%s:%d/%s", primaryHost, p.PortID, p.Protocol)
			toInsert = append(toInsert, graph.AssetInput{
				AssetType:      "port_service",
				CanonicalValue: canon,
				Host:           primaryHost,
				Port:           &portCopy,
				Fingerprint: map[string]any{
					"service": p.Service.Name,
					"product": p.Service.Product,
					"version": p.Service.Version,
				},
			})
		}
	}

	if len(toInsert) == 0 {
		return IngestSummary{Format: "nmap_xml"}, nil
	}
	inserted, err := repo.UpsertAssets(ctx, workspaceID, toInsert)
	return IngestSummary{Format: "nmap_xml", AssetsImported: len(inserted)}, err
}

// IngestProjectDiscoveryJSONL supports single-line JSONL, multi-line pretty JSON,
// AND PDF-copied JSON streams where long keys or URLs wrapped across lines.
func IngestProjectDiscoveryJSONL(ctx context.Context, repo graph.Repository, workspaceID, operationID string, raw []byte) (IngestSummary, error) {
	cleaned := healPDFWrappedJSON(string(raw))
	dec := json.NewDecoder(strings.NewReader(cleaned))

	var assets []graph.AssetInput
	findingsCount := 0
	decodedObjects := 0

	for {
		var item struct {
			Host       string   `json:"host"`
			URL        string   `json:"url"`
			StatusCode int      `json:"status_code"`
			Title      string   `json:"title"`
			Tech       []string `json:"tech"`
			TemplateID string   `json:"template-id"`
			MatchedAt  string   `json:"matched-at"`
			MatchedAlt string   `json:"Matched"`
			Info       *struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
			} `json:"info"`
		}
		err := dec.Decode(&item)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return IngestSummary{}, fmt.Errorf("JSONL parse error (check quotes/braces): %w", err)
		}
		decodedObjects++

		if item.TemplateID != "" && item.Info != nil {
			targetURL := item.MatchedAt
			if targetURL == "" {
				targetURL = item.MatchedAlt
			}
			if targetURL == "" {
				targetURL = item.URL
			}
			var assetID string
			if targetURL != "" {
				if aIn, ok := urlToAssetInput(targetURL, "endpoint", nil); ok {
					res, uErr := repo.UpsertAssets(ctx, workspaceID, []graph.AssetInput{aIn})
					if uErr == nil && len(res) > 0 {
						assetID = res[0].ID
						assets = append(assets, aIn)
					}
				}
			}
			if operationID != "" {
				sev := normalizeSeverity(item.Info.Severity)
				_, fErr := repo.ReportFinding(ctx, graph.FindingInput{
					WorkspaceID:   workspaceID,
					OperationID:   operationID,
					AssetID:       assetID,
					Title:         fmt.Sprintf("[Nuclei:%s] %s", item.TemplateID, item.Info.Name),
					Severity:      sev,
					ProofMarkdown: fmt.Sprintf("Matched at `%s`\n\n%s", targetURL, item.Info.Description),
				})
				if fErr == nil {
					findingsCount++
				}
			}
			continue
		}

		if item.URL != "" {
			fp := map[string]any{"status_code": item.StatusCode, "title": item.Title, "tech": item.Tech}
			if aIn, ok := urlToAssetInput(item.URL, "web_app", fp); ok {
				assets = append(assets, aIn)
			}
			continue
		}

		if item.Host != "" {
			cleanHost := strings.ToLower(strings.TrimSpace(item.Host))
			assets = append(assets, graph.AssetInput{
				AssetType:      "subdomain",
				CanonicalValue: cleanHost,
				Host:           cleanHost,
			})
		}
	}

	if decodedObjects == 0 {
		return IngestSummary{}, errors.New("no valid JSON objects found in payload")
	}

	insertedCount := 0
	if len(assets) > 0 {
		ins, err := repo.UpsertAssets(ctx, workspaceID, assets)
		if err != nil {
			return IngestSummary{}, err
		}
		insertedCount = len(ins)
	}
	return IngestSummary{
		Format:           "pd_jsonl",
		AssetsImported:   insertedCount,
		FindingsImported: findingsCount,
	}, nil
}

func healPDFWrappedJSON(s string) string {
	// Strip comment lines (# ...) and rejoin tokens split across PDF hard line wraps
	var kept []string
	for _, ln := range strings.Split(s, "\n") {
		tr := strings.TrimSpace(ln)
		if tr == "" || strings.HasPrefix(tr, "#") {
			continue
		}
		kept = append(kept, tr)
	}
	joined := strings.Join(kept, "\n")
	// Heal keys or URLs split mid-token across a newline (e.g. "na\nme" -> "name")
	for i := 0; i < 3; i++ {
		joined = reBrokenJSONKey.ReplaceAllString(joined, `"$1$2"`)
	}
	// Replace remaining newlines inside JSON string values with spaces
	var out strings.Builder
	inQuotes := false
	escaped := false
	for i := 0; i < len(joined); i++ {
		ch := joined[i]
		if escaped {
			out.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			out.WriteByte(ch)
			escaped = true
			continue
		}
		if ch == '"' {
			inQuotes = !inQuotes
			out.WriteByte(ch)
			continue
		}
		if inQuotes && (ch == '\n' || ch == '\r') {
			out.WriteByte(' ')
			continue
		}
		out.WriteByte(ch)
	}
	return out.String()
}

func IngestHAR(ctx context.Context, repo graph.Repository, workspaceID string, raw []byte) (IngestSummary, error) {
	var parsed struct {
		Log struct {
			Entries []struct {
				Request struct {
					Method string `json:"method"`
					URL    string `json:"url"`
				} `json:"request"`
				Response struct {
					Status int `json:"status"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return IngestSummary{}, fmt.Errorf("har_json parse error: %w", err)
	}

	var assets []graph.AssetInput
	for _, e := range parsed.Log.Entries {
		fp := map[string]any{"method": e.Request.Method, "status": e.Response.Status}
		if aIn, ok := urlToAssetInput(e.Request.URL, "endpoint", fp); ok {
			assets = append(assets, aIn)
		}
	}
	if len(assets) == 0 {
		return IngestSummary{Format: "har_json"}, nil
	}
	ins, err := repo.UpsertAssets(ctx, workspaceID, assets)
	return IngestSummary{Format: "har_json", AssetsImported: len(ins)}, err
}

func IngestBurpXML(ctx context.Context, repo graph.Repository, workspaceID string, raw []byte) (IngestSummary, error) {
	if err := RejectXXE(raw); err != nil {
		return IngestSummary{}, err
	}
	var parsed struct {
		Items []struct {
			URL    string `xml:"url"`
			Method string `xml:"method"`
			Status int    `xml:"status"`
		} `xml:"item"`
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	dec.Entity = map[string]string{}
	if err := dec.Decode(&parsed); err != nil {
		return IngestSummary{}, fmt.Errorf("burp_xml parse error: %w", err)
	}

	var assets []graph.AssetInput
	for _, item := range parsed.Items {
		fp := map[string]any{"method": item.Method, "status": item.Status}
		if aIn, ok := urlToAssetInput(item.URL, "endpoint", fp); ok {
			assets = append(assets, aIn)
		}
	}
	if len(assets) == 0 {
		return IngestSummary{Format: "burp_xml"}, nil
	}
	ins, err := repo.UpsertAssets(ctx, workspaceID, assets)
	return IngestSummary{Format: "burp_xml", AssetsImported: len(ins)}, err
}

func urlToAssetInput(rawURL, assetType string, fp map[string]any) (graph.AssetInput, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return graph.AssetInput{}, false
	}
	host := strings.ToLower(u.Hostname())
	port := 80
	if strings.EqualFold(u.Scheme, "https") {
		port = 443
	}
	if pStr := u.Port(); pStr != "" {
		if p, err := strconv.Atoi(pStr); err == nil && p >= 1 && p <= 65535 {
			port = p
		}
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	canon := fmt.Sprintf("%s://%s%s", strings.ToLower(u.Scheme), net.JoinHostPort(host, strconv.Itoa(port)), path)
	return graph.AssetInput{
		AssetType:      assetType,
		CanonicalValue: canon,
		Host:           host,
		Port:           &port,
		Fingerprint:    fp,
	}, true
}

func normalizeSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(sev))
	default:
		return "info"
	}
}
