package ingest

import (
	"context"
	"errors"
	"testing"

	"atreyu/internal/graph"
)

func TestXXERejectionAndUSReconIngestion(t *testing.T) {
	repo := graph.NewMemoryRepo()
	op, _ := repo.CreateOperation(context.Background(), "ws-default", "Recon", "Map", "quiet", 2, 100000, 20, nil)

	// 1. Malicious XXE Nmap XML MUST be blocked immediately!
	xxeXML := []byte(`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun>&xxe;</nmaprun>`)
	if _, err := IngestNmapXML(context.Background(), repo, "ws-default", xxeXML); !errors.Is(err, ErrXXEDetected) {
		t.Fatalf("SECURITY FAILURE: expected ErrXXEDetected, got %v", err)
	}

	// 2. Valid Nmap XML imports IP + open port_service cleanly
	validNmap := []byte(`<?xml version="1.0"?><nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="3000"><state state="open"/><service name="http" product="Node.js Express"/></port></ports></nmaprun></nmaprun>`)
	// Fix closing tag cleanly for strict XML decoder
	validNmap = []byte(`<?xml version="1.0"?><nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="3000"><state state="open"/><service name="http" product="Node.js Express"/></port></ports></host></nmaprun>`)
	nmapSum, err := IngestNmapXML(context.Background(), repo, "ws-default", validNmap)
	if err != nil || nmapSum.AssetsImported != 2 {
		t.Fatalf("expected 2 Nmap assets imported, got sum=%+v err=%v", nmapSum, err)
	}

	// 3. ProjectDiscovery JSONL (Subfinder + Httpx + Nuclei)
	pdJSONL := []byte(
		`{"host":"api.example.com"}` + "\n" +
			`{"url":"http://host.docker.internal:3000","status_code":200,"title":"OWASP Juice Shop","tech":["Express"]}` + "\n" +
			`{"template-id":"sqli-login","matched-at":"http://host.docker.internal:3000/rest/user/login","info":{"name":"Juice Shop Login SQLi","severity":"critical","description":"Auth bypass"}}` + "\n",
	)
	pdSum, err := IngestProjectDiscoveryJSONL(context.Background(), repo, "ws-default", op.ID, pdJSONL)
	if err != nil || pdSum.AssetsImported < 2 || pdSum.FindingsImported != 1 {
		t.Fatalf("unexpected ProjectDiscovery JSONL summary: %+v err=%v", pdSum, err)
	}
}
