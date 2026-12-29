package webui

import (
	"io/fs"
	"strings"
	"testing"
)

func TestEmbeddedSPADistContainsIndexHTML(t *testing.T) {
	sub, err := DistFS()
	if err != nil {
		t.Fatalf("DistFS failed: %v", err)
	}
	raw, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		t.Fatalf("missing embedded index.html: %v", err)
	}
	if !strings.Contains(strings.ToUpper(string(raw)), "ATREYU") {
		t.Fatalf("unexpected index.html content: %s", string(raw))
	}
}
