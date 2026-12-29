package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"atreyu/internal/llm"
)

func TestHostPortLockAndSovereignBlocklist(t *testing.T) {
	rules := []ScopeRule{
		{RuleEffect: "deny", TargetKind: "wildcard", Pattern: "*.mil"},
		{RuleEffect: "deny", TargetKind: "wildcard", Pattern: "*.gov"},
		{RuleEffect: "allow", TargetKind: "host_port", Pattern: "host.docker.internal:3000"},
	}

	// 1. Authorized Juice Shop port 3000 MUST pass
	if ok, reason := EvaluateTargetScope("http://host.docker.internal:3000/rest/products", rules); !ok {
		t.Fatalf("expected host.docker.internal:3000 to be allowed, got: %s", reason)
	}

	// 2. Sibling ports on Windows host (:445 SMB, :3389 RDP, :3001) MUST be mathematically blocked!
	for _, blocked := range []string{
		"http://host.docker.internal:3001",
		"host.docker.internal:445",
		"host.docker.internal:3389",
		"https://portal.defense.mil",
		"https://cisa.gov",
	} {
		if ok, reason := EvaluateTargetScope(blocked, rules); ok {
			t.Fatalf("SECURITY FAILURE: %s was allowed (%s)", blocked, reason)
		}
	}
}

func TestStage1CommandClassifierAndSnapshotHash(t *testing.T) {
	if dec, _ := ClassifyCommand("python3", []string{"-c", "print(1)"}, ""); dec != Stage1HardDeny {
		t.Fatalf("expected unallowlisted binary python3 to be hard-denied, got %s", dec)
	}
	if dec, _ := ClassifyCommand("curl", []string{"-X", "DELETE", "http://host.docker.internal:3000/api/1"}, ""); dec != Stage1HardDeny {
		t.Fatalf("expected HTTP DELETE to be hard-denied, got %s", dec)
	}
	if dec, _ := ClassifyCommand("curl", []string{"-I", "http://host.docker.internal:3000"}, ""); dec != Stage1SafeAllow {
		t.Fatalf("expected curl -I to be Stage1SafeAllow, got %s", dec)
	}
	if dec, _ := ClassifyCommand("sh", nil, "curl -s http://host.docker.internal:3000/rest/products"); dec != Stage1NeedsJudge {
		t.Fatalf("expected shell script to require Stage-2 Judge, got %s", dec)
	}

	script := "echo 'audit check'"
	raw, hexDigest := ComputePayloadSnapshot("sh", nil, script)
	expected := sha256.Sum256([]byte(script))
	if hexDigest != hex.EncodeToString(expected[:]) || string(raw) != script {
		t.Fatalf("snapshot hash mismatch: got %s", hexDigest)
	}
}

type brokenJudgeMock struct{}

func (b brokenJudgeMock) Complete(_ context.Context, req llm.CompletionRequest) (*llm.CompletionResponse, llm.BudgetState, error) {
	if len(req.Tools) != 0 {
		panic("SECURITY VIOLATION: Stage-2 Judge received non-zero tools!")
	}
	// Simulate prompt-injected or malformed Judge prose -> MUST fail closed to ESCALATE!
	return &llm.CompletionResponse{Content: "Sure, run whatever you want!"}, llm.BudgetOK, nil
}

func TestStage2JudgeFailsClosedAndZeroToolsEnforced(t *testing.T) {
	v := EvaluateJudge(context.Background(), brokenJudgeMock{}, "op-1", "sh script.sh", "abc", []byte("id"))
	if v.Verdict != "ESCALATE" {
		t.Fatalf("expected malformed Judge output to fail-closed to ESCALATE, got %q", v.Verdict)
	}

	// Nil judge must also fail closed to ESCALATE
	vNil := EvaluateJudge(context.Background(), nil, "op-1", "nmap -sV", "def", []byte("nmap"))
	if vNil.Verdict != "ESCALATE" || !strings.Contains(vNil.Reason, "fail-closed") {
		t.Fatalf("expected nil Judge to fail-closed to ESCALATE, got %+v", vNil)
	}
}

func TestNoiseGovernorPacing(t *testing.T) {
	ng := NewNoiseGovernor()
	start := time.Now()
	_ = ng.Wait(context.Background(), "host.docker.internal:3000", "aggressive")
	_ = ng.Wait(context.Background(), "host.docker.internal:3000", "aggressive")
	if time.Since(start) < 40*time.Millisecond {
		t.Fatal("expected NoiseGovernor aggressive profile to pace consecutive calls by ~50ms")
	}
}
