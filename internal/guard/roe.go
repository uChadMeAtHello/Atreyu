// Package guard implements Atreyu's Fail-Closed 3-Stage Interception Pipeline:
//   - Stage 1: Deterministic ROE (strict host:port lock + .mil/.gov/.edu blocklists + argv gate)
//   - Stage 2: Zero-Tool LLM Judge with immutable SHA-256 script snapshot
//   - Stage 3: Fail-Closed Human Approval Queue + Adaptive Target Noise Governor
package guard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// ScopeRule mirrors scope_rules rows in PostgreSQL 16.
type ScopeRule struct {
	ID         string `json:"id"`
	RuleEffect string `json:"rule_effect"` // "allow" | "deny"
	TargetKind string `json:"target_kind"` // "host_port" | "domain" | "wildcard" | "cidr"
	Pattern    string `json:"pattern"`
	PortLock   *int   `json:"port_lock,omitempty"`
	Notes      string `json:"notes"`
}

// Stage1Decision classifies the deterministic Stage-1 filter outcome.
type Stage1Decision string

const (
	Stage1SafeAllow  Stage1Decision = "safe_allow"
	Stage1NeedsJudge Stage1Decision = "needs_judge"
	Stage1HardDeny   Stage1Decision = "hard_deny"
)

var allowedRunnerBinaries = map[string]bool{
	"curl":  true,
	"nmap":  true,
	"dig":   true,
	"whois": true,
	"jq":    true,
	"nc":    true,
	"sh":    true,
}

var destructiveTokens = []string{
	"rm -rf", "mkfs", "shutdown", "reboot", "dd if=", ":(){",
	"--flood", "--script=dos", "--script dos", "DROP TABLE", "TRUNCATE ",
}

// ParseTargetHostPort extracts normalized lowercase host and explicit port (1..65535)
// from either a URL ("http://host.docker.internal:3000/api") or "host:port".
func ParseTargetHostPort(raw string) (string, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, errors.New("target is empty")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return "", 0, errors.New("invalid target URL")
		}
		portStr := u.Port()
		if portStr == "" {
			switch strings.ToLower(u.Scheme) {
			case "https":
				portStr = "443"
			case "http":
				portStr = "80"
			default:
				return "", 0, errors.New("explicit port required for non-http(s) scheme")
			}
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, errors.New("port out of range")
		}
		return strings.ToLower(u.Hostname()), p, nil
	}

	h, pStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, errors.New("target must include explicit port (host:port or http(s)://host:port)")
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, errors.New("port out of range")
	}
	return strings.ToLower(h), p, nil
}

// EvaluateTargetScope enforces:
//   1. Unconditional US Sovereign TLD blocklist (.mil, .gov, .edu)
//   2. Explicit deny rules (always override allow rules)
//   3. Explicit allow rules + port_lock enforcement (default-deny if unmatched!)
func EvaluateTargetScope(target string, rules []ScopeRule) (bool, string) {
	host, port, err := ParseTargetHostPort(target)
	if err != nil {
		return false, "invalid target format: " + err.Error()
	}

	// 1. Unconditional US Sovereign Safeguard
	for _, tld := range []string{".mil", ".gov", ".edu"} {
		if host == tld[1:] || strings.HasSuffix(host, tld) {
			return false, fmt.Sprintf("sovereign safeguard: %s targets are unconditionally prohibited", tld)
		}
	}

	// 2. Evaluate all DENY rules first
	for _, r := range rules {
		if r.RuleEffect == "deny" && matchesRule(host, port, r) {
			return false, fmt.Sprintf("matched explicit deny rule (%s: %s)", r.TargetKind, r.Pattern)
		}
	}

	// 3. Evaluate ALLOW rules (fail-closed default deny if zero allow rules match!)
	for _, r := range rules {
		if r.RuleEffect == "allow" && matchesRule(host, port, r) {
			return true, fmt.Sprintf("authorized by allow rule (%s: %s)", r.TargetKind, r.Pattern)
		}
	}

	return false, fmt.Sprintf("default-deny ROE: %s:%d is not in authorized workspace scope", host, port)
}

func matchesRule(host string, port int, r ScopeRule) bool {
	if r.PortLock != nil && *r.PortLock != port {
		return false
	}
	pat := strings.ToLower(strings.TrimSpace(r.Pattern))
	switch r.TargetKind {
	case "host_port":
		return pat == net.JoinHostPort(host, strconv.Itoa(port))
	case "domain":
		return host == pat
	case "wildcard":
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:] // ".mil" or ".example.com"
			return host == pat[2:] || strings.HasSuffix(host, suffix)
		}
		return host == pat
	case "cidr":
		prefix, err := netip.ParsePrefix(pat)
		if err != nil {
			return false
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		return prefix.Contains(ip.Unmap())
	default:
		return false
	}
}

// ClassifyCommand performs deterministic Stage-1 binary allowlisting and destructive flag checks.
func ClassifyCommand(binary string, args []string, scriptBody string) (Stage1Decision, string) {
	bin := strings.TrimSpace(binary)
	if !allowedRunnerBinaries[bin] {
		return Stage1HardDeny, fmt.Sprintf("binary %q is not in runner allowlist", bin)
	}

	combined := strings.ToLower(bin + " " + strings.Join(args, " ") + "\n" + scriptBody)
	for _, bad := range destructiveTokens {
		if strings.Contains(combined, strings.ToLower(bad)) {
			return Stage1HardDeny, fmt.Sprintf("blocked destructive pattern %q", bad)
		}
	}

	// Block HTTP DELETE method in curl arguments
	for i := 0; i < len(args); i++ {
		if (args[i] == "-X" || args[i] == "--request") && i+1 < len(args) && strings.EqualFold(args[i+1], "DELETE") {
			return Stage1HardDeny, "destructive HTTP DELETE requests are blocked by Stage-1 policy"
		}
	}

	// Any inline shell script, nmap active scan, netcat, or mutative HTTP flag requires Stage-2 Judge + Snapshot!
	if bin == "sh" || bin == "nmap" || bin == "nc" || strings.TrimSpace(scriptBody) != "" {
		return Stage1NeedsJudge, "active tool or script requires Stage-2 Judge + SHA-256 snapshot"
	}
	for _, a := range args {
		if a == "-d" || a == "--data" || a == "--data-raw" || a == "-F" {
			return Stage1NeedsJudge, "HTTP payload body requires Stage-2 Judge inspection"
		}
	}

	return Stage1SafeAllow, "passive read-only command verified by Stage-1"
}
