// Package llm implements Atreyu's vendor-neutral, SSRF-hardened Universal LLM
// Gateway, Frontier OpenAI reasoning/schema/vision extensions, failover circuit
// breaker, transcript recorder, and budget governor.
package llm

import (
	"encoding/json"
	"time"
)

type ProviderKind string

const (
	ProviderOpenAI      ProviderKind = "openai"
	ProviderAnthropic   ProviderKind = "anthropic"
	ProviderGemini      ProviderKind = "gemini"
	ProviderBedrock     ProviderKind = "bedrock"
	ProviderLocalOpenAI ProviderKind = "local_openai"
)

func ValidProvider(p ProviderKind) bool {
	switch p {
	case ProviderOpenAI, ProviderAnthropic, ProviderGemini, ProviderBedrock, ProviderLocalOpenAI:
		return true
	default:
		return false
	}
}

type MessageRole string

const (
	RoleSystem    MessageRole = "system"
	RoleUser      MessageRole = "user"
	RoleAssistant MessageRole = "assistant"
	RoleTool      MessageRole = "tool"
)

type ToolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

type ToolCall struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// ResponseJSONSchema enforces OpenAI strict=true grammar-constrained JSON outputs.
type ResponseJSONSchema struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Schema      json.RawMessage `json:"schema"`
	Strict      bool            `json:"strict"`
}

// Message represents a single normalized conversation turn (+ optional Vision Data URI).
type Message struct {
	Role         MessageRole `json:"role"`
	Content      string      `json:"content,omitempty"`
	ImageDataURI string      `json:"image_data_uri,omitempty"`
	ToolCallID   string      `json:"tool_call_id,omitempty"`
	ToolName     string      `json:"tool_name,omitempty"`
	ToolCalls    []ToolCall  `json:"tool_calls,omitempty"`
}

// Usage tracks input, output, prompt-cached, and internal reasoning tokens.
type Usage struct {
	InputTokens     int `json:"input_tokens"`
	OutputTokens    int `json:"output_tokens"`
	TotalTokens     int `json:"total_tokens"`
	CachedTokens    int `json:"cached_tokens,omitempty"`
	ReasoningTokens int `json:"reasoning_tokens,omitempty"`
}

// CompletionRequest is the vendor-neutral input to any wire adapter.
type CompletionRequest struct {
	AgentRole       string              `json:"agent_role"`
	OperationID     string              `json:"operation_id,omitempty"`
	WorkerRunID     string              `json:"worker_run_id,omitempty"`
	Messages        []Message           `json:"messages"`
	Tools           []ToolDef           `json:"tools,omitempty"`
	MaxTokens       int                 `json:"max_tokens,omitempty"`
	Temperature     float64             `json:"temperature,omitempty"`
	ReasoningEffort string              `json:"reasoning_effort,omitempty"` // "low" | "medium" | "high"
	ResponseSchema  *ResponseJSONSchema `json:"response_schema,omitempty"`
	PromptCacheKey  string              `json:"prompt_cache_key,omitempty"`
}

// CompletionResponse is the normalized output returned by any wire adapter.
type CompletionResponse struct {
	ProfileID       string     `json:"profile_id"`
	ProfileName     string     `json:"profile_name"`
	Provider        string     `json:"provider"`
	ModelID         string     `json:"model_id"`
	Content         string     `json:"content"`
	ToolCalls       []ToolCall `json:"tool_calls,omitempty"`
	StopReason      string     `json:"stop_reason"`
	Usage           Usage      `json:"usage"`
	ReasoningEffort string     `json:"reasoning_effort,omitempty"`
	LatencyMS       int        `json:"latency_ms"`
}

type ProfileConfig struct {
	ID                   string       `json:"id"`
	WorkspaceID          string       `json:"workspace_id,omitempty"`
	Name                 string       `json:"name"`
	Provider             ProviderKind `json:"provider"`
	ModelID              string       `json:"model_id"`
	BaseURL              string       `json:"base_url"`
	AllowPinnedLocalHost bool         `json:"allow_pinned_local_host"`
	RoleAssignment       string       `json:"role_assignment"`
	Priority             int          `json:"priority"`
	IsEnabled            bool         `json:"is_enabled"`
	HasAPIKey            bool         `json:"has_api_key"`
	APIKeyPlain          string       `json:"-"`
	CreatedAt            time.Time    `json:"created_at"`
}
