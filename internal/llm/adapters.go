package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxLLMResponseBytes = 8 * 1024 * 1024

type ProviderError struct {
	StatusCode int
	Message    string
}

func (e *ProviderError) Error() string {
	return fmt.Sprintf("llm provider HTTP %d: %s", e.StatusCode, e.Message)
}

func (e *ProviderError) Retryable() bool {
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500
}

func Dispatch(ctx context.Context, client *http.Client, profile ProfileConfig, req CompletionRequest) (*CompletionResponse, error) {
	if err := ValidateStrictSchema(req.ResponseSchema); err != nil {
		return nil, err
	}
	for _, m := range req.Messages {
		if m.ImageDataURI != "" {
			if _, err := ValidateImageDataURI(m.ImageDataURI); err != nil {
				return nil, err
			}
		}
	}

	req.Messages = OptimizeMessagesForCacheAndContext(req.Messages, 24)
	effort := ResolveReasoningEffort(req.ReasoningEffort, req.AgentRole)

	start := time.Now()
	var (
		resp *CompletionResponse
		err  error
	)

	switch profile.Provider {
	case ProviderOpenAI, ProviderLocalOpenAI:
		if strings.HasSuffix(strings.TrimRight(profile.BaseURL, "/"), "/responses") {
			resp, err = callOpenAIResponses(ctx, client, profile, req, effort)
		} else {
			resp, err = callOpenAIChat(ctx, client, profile, req, effort)
		}
	case ProviderAnthropic:
		resp, err = callAnthropicMessages(ctx, client, profile, req)
	case ProviderGemini:
		resp, err = callGeminiGenerate(ctx, client, profile, req)
	case ProviderBedrock:
		resp, err = callBedrock(ctx, client, profile, req, effort)
	default:
		return nil, fmt.Errorf("unsupported provider %q", profile.Provider)
	}
	if err != nil {
		return nil, err
	}

	resp.ProfileID = profile.ID
	resp.ProfileName = profile.Name
	resp.Provider = string(profile.Provider)
	resp.ModelID = profile.ModelID
	resp.ReasoningEffort = effort
	resp.LatencyMS = int(time.Since(start).Milliseconds())
	if resp.Usage.TotalTokens == 0 {
		resp.Usage.TotalTokens = resp.Usage.InputTokens + resp.Usage.OutputTokens
	}
	return resp, nil
}

// 1. OpenAI Chat Completions (/v1/chat/completions)
func callOpenAIChat(ctx context.Context, client *http.Client, p ProfileConfig, req CompletionRequest, effort string) (*CompletionResponse, error) {
	endpoint := strings.TrimRight(p.BaseURL, "/")
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		endpoint += "/chat/completions"
	}

	var wireMsgs []map[string]any
	for _, m := range req.Messages {
		var contentField any = m.Content
		if m.ImageDataURI != "" && m.Role == RoleUser {
			contentField = []map[string]any{
				{"type": "text", "text": m.Content},
				{"type": "image_url", "image_url": map[string]any{"url": m.ImageDataURI, "detail": "high"}},
			}
		}
		msg := map[string]any{"role": string(m.Role), "content": contentField}
		if m.Role == RoleTool {
			msg["tool_call_id"] = m.ToolCallID
		}
		if len(m.ToolCalls) > 0 {
			var tcs []map[string]any
			for _, tc := range m.ToolCalls {
				tcs = append(tcs, map[string]any{
					"id":   tc.ID,
					"type": "function",
					"function": map[string]any{
						"name":      tc.Name,
						"arguments": string(tc.Arguments),
					},
				})
			}
			msg["tool_calls"] = tcs
		}
		wireMsgs = append(wireMsgs, msg)
	}

	payload := map[string]any{
		"model":    p.ModelID,
		"messages": wireMsgs,
	}
	isReasoning := p.Provider == ProviderOpenAI && IsOpenAIReasoningModel(p.ModelID)
	if isReasoning {
		payload["reasoning_effort"] = effort
		if req.MaxTokens > 0 {
			payload["max_completion_tokens"] = req.MaxTokens
		}
	} else if req.MaxTokens > 0 {
		payload["max_tokens"] = req.MaxTokens
	}

	if req.ResponseSchema != nil && p.Provider == ProviderOpenAI {
		payload["response_format"] = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   req.ResponseSchema.Name,
				"strict": req.ResponseSchema.Strict,
				"schema": jsonOrEmptySchema(req.ResponseSchema.Schema),
			},
		}
	}

	if len(req.Tools) > 0 {
		var wireTools []map[string]any
		for _, t := range req.Tools {
			wireTools = append(wireTools, map[string]any{
				"type": "function",
				"function": map[string]any{
					"name":        t.Name,
					"description": t.Description,
					"parameters":  jsonOrEmptySchema(t.InputSchema),
				},
			})
		}
		payload["tools"] = wireTools
	}

	headers := map[string]string{"Content-Type": "application/json"}
	if p.APIKeyPlain != "" {
		headers["Authorization"] = "Bearer " + p.APIKeyPlain
	}

	rawResp, err := doJSONPost(ctx, client, endpoint, headers, payload, p.APIKeyPlain)
	if err != nil {
		return nil, err
	}

	var parsed struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content   string `json:"content"`
				ToolCalls []struct {
					ID       string `json:"id"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens        int `json:"prompt_tokens"`
			CompletionTokens    int `json:"completion_tokens"`
			TotalTokens         int `json:"total_tokens"`
			PromptTokensDetails struct {
				CachedTokens int `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
			CompletionTokensDetails struct {
				ReasoningTokens int `json:"reasoning_tokens"`
			} `json:"completion_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return nil, fmt.Errorf("openai decode failed: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return nil, errors.New("openai returned zero choices")
	}

	c := parsed.Choices[0]
	out := &CompletionResponse{
		Content:    c.Message.Content,
		StopReason: c.FinishReason,
		Usage: Usage{
			InputTokens:     parsed.Usage.PromptTokens,
			OutputTokens:    parsed.Usage.CompletionTokens,
			TotalTokens:     parsed.Usage.TotalTokens,
			CachedTokens:    parsed.Usage.PromptTokensDetails.CachedTokens,
			ReasoningTokens: parsed.Usage.CompletionTokensDetails.ReasoningTokens,
		},
	}
	for _, tc := range c.Message.ToolCalls {
		args := json.RawMessage(tc.Function.Arguments)
		if !json.Valid(args) {
			args = json.RawMessage(`{}`)
		}
		out.ToolCalls = append(out.ToolCalls, ToolCall{
			ID:        tc.ID,
			Name:      tc.Function.Name,
			Arguments: args,
		})
	}
	return out, nil
}

// 2. Frontier OpenAI Responses API (/v1/responses — Multi-Turn Function Calls Fixed!)
func callOpenAIResponses(ctx context.Context, client *http.Client, p ProfileConfig, req CompletionRequest, effort string) (*CompletionResponse, error) {
	endpoint := strings.TrimRight(p.BaseURL, "/")
	var inputItems []map[string]any
	for _, m := range req.Messages {
		if m.Role == RoleTool {
			inputItems = append(inputItems, map[string]any{
				"type":    "function_call_output",
				"call_id": m.ToolCallID,
				"output":  m.Content,
			})
			continue
		}
		if m.Role == RoleAssistant && len(m.ToolCalls) > 0 {
			if strings.TrimSpace(m.Content) != "" {
				inputItems = append(inputItems, map[string]any{
					"role":    "assistant",
					"content": m.Content,
				})
			}
			for _, tc := range m.ToolCalls {
				inputItems = append(inputItems, map[string]any{
					"type":      "function_call",
					"call_id":   tc.ID,
					"name":      tc.Name,
					"arguments": string(tc.Arguments),
				})
			}
			continue
		}
		if m.ImageDataURI != "" && m.Role == RoleUser {
			inputItems = append(inputItems, map[string]any{
				"role": "user",
				"content": []map[string]any{
					{"type": "input_text", "text": m.Content},
					{"type": "input_image", "image_url": m.ImageDataURI},
				},
			})
			continue
		}
		inputItems = append(inputItems, map[string]any{
			"role":    string(m.Role),
			"content": m.Content,
		})
	}

	payload := map[string]any{
		"model": p.ModelID,
		"input": inputItems,
	}
	if IsOpenAIReasoningModel(p.ModelID) {
		payload["reasoning"] = map[string]any{"effort": effort}
	}
	if req.PromptCacheKey != "" {
		payload["prompt_cache_key"] = req.PromptCacheKey
	}
	if req.MaxTokens > 0 {
		payload["max_output_tokens"] = req.MaxTokens
	}
	if req.ResponseSchema != nil {
		payload["text"] = map[string]any{
			"format": map[string]any{
				"type":   "json_schema",
				"name":   req.ResponseSchema.Name,
				"strict": req.ResponseSchema.Strict,
				"schema": jsonOrEmptySchema(req.ResponseSchema.Schema),
			},
		}
	}
	if len(req.Tools) > 0 {
		var tools []map[string]any
		for _, t := range req.Tools {
			tools = append(tools, map[string]any{
				"type":        "function",
				"name":        t.Name,
				"description": t.Description,
				"parameters":  jsonOrEmptySchema(t.InputSchema),
			})
		}
		payload["tools"] = tools
	}

	headers := map[string]string{"Content-Type": "application/json"}
	if p.APIKeyPlain != "" {
		headers["Authorization"] = "Bearer " + p.APIKeyPlain
	}

	rawResp, err := doJSONPost(ctx, client, endpoint, headers, payload, p.APIKeyPlain)
	if err != nil {
		return nil, err
	}

	var parsed struct {
		Output []struct {
			Type      string `json:"type"`
			CallID    string `json:"call_id"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
			Content   []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
		Usage struct {
			InputTokens        int `json:"input_tokens"`
			OutputTokens       int `json:"output_tokens"`
			TotalTokens        int `json:"total_tokens"`
			InputTokensDetails struct {
				CachedTokens int `json:"cached_tokens"`
			} `json:"input_tokens_details"`
			OutputTokensDetails struct {
				ReasoningTokens int `json:"reasoning_tokens"`
			} `json:"output_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return nil, fmt.Errorf("responses api decode failed: %w", err)
	}

	out := &CompletionResponse{
		StopReason: "completed",
		Usage: Usage{
			InputTokens:     parsed.Usage.InputTokens,
			OutputTokens:    parsed.Usage.OutputTokens,
			TotalTokens:     parsed.Usage.TotalTokens,
			CachedTokens:    parsed.Usage.InputTokensDetails.CachedTokens,
			ReasoningTokens: parsed.Usage.OutputTokensDetails.ReasoningTokens,
		},
	}
	var textBuf strings.Builder
	for _, item := range parsed.Output {
		if item.Type == "function_call" {
			args := json.RawMessage(item.Arguments)
			if !json.Valid(args) {
				args = json.RawMessage(`{}`)
			}
			out.ToolCalls = append(out.ToolCalls, ToolCall{
				ID:        item.CallID,
				Name:      item.Name,
				Arguments: args,
			})
		}
		for _, c := range item.Content {
			if c.Text != "" {
				textBuf.WriteString(c.Text)
			}
		}
	}
	out.Content = textBuf.String()
	return out, nil
}

// 3. Anthropic Messages API (/v1/messages)
func callAnthropicMessages(ctx context.Context, client *http.Client, p ProfileConfig, req CompletionRequest) (*CompletionResponse, error) {
	endpoint := strings.TrimRight(p.BaseURL, "/")
	if !strings.HasSuffix(endpoint, "/messages") {
		endpoint += "/messages"
	}

	var systemParts []string
	var wireMsgs []map[string]any
	for _, m := range req.Messages {
		if m.Role == RoleSystem {
			systemParts = append(systemParts, m.Content)
			continue
		}
		if m.Role == RoleTool {
			wireMsgs = append(wireMsgs, map[string]any{
				"role": "user",
				"content": []map[string]any{{
					"type":        "tool_result",
					"tool_use_id": m.ToolCallID,
					"content":     m.Content,
				}},
			})
			continue
		}
		if len(m.ToolCalls) > 0 {
			var blocks []map[string]any
			if m.Content != "" {
				blocks = append(blocks, map[string]any{"type": "text", "text": m.Content})
			}
			for _, tc := range m.ToolCalls {
				blocks = append(blocks, map[string]any{
					"type":  "tool_use",
					"id":    tc.ID,
					"name":  tc.Name,
					"input": jsonOrEmptySchema(tc.Arguments),
				})
			}
			wireMsgs = append(wireMsgs, map[string]any{"role": "assistant", "content": blocks})
			continue
		}
		wireMsgs = append(wireMsgs, map[string]any{"role": string(m.Role), "content": m.Content})
	}

	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = 4096
	}
	payload := map[string]any{
		"model":      p.ModelID,
		"max_tokens": maxTok,
		"messages":   wireMsgs,
	}
	if len(systemParts) > 0 {
		payload["system"] = strings.Join(systemParts, "\n\n")
	}
	if len(req.Tools) > 0 {
		var tools []map[string]any
		for _, t := range req.Tools {
			tools = append(tools, map[string]any{
				"name":         t.Name,
				"description":  t.Description,
				"input_schema": jsonOrEmptySchema(t.InputSchema),
			})
		}
		payload["tools"] = tools
	}

	headers := map[string]string{
		"Content-Type":      "application/json",
		"anthropic-version": "2023-06-01",
		"x-api-key":         p.APIKeyPlain,
	}
	rawResp, err := doJSONPost(ctx, client, endpoint, headers, payload, p.APIKeyPlain)
	if err != nil {
		return nil, err
	}

	var parsed struct {
		StopReason string `json:"stop_reason"`
		Content    []struct {
			Type  string          `json:"type"`
			Text  string          `json:"text"`
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
		Usage struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return nil, fmt.Errorf("anthropic decode failed: %w", err)
	}

	out := &CompletionResponse{
		StopReason: parsed.StopReason,
		Usage: Usage{
			InputTokens:  parsed.Usage.InputTokens,
			OutputTokens: parsed.Usage.OutputTokens,
		},
	}
	var textBuf strings.Builder
	for _, b := range parsed.Content {
		switch b.Type {
		case "text":
			textBuf.WriteString(b.Text)
		case "tool_use":
			out.ToolCalls = append(out.ToolCalls, ToolCall{
				ID:        b.ID,
				Name:      b.Name,
				Arguments: jsonOrEmptySchema(b.Input),
			})
		}
	}
	out.Content = textBuf.String()
	return out, nil
}

// 4. Google Gemini REST API (/v1beta/models/...:generateContent)
func callGeminiGenerate(ctx context.Context, client *http.Client, p ProfileConfig, req CompletionRequest) (*CompletionResponse, error) {
	base := strings.TrimRight(p.BaseURL, "/")
	endpoint := fmt.Sprintf("%s/models/%s:generateContent", base, url.PathEscape(p.ModelID))

	var systemParts []map[string]any
	var contents []map[string]any
	for _, m := range req.Messages {
		if m.Role == RoleSystem {
			systemParts = append(systemParts, map[string]any{"text": m.Content})
			continue
		}
		if m.Role == RoleTool {
			contents = append(contents, map[string]any{
				"role": "user",
				"parts": []map[string]any{{
					"functionResponse": map[string]any{
						"name":     m.ToolName,
						"response": map[string]any{"result": m.Content},
					},
				}},
			})
			continue
		}
		if m.Role == RoleAssistant && len(m.ToolCalls) > 0 {
			var parts []map[string]any
			if m.Content != "" {
				parts = append(parts, map[string]any{"text": m.Content})
			}
			for _, tc := range m.ToolCalls {
				parts = append(parts, map[string]any{
					"functionCall": map[string]any{
						"name": tc.Name,
						"args": jsonOrEmptySchema(tc.Arguments),
					},
				})
			}
			contents = append(contents, map[string]any{"role": "model", "parts": parts})
			continue
		}
		role := "user"
		if m.Role == RoleAssistant {
			role = "model"
		}
		contents = append(contents, map[string]any{
			"role":  role,
			"parts": []map[string]any{{"text": m.Content}},
		})
	}

	payload := map[string]any{"contents": contents}
	if len(systemParts) > 0 {
		payload["systemInstruction"] = map[string]any{"parts": systemParts}
	}
	if len(req.Tools) > 0 {
		var decls []map[string]any
		for _, t := range req.Tools {
			decls = append(decls, map[string]any{
				"name":        t.Name,
				"description": t.Description,
				"parameters":  jsonOrEmptySchema(t.InputSchema),
			})
		}
		payload["tools"] = []map[string]any{{"functionDeclarations": decls}}
	}

	headers := map[string]string{
		"Content-Type":   "application/json",
		"x-goog-api-key": p.APIKeyPlain,
	}
	rawResp, err := doJSONPost(ctx, client, endpoint, headers, payload, p.APIKeyPlain)
	if err != nil {
		return nil, err
	}

	var parsed struct {
		Candidates []struct {
			FinishReason string `json:"finishReason"`
			Content      struct {
				Parts []struct {
					Text         string `json:"text"`
					FunctionCall *struct {
						Name string          `json:"name"`
						Args json.RawMessage `json:"args"`
					} `json:"functionCall"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		UsageMetadata struct {
			PromptTokenCount     int `json:"promptTokenCount"`
			CandidatesTokenCount int `json:"candidatesTokenCount"`
			TotalTokenCount      int `json:"totalTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil || len(parsed.Candidates) == 0 {
		return nil, errors.New("gemini returned invalid or empty candidates")
	}

	cand := parsed.Candidates[0]
	out := &CompletionResponse{
		StopReason: cand.FinishReason,
		Usage: Usage{
			InputTokens:  parsed.UsageMetadata.PromptTokenCount,
			OutputTokens: parsed.UsageMetadata.CandidatesTokenCount,
			TotalTokens:  parsed.UsageMetadata.TotalTokenCount,
		},
	}
	var textBuf strings.Builder
	for i, part := range cand.Content.Parts {
		if part.Text != "" {
			textBuf.WriteString(part.Text)
		}
		if part.FunctionCall != nil {
			out.ToolCalls = append(out.ToolCalls, ToolCall{
				ID:        fmt.Sprintf("gemini-call-%d", i+1),
				Name:      part.FunctionCall.Name,
				Arguments: jsonOrEmptySchema(part.FunctionCall.Args),
			})
		}
	}
	out.Content = textBuf.String()
	return out, nil
}

// 5. AWS Bedrock Adapter (Bearer /responses, Bearer /chat/completions, or IAM SigV4)
func callBedrock(ctx context.Context, client *http.Client, p ProfileConfig, req CompletionRequest, effort string) (*CompletionResponse, error) {
	trimmedURL := strings.TrimRight(p.BaseURL, "/")
	if strings.HasSuffix(trimmedURL, "/responses") {
		return callOpenAIResponses(ctx, client, p, req, effort)
	}
	if strings.Contains(trimmedURL, "/openai") || !strings.Contains(p.APIKeyPlain, ":") {
		return callOpenAIChat(ctx, client, p, req, effort)
	}

	parts := strings.Split(p.APIKeyPlain, ":")
	if len(parts) < 3 {
		return nil, errors.New("bedrock SigV4 credentials must be 'ACCESS_KEY:SECRET_KEY:REGION[:SESSION_TOKEN]'")
	}
	accessKey, secretKey, region := parts[0], parts[1], parts[2]
	sessionTok := ""
	if len(parts) >= 4 {
		sessionTok = parts[3]
	}

	endpoint := fmt.Sprintf("%s/model/%s/converse", trimmedURL, url.PathEscape(p.ModelID))

	var sysBlocks []map[string]any
	var msgs []map[string]any
	for _, m := range req.Messages {
		if m.Role == RoleSystem {
			sysBlocks = append(sysBlocks, map[string]any{"text": m.Content})
			continue
		}
		role := "user"
		if m.Role == RoleAssistant {
			role = "assistant"
		}
		contentTxt := m.Content
		if contentTxt == "" {
			contentTxt = "(tool turn)"
		}
		msgs = append(msgs, map[string]any{
			"role":    role,
			"content": []map[string]any{{"text": contentTxt}},
		})
	}

	bodyMap := map[string]any{"messages": msgs}
	if len(sysBlocks) > 0 {
		bodyMap["system"] = sysBlocks
	}
	bodyBytes, err := json.Marshal(bodyMap)
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	signAWSRequestV4(httpReq, bodyBytes, accessKey, secretKey, sessionTok, region, "bedrock", time.Now())

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("bedrock transport error: %s", ScrubString(err.Error(), p.APIKeyPlain))
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxLLMResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, &ProviderError{StatusCode: resp.StatusCode, Message: ScrubString(string(rawResp), p.APIKeyPlain)}
	}

	var parsed struct {
		StopReason string `json:"stopReason"`
		Output     struct {
			Message struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"message"`
		} `json:"output"`
		Usage struct {
			InputTokens  int `json:"inputTokens"`
			OutputTokens int `json:"outputTokens"`
			TotalTokens  int `json:"totalTokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return nil, err
	}

	var textBuf strings.Builder
	for _, c := range parsed.Output.Message.Content {
		textBuf.WriteString(c.Text)
	}
	return &CompletionResponse{
		Content:    textBuf.String(),
		StopReason: parsed.StopReason,
		Usage: Usage{
			InputTokens:  parsed.Usage.InputTokens,
			OutputTokens: parsed.Usage.OutputTokens,
			TotalTokens:  parsed.Usage.TotalTokens,
		},
	}, nil
}

func doJSONPost(ctx context.Context, client *http.Client, endpoint string, headers map[string]string, payload any, secret string) ([]byte, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("llm transport failed: %s", ScrubString(err.Error(), secret))
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxLLMResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, &ProviderError{
			StatusCode: resp.StatusCode,
			Message:    ScrubString(strings.TrimSpace(string(raw)), secret),
		}
	}
	return raw, nil
}

func jsonOrEmptySchema(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || !json.Valid(raw) {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	return raw
}
