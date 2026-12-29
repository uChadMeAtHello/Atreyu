package llm

import "context"

type Completer interface {
    Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, BudgetState, error)
}
