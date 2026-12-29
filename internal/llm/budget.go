package llm

import (
	"context"
	"errors"
	"fmt"

	"atreyu/internal/db"
)

// BudgetState signals whether an operation or worker intent may continue normally,
// must enter wrap-up mode, or is hard-stopped.
type BudgetState string

const (
	BudgetOK             BudgetState = "ok"
	BudgetWrapUpRequired BudgetState = "wrap_up_required"
	BudgetExhausted      BudgetState = "exhausted"

	minWrapUpTokenReserve = 20000
	minWrapUpTurnReserve  = 2
)

var ErrBudgetExhausted = errors.New("llm_budget: operation or intent token/turn budget exhausted")

// EvaluateBudget computes the deterministic budget state given used and max caps.
// Reserve formula: max(5% of maxTokens, 20,000 tokens) and 2 turns (when max allows).
func EvaluateBudget(tokensUsed, tokensMax, turnsUsed, turnsMax int) BudgetState {
	if (tokensMax > 0 && tokensUsed >= tokensMax) || (turnsMax > 0 && turnsUsed >= turnsMax) {
		return BudgetExhausted
	}

	if tokensMax > 0 {
		reserveTokens := tokensMax / 20 // 5%
		if reserveTokens < minWrapUpTokenReserve && tokensMax > minWrapUpTokenReserve {
			reserveTokens = minWrapUpTokenReserve
		}
		if tokensMax-tokensUsed <= reserveTokens {
			return BudgetWrapUpRequired
		}
	}

	if turnsMax > minWrapUpTurnReserve && turnsMax-turnsUsed <= minWrapUpTurnReserve {
		return BudgetWrapUpRequired
	}

	return BudgetOK
}

// BudgetGovernor enforces and updates PostgreSQL token/turn meters for operations and workers.
type BudgetGovernor struct {
	store *db.Store
}

// NewBudgetGovernor creates a PostgreSQL-backed BudgetGovernor.
func NewBudgetGovernor(store *db.Store) *BudgetGovernor {
	return &BudgetGovernor{store: store}
}

// CheckGate queries both operation and worker_run limits before dispatching an LLM call.
func (g *BudgetGovernor) CheckGate(ctx context.Context, operationID, workerRunID string, maxIntentTurns int) (BudgetState, error) {
	if g == nil || g.store == nil || operationID == "" {
		return BudgetOK, nil
	}

	var opTokUsed, opTokMax, opTurnsUsed, opTurnsMax int
	err := g.store.Pool.QueryRow(ctx, `
		SELECT budget_tokens_used, budget_tokens_max, budget_turns_used, budget_turns_max
		FROM operations WHERE id = $1
	`, operationID).Scan(&opTokUsed, &opTokMax, &opTurnsUsed, &opTurnsMax)
	if err != nil {
		return BudgetExhausted, fmt.Errorf("budget: load operation %s: %w", operationID, err)
	}

	state := EvaluateBudget(opTokUsed, opTokMax, opTurnsUsed, opTurnsMax)
	if state == BudgetExhausted {
		return BudgetExhausted, ErrBudgetExhausted
	}

	if workerRunID != "" {
		var wTokUsed, wTokMax, wTurnsUsed int
		err := g.store.Pool.QueryRow(ctx, `
			SELECT budget_tokens_used, budget_tokens_max, turns_used
			FROM worker_runs WHERE id = $1
		`, workerRunID).Scan(&wTokUsed, &wTokMax, &wTurnsUsed)
		if err != nil {
			return BudgetExhausted, fmt.Errorf("budget: load worker_run %s: %w", workerRunID, err)
		}
		wState := EvaluateBudget(wTokUsed, wTokMax, wTurnsUsed, maxIntentTurns)
		if wState == BudgetExhausted {
			return BudgetExhausted, ErrBudgetExhausted
		}
		if wState == BudgetWrapUpRequired {
			state = BudgetWrapUpRequired
		}
	}

	return state, nil
}

// RecordConsumption atomically increments token and turn counters after an LLM completion.
func (g *BudgetGovernor) RecordConsumption(ctx context.Context, operationID, workerRunID string, tokens int) error {
	if g == nil || g.store == nil {
		return nil
	}
	if operationID != "" {
		_, err := g.store.Pool.Exec(ctx, `
			UPDATE operations
			SET budget_tokens_used = budget_tokens_used + $2,
			    budget_turns_used  = budget_turns_used + 1
			WHERE id = $1
		`, operationID, tokens)
		if err != nil {
			return err
		}
	}
	if workerRunID != "" {
		_, err := g.store.Pool.Exec(ctx, `
			UPDATE worker_runs
			SET budget_tokens_used = budget_tokens_used + $2,
			    turns_used         = turns_used + 1
			WHERE id = $1
		`, workerRunID, tokens)
		if err != nil {
			return err
		}
	}
	return nil
}
