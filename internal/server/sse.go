// Package server implements Atreyu's HTTP Control Plane REST API, Multiplexed
// Real-Time Server-Sent Events (SSE) Telemetry Hub, ROE-Scoped Browser Extension
// Ingestion Gateway, and strict CSP-hardened embedded SPA host.
package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxSSESubscribers = 64
	sseClientBufSize  = 64
	sseHistoryCap     = 25
	sseHeartbeatEvery = 15 * time.Second
)

// TelemetryEvent is the canonical real-time envelope streamed over SSE.
type TelemetryEvent struct {
	Seq         int64          `json:"seq"`
	EventType   string         `json:"event_type"`
	OperationID string         `json:"operation_id,omitempty"`
	Role        string         `json:"role,omitempty"`
	Message     string         `json:"message"`
	Payload     map[string]any `json:"payload,omitempty"`
	Timestamp   string         `json:"timestamp"`
}

type sseSubscriber struct {
	id          uint64
	operationID string
	ch          chan TelemetryEvent
}

// SSEHub multiplexes real-time swarm, graph, guard, and traffic events to
// authenticated operator consoles without blocking backend producers.
type SSEHub struct {
	seq     atomic.Int64
	nextSub atomic.Uint64

	mu      sync.RWMutex
	subs    map[uint64]*sseSubscriber
	history []TelemetryEvent
}

// NewSSEHub initializes a bounded, non-blocking SSE telemetry broker.
func NewSSEHub() *SSEHub {
	return &SSEHub{
		subs:    make(map[uint64]*sseSubscriber),
		history: make([]TelemetryEvent, 0, sseHistoryCap),
	}
}

// SubscriberCount returns the number of active live SSE streams.
func (h *SSEHub) SubscriberCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.subs)
}

// Publish broadcasts an event to all matching subscribers using non-blocking sends
// so a stalled browser connection can never backpressure the Swarm Engine.
func (h *SSEHub) Publish(ev TelemetryEvent) TelemetryEvent {
	ev.Seq = h.seq.Add(1)
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}

	h.mu.Lock()
	if len(h.history) >= sseHistoryCap {
		copy(h.history, h.history[1:])
		h.history[len(h.history)-1] = ev
	} else {
		h.history = append(h.history, ev)
	}

	for _, sub := range h.subs {
		if sub.operationID != "" && ev.OperationID != "" && sub.operationID != ev.OperationID {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			// Slow client buffer is full: drop oldest frame and enqueue newest
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- ev:
			default:
			}
		}
	}
	h.mu.Unlock()
	return ev
}

// Subscribe registers an internal/test subscriber channel and returns an unsubscribe closure.
func (h *SSEHub) Subscribe(operationFilter string) (<-chan TelemetryEvent, []TelemetryEvent, func(), error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if len(h.subs) >= maxSSESubscribers {
		return nil, nil, nil, fmt.Errorf("sse: maximum concurrent streams (%d) reached", maxSSESubscribers)
	}

	id := h.nextSub.Add(1)
	sub := &sseSubscriber{
		id:          id,
		operationID: operationFilter,
		ch:          make(chan TelemetryEvent, sseClientBufSize),
	}
	h.subs[id] = sub

	var replay []TelemetryEvent
	for _, past := range h.history {
		if operationFilter == "" || past.OperationID == "" || past.OperationID == operationFilter {
			replay = append(replay, past)
		}
	}

	unsub := func() {
		h.mu.Lock()
		if existing, ok := h.subs[id]; ok {
			delete(h.subs, id)
			close(existing.ch)
		}
		h.mu.Unlock()
	}
	return sub.ch, replay, unsub, nil
}

// ServeStream upgrades an authenticated GET request into a live text/event-stream.
func (h *SSEHub) ServeStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, `{"error":"streaming unsupported"}`, http.StatusInternalServerError)
		return
	}

	opFilter := r.URL.Query().Get("operation_id")
	ch, replay, unsub, err := h.Subscribe(opFilter)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprintf(w, `{"error":%q}`, err.Error())
		return
	}
	defer unsub()

	// Clear per-request WriteTimeout strictly for this long-lived SSE stream (Go 1.20+).
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	_, _ = fmt.Fprintf(w, ": connected at %s\n\n", time.Now().UTC().Format(time.RFC3339))
	for _, ev := range replay {
		writeSSEFrame(w, ev)
	}
	flusher.Flush()

	ticker := time.NewTicker(sseHeartbeatEvery)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			writeSSEFrame(w, ev)
			flusher.Flush()
		}
	}
}

func writeSSEFrame(w http.ResponseWriter, ev TelemetryEvent) {
	data, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.EventType, string(data))
}
