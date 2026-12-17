package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

const (
	// Envoy gives a whole decision one second, so Redis gets a small part.
	redisBudget = 75 * time.Millisecond
	// After this many failures in a row, stop asking for a moment.
	failuresToOpen = 3
	openFor        = time.Second
)

// ErrUnavailable means the shared store cannot be used right now.
var ErrUnavailable = errors.New("shared store unavailable")

// Breaker keeps a slow or absent store from delaying every request.
type Breaker struct {
	failures  atomic.Int32
	openUntil atomic.Int64 // Unix nanoseconds
}

// Ask runs one question to the store, within the budget.
func Ask[T any](ctx context.Context, b *Breaker, question func(context.Context) (T, error)) (T, error) {
	var none T
	if time.Now().UnixNano() < b.openUntil.Load() {
		return none, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, redisBudget)
	defer cancel()
	type answer struct {
		value T
		err   error
	}
	done := make(chan answer, 1)
	go func() { // a name lookup can ignore the deadline, so do not wait for it
		value, err := question(ctx)
		done <- answer{value, err}
	}()
	var a answer
	select {
	case a = <-done:
	case <-ctx.Done():
		a.err = ctx.Err()
	}
	if a.err != nil {
		if b.failures.Add(1) >= failuresToOpen {
			b.openUntil.Store(time.Now().Add(openFor).UnixNano())
		}
		return none, fmt.Errorf("%w: %w", ErrUnavailable, a.err)
	}
	b.failures.Store(0)
	return a.value, nil
}
