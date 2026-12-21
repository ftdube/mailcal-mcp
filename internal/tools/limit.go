// Package tools implements the MCP tools.
package tools

import (
	"context"
	"errors"
	"time"
)

// Concurrency limits of tool calls.
const (
	MaxCalls = 2
	MaxWait  = 10 * time.Second
)

// ErrBusy is returned when no slot frees within MaxWait.
var ErrBusy = errors.New("busy, retry")

// Limiter lets at most n calls run at once; a further call waits up to
// wait for a slot.
type Limiter struct {
	slots chan struct{}
	wait  time.Duration
}

// NewLimiter returns a limiter of n slots.
func NewLimiter(n int, wait time.Duration) *Limiter {
	return &Limiter{slots: make(chan struct{}, n), wait: wait}
}

// Acquire takes a slot, returning the function that frees it, or ErrBusy.
func (l *Limiter) Acquire(ctx context.Context) (func(), error) {
	t := time.NewTimer(l.wait)
	defer t.Stop()
	select {
	case l.slots <- struct{}{}:
		// select picks at random among ready cases, so a cancelled call
		// can win a free slot: hand it back.
		if err := ctx.Err(); err != nil {
			<-l.slots
			return nil, err
		}
		return func() { <-l.slots }, nil
	case <-t.C:
		return nil, ErrBusy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
