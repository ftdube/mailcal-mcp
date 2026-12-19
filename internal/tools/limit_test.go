package tools

import (
	"context"
	"errors"
	"testing"
	"time"
)

// BRD: NFR-PROV-1
func TestLimiter(t *testing.T) {
	l := NewLimiter(MaxCalls, 200*time.Millisecond)
	ctx := context.Background()
	r1, err := l.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := l.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// A third call waits, and runs once a slot frees.
	got := make(chan error, 1)
	go func() {
		r3, err := l.Acquire(ctx)
		if err == nil {
			r3()
		}
		got <- err
	}()
	time.Sleep(50 * time.Millisecond)
	select {
	case err := <-got:
		t.Fatalf("third call did not wait: %v", err)
	default:
	}
	r1()
	if err := <-got; err != nil {
		t.Fatalf("third call failed after a slot freed: %v", err)
	}

	// With both held past the wait, it is busy.
	r1, _ = l.Acquire(ctx)
	start := time.Now()
	if _, err := l.Acquire(ctx); !errors.Is(err, ErrBusy) || time.Since(start) < 200*time.Millisecond {
		t.Errorf("err %v after %v", err, time.Since(start))
	}
	if ErrBusy.Error() != "busy, retry" || MaxCalls != 2 || MaxWait != 10*time.Second {
		t.Error("limits differ from NFR-PROV-1")
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := l.Acquire(cancelled); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	r1()
	r2()
}
