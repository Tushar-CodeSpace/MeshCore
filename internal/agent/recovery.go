package agent

import (
	"math/rand"
	"sync"
	"time"
)

// Backoff computes bounded exponential retry delays with symmetric jitter.
type Backoff struct {
	mu      sync.Mutex
	min     time.Duration
	max     time.Duration
	attempt int
	rng     *rand.Rand
}

// NewBackoff constructs a Backoff with min and max bounds.
func NewBackoff(minDelay, maxDelay time.Duration) *Backoff {
	if minDelay <= 0 {
		minDelay = time.Second
	}
	if maxDelay < minDelay {
		maxDelay = 60 * time.Second
	}
	return &Backoff{
		min: minDelay,
		max: maxDelay,
		rng: rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

// Next returns the next retry delay and increments the failure counter.
func (b *Backoff) Next() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()

	delay := b.min
	for i := 0; i < b.attempt; i++ {
		if delay >= b.max/2 {
			delay = b.max
			break
		}
		delay *= 2
	}
	if delay > b.max {
		delay = b.max
	}
	b.attempt++

	// Apply +/-20% jitter while staying >= min and <= max.
	jitterSpan := float64(delay) * 0.2
	delta := (b.rng.Float64()*2 - 1) * jitterSpan
	jittered := time.Duration(float64(delay) + delta)
	if jittered < b.min {
		return b.min
	}
	if jittered > b.max {
		return b.max
	}
	return jittered
}

// Reset resets the failure attempt counter after a successful reconciliation.
func (b *Backoff) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.attempt = 0
}

// Attempts returns the current consecutive failure count.
func (b *Backoff) Attempts() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.attempt
}
