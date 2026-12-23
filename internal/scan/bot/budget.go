// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package bot

import (
	"context"
	"sync"
	"time"
)

// budget measures the time a domain spends on the network. The politeness waits of the
// pool (per-host delay, Crawl-delay, global rate) are the crawler's choice, not the site's,
// so they do not count: a domain is cut off only when its own requests take too long.
type budget struct {
	now   func() time.Time
	start time.Time
	limit time.Duration

	mu       sync.Mutex
	waiting  int
	pausedAt time.Time
	paused   time.Duration
	spent    bool
}

// withBudget returns a context for one domain that is cancelled once limit of network time
// is used. The waits inside it are not counted; cancel ends the watch.
func withBudget(parent context.Context, limit time.Duration, now func() time.Time) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	b := &budget{now: now, start: now(), limit: limit}
	go b.watch(ctx, cancel)
	return context.WithValue(ctx, budgetKey{}, b), cancel
}

type budgetKey struct{}

func (b *budget) watch(ctx context.Context, cancel context.CancelFunc) {
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if b.exhausted() {
				cancel()
				return
			}
		}
	}
}

// pause starts a politeness wait; resume ends it. Waits may nest.
func (b *budget) pause() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.waiting == 0 {
		b.pausedAt = b.now()
	}
	b.waiting++
}

func (b *budget) resume() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.waiting--
	if b.waiting == 0 {
		b.paused += b.now().Sub(b.pausedAt)
	}
}

// exhausted reports whether the network time used has reached the limit. It stays true once so.
func (b *budget) exhausted() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.spent {
		return true
	}
	used := b.now().Sub(b.start) - b.paused
	if b.waiting > 0 {
		used -= b.now().Sub(b.pausedAt)
	}
	if used >= b.limit {
		b.spent = true
	}
	return b.spent
}
