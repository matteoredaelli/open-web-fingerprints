// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package stats

import (
	"context"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/batch"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/bot"
)

// Totals are the counts of the domains a source holds. Blocked domains (crawl only) are in
// Listed and in none of the other counts: they were never scanned, so they are no denominator.
type Totals struct {
	Listed, Scanned, Failed, Pending int
	// ByError counts the failed domains per error class ("dns", "timeout"...).
	ByError map[string]int
}

// Source is what the statistics read: a batch (`owfscan batch run`) or a crawl (`owfscan bot`).
type Source interface {
	Totals(ctx context.Context) (Totals, error)
	Meta(ctx context.Context) (map[string]string, error)
	// EachDone calls fn for every scanned domain, in domain order, with its result JSON.
	EachDone(ctx context.Context, fn func(domain string, status int, resultJSON []byte) error) error
}

// FromBatch reads a batch store.
func FromBatch(st *batch.Store) Source { return batchSource{st} }

// FromBot reads a crawl store (bot.db). Failed means the last attempt failed (retried later);
// leased counts as pending, because the next claim treats an expired lease so.
func FromBot(st *bot.Store) Source { return botSource{st} }

type batchSource struct{ st *batch.Store }

func (b batchSource) Totals(ctx context.Context) (Totals, error) {
	c, err := b.st.Counts(ctx)
	if err != nil {
		return Totals{}, err
	}
	return Totals{Listed: c.Total, Scanned: c.Done, Failed: c.Failed, Pending: c.Pending, ByError: c.ByError}, nil
}

func (b batchSource) Meta(ctx context.Context) (map[string]string, error) { return b.st.Meta(ctx) }

func (b batchSource) EachDone(ctx context.Context, fn func(string, int, []byte) error) error {
	return b.st.EachDone(ctx, fn)
}

type botSource struct{ st *bot.Store }

func (b botSource) Totals(ctx context.Context) (Totals, error) {
	st, err := b.st.Status(ctx)
	if err != nil {
		return Totals{}, err
	}
	t := Totals{ByError: st.FailedBy}
	for state, n := range st.ByState {
		t.Listed += n
		switch state {
		case bot.StateDone:
			t.Scanned += n
		case bot.StateFailed:
			t.Failed += n
		case bot.StatePending, bot.StateLeased:
			t.Pending += n
		}
	}
	return t, nil
}

func (b botSource) Meta(ctx context.Context) (map[string]string, error) { return b.st.Meta(ctx) }

func (b botSource) EachDone(ctx context.Context, fn func(string, int, []byte) error) error {
	return b.st.EachDone(ctx, fn)
}
