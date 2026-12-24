// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package bot

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/fetch"
)

func TestPoliteWaitsDoNotCountTowardTheDomainLimit(t *testing.T) {
	s := newSite(t, "")
	v := newVirtual()
	p := newTestPool(v, PoolOptions{PerHostDelay: 10 * time.Second})
	b := &budget{now: v.Now, start: v.Now(), limit: 5 * time.Second}
	ctx := context.WithValue(context.Background(), budgetKey{}, b)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.URL+"/a", nil)
	if _, err := p.RoundTripper().RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if v.Now().Sub(b.start) < 10*time.Second {
		t.Fatalf("the waits did not happen: %v", v.Now().Sub(b.start))
	}
	if b.exhausted() {
		t.Fatal("the politeness waits used the domain's network time")
	}
	v.advance(6 * time.Second)
	if !b.exhausted() {
		t.Fatal("network time over the limit not seen")
	}
}

func TestBudgetCutsSlowNetworkAndKeepsItCut(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()
	ctx, cancel := withBudget(context.Background(), 100*time.Millisecond, time.Now)
	defer cancel()
	start := time.Now()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, slow.URL, nil)
	if _, err := http.DefaultClient.Do(req); err == nil {
		t.Fatal("a request past the limit was not cut")
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("the cut came too late: %v", time.Since(start))
	}
	b := ctx.Value(budgetKey{}).(*budget)
	if !b.exhausted() {
		t.Fatal("the budget should stay spent")
	}
}

func TestClientTimeoutDoesNotCountPoliteWaits(t *testing.T) {
	s := newSite(t, "")
	p := NewPool(PoolOptions{Base: &http.Transport{}, PerHostDelay: 150 * time.Millisecond})
	f := fetch.New(fetch.Options{Transport: p.RoundTripper(), Timeout: 50 * time.Millisecond})
	if _, err := f.Get(context.Background(), s.URL+"/a"); err != nil {
		t.Fatalf("the client timeout counted the politeness waits: %v", err)
	}
}
