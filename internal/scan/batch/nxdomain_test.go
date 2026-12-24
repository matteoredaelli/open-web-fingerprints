// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package batch

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestDropUnresolvable(t *testing.T) {
	nx := &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}
	timeout := &net.DNSError{Err: "i/o timeout", Name: "x", IsTimeout: true}
	names := map[string]error{
		"dead.example":        nx,
		"www.dead.example":    nx,
		"wwwonly.example":     nil,
		"www.wwwonly.example": nil,
		"slow.example":        timeout,
		"www.slow.example":    timeout,
	}
	lookup := func(_ context.Context, host string) error {
		if err, ok := names[host]; ok {
			return err
		}
		return nx
	}
	sites := []Site{{Domain: "dead.example", Rank: 1}, {Domain: "wwwonly.example", Rank: 2}, {Domain: "slow.example", Rank: 3}, {Domain: "gone.example", Rank: 4}}
	kept, dropped := DropUnresolvable(context.Background(), sites, 3, lookup)
	if len(dropped) != 2 || dropped[0].Domain != "dead.example" || dropped[1].Domain != "gone.example" {
		t.Errorf("dropped = %v, want dead.example and gone.example", dropped)
	}
	if len(kept) != 2 || kept[0].Domain != "wwwonly.example" || kept[1].Domain != "slow.example" {
		t.Errorf("kept = %v, want wwwonly.example and slow.example in order", kept)
	}
}

func TestDropUnresolvableKeepsOnOtherErrors(t *testing.T) {
	boom := errors.New("network down")
	lookup := func(context.Context, string) error { return boom }
	kept, dropped := DropUnresolvable(context.Background(), []Site{{Domain: "a.example"}}, 1, lookup)
	if len(dropped) != 0 || len(kept) != 1 {
		t.Errorf("kept %d dropped %d, want 1 and 0", len(kept), len(dropped))
	}
}
