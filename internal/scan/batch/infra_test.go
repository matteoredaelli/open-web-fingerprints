// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package batch

import "testing"

func TestIsInfrastructure(t *testing.T) {
	yes := []string{"akamai.net", "e1.akamaiedge.net", "d111.cloudfront.net.", "GVT1.com", "a.b.windowsupdate.com"}
	no := []string{"example.org", "notakamai.net", "akamai.net.example.org", "cloudfront.example.com", "microsoft.com"}
	for _, d := range yes {
		if !IsInfrastructure(d) {
			t.Errorf("%s: want infrastructure", d)
		}
	}
	for _, d := range no {
		if IsInfrastructure(d) {
			t.Errorf("%s: want a site", d)
		}
	}
}

func TestSplitInfrastructure(t *testing.T) {
	in := []Site{{Domain: "google.com", Rank: 1}, {Domain: "akamai.net", Rank: 2}, {Domain: "example.org", Rank: 3}}
	kept, dropped := SplitInfrastructure(in)
	if len(kept) != 2 || kept[0].Domain != "google.com" || kept[1].Domain != "example.org" {
		t.Errorf("kept %v", kept)
	}
	if len(dropped) != 1 || dropped[0].Domain != "akamai.net" {
		t.Errorf("dropped %v", dropped)
	}
}
