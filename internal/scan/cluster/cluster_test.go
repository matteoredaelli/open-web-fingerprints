// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package cluster

import (
	"fmt"
	"strings"
	"testing"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

func TestBuildLinksThroughSharedKeys(t *testing.T) {
	sites := []Site{
		{"a.example", []string{"google_analytics UA-1-1", "hotjar 5"}},
		{"b.example", []string{"google_analytics UA-1-1"}},
		{"c.example", []string{"hotjar 5", "matomo m/3"}}, // linked to a by hotjar
		{"d.example", []string{"matomo m/3"}},             // linked to c by matomo, so to a and b as well
		{"e.example", []string{"google_adsense pub-9"}},   // alone
		{"f.example", []string{"x 1"}},
		{"g.example", []string{"x 1"}},
	}
	r := Build(sites, 0, 0)
	if len(r.Clusters) != 2 || r.Linked != 6 || r.Sites != 7 {
		t.Fatalf("%+v", r)
	}
	if got := strings.Join(r.Clusters[0].Sites, ","); got != "a.example,b.example,c.example,d.example" {
		t.Errorf("first cluster %s", got)
	}
	if r.Clusters[0].Shared[0].Key != "google_analytics UA-1-1" && r.Clusters[0].Shared[0].Sites != 2 {
		t.Errorf("shared %+v", r.Clusters[0].Shared)
	}
	if got := strings.Join(r.Clusters[1].Sites, ","); got != "f.example,g.example" {
		t.Errorf("second cluster %s", got)
	}
}

func TestCommonKeysAreIgnored(t *testing.T) {
	var sites []Site
	for i := 0; i < 5; i++ {
		sites = append(sites, Site{fmt.Sprintf("s%d.example", i), []string{"certificate organization Big Host"}})
	}
	r := Build(sites, 3, 2)
	if len(r.Clusters) != 0 || len(r.Ignored) != 1 || r.Ignored[0].Sites != 5 {
		t.Errorf("%+v", r)
	}
	if r := Build(sites, 10, 6); len(r.Clusters) != 0 {
		t.Errorf("min size: %+v", r)
	}
}

func TestKeysOf(t *testing.T) {
	r := &scan.Result{Identifiers: []scan.Identifier{{Kind: "hotjar", Value: "7"}, {Kind: "hotjar", Value: "7"}},
		Host: &scan.Host{TLS: &scan.TLS{Subject: "CN=a.example,O=Acme SpA"}}}
	k := KeysOf(r)
	if len(k) != 2 || k[0] != "hotjar 7" || k[1] != "certificate organization Acme SpA" {
		t.Errorf("%v", k)
	}
}
