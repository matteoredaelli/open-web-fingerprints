// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

func TestLifecycleText(t *testing.T) {
	for _, c := range []struct {
		l    scan.Lifecycle
		want string
	}{
		{scan.Lifecycle{Status: "eol", EOL: "2022-11-28"}, "END OF LIFE since 2022-11-28"},
		{scan.Lifecycle{Status: "eol"}, "END OF LIFE"},
		{scan.Lifecycle{Status: "security_only", EOAS: "2024-12-31", EOL: "2026-12-31"}, "security fixes only (active support ended 2024-12-31), ends 2026-12-31"},
		{scan.Lifecycle{Status: "security_only"}, "security fixes only (active support ended)"},
		{scan.Lifecycle{Status: "supported", EOL: "2030-12-31"}, "supported until 2030-12-31"},
		{scan.Lifecycle{Status: "supported"}, "supported"},
	} {
		if got := lifecycleText(&c.l); got != c.want {
			t.Errorf("%+v: %q, want %q", c.l, got, c.want)
		}
	}
}

func TestPrintLifecycle(t *testing.T) {
	var out bytes.Buffer
	printLifecycle(&out, &scan.Result{Technologies: []scan.Technology{{Name: "PHP", Version: "8.2.1"}}})
	if out.Len() != 0 {
		t.Errorf("without a lifecycle file nothing is printed: %q", out.String())
	}
	r := &scan.Result{
		LifecycleSource: &scan.LifecycleRef{Source: "endoflife-date", Revision: "601e296789afdd2110b87cdcc32ae86acd9d41a6"},
		Technologies: []scan.Technology{
			{Name: "PHP", Version: "8.2.1", Lifecycle: &scan.Lifecycle{Cycle: "8.2", Status: "eol", EOL: "2026-12-31"}},
			{Name: "nginx"},
		},
	}
	printLifecycle(&out, r)
	got := out.String()
	for _, want := range []string{"LIFECYCLE (endoflife-date @ 601e296789af, 1 of the versions found", "PHP 8.2.1: line 8.2, END OF LIFE since 2026-12-31", "not a verdict"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "nginx") {
		t.Errorf("a technology without a lifecycle must not be listed:\n%s", got)
	}
}

func TestPrintThirdParties(t *testing.T) {
	var out bytes.Buffer
	printThirdParties(&out, &scan.Result{}, false)
	if out.Len() != 0 {
		t.Errorf("no third parties, nothing printed: %q", out.String())
	}
	r := &scan.Result{ThirdParties: []scan.ThirdParty{
		{Domain: "cdn.example", Resources: map[string]int{"image": 2}, Count: 2},
		{Domain: "tags.example", Resources: map[string]int{"script": 1}, Count: 1, Active: true,
			Technologies: []string{"Google Tag Manager"}, Listed: &scan.ListHit{List: "mine", Category: "tracking"}},
	}}
	printThirdParties(&out, r, false)
	got := out.String()
	if !strings.Contains(got, "THIRD PARTIES (2 domains, 1 can run code") {
		t.Errorf("header: %s", got)
	}
	// Domains that can run code come first, even with fewer resources.
	if strings.Index(got, "tags.example") > strings.Index(got, "cdn.example") {
		t.Errorf("active domains first:\n%s", got)
	}
	for _, want := range []string{"script 1", "Google Tag Manager", "[tracking: mine]", "image 2"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	// More than ten: the rest is counted, not listed, unless --verbose.
	many := &scan.Result{}
	for i := 0; i < 13; i++ {
		many.ThirdParties = append(many.ThirdParties, scan.ThirdParty{Domain: "d" + string(rune('a'+i)) + ".example", Resources: map[string]int{"image": 1}, Count: 1})
	}
	out.Reset()
	printThirdParties(&out, many, false)
	if !strings.Contains(out.String(), "... 3 more") || strings.Contains(out.String(), "dm.example") {
		t.Errorf("truncation:\n%s", out.String())
	}
	out.Reset()
	printThirdParties(&out, many, true)
	if !strings.Contains(out.String(), "dm.example") {
		t.Errorf("verbose lists all:\n%s", out.String())
	}
}

func TestPrintFactsAndExtracts(t *testing.T) {
	var out bytes.Buffer
	printFacts(&out, nil)
	printExtracts(&out, &scan.Result{})
	if out.Len() != 0 {
		t.Errorf("nothing to say, nothing printed: %q", out.String())
	}
	printFacts(&out, &scan.PageFacts{Title: "Acme", H1: []string{"One", "Two"}, Lang: "it", Canonical: "https://a.example/", Hreflang: []string{"en", "it"},
		JSONLDTypes: []string{"Organization"}, Feeds: []string{"https://a.example/feed"}})
	printExtracts(&out, &scan.Result{Extracts: []scan.Extract{{Selector: "h2", Page: "https://a.example/", Values: []string{"a", "b"}, Total: 5}}})
	got := out.String()
	for _, want := range []string{"title: Acme", "h1: One | Two", "lang it", "canonical https://a.example/", "2 languages", "json-ld Organization", "1 feed(s)",
		"EXTRACTED (1 selector hits", "h2  [https://a.example/] (+3 more)", "    a", "    b"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}
