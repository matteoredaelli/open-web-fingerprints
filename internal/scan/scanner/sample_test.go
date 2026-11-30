// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestSectionOf(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.com/": "/", "https://a.com": "/", "https://a.com/robots.txt": "/", "https://a.com/Blog/2024/x": "blog", "https://a.com/about": "about",
	} {
		u, _ := url.Parse(in)
		if got := sectionOf(u); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

func TestSampleDiverseCoversSections(t *testing.T) {
	var urls []string
	for i := 0; i < 40; i++ {
		urls = append(urls, fmt.Sprintf("https://a.com/blog/post-%02d", i))
	}
	urls = append(urls, "https://a.com/shop/item-1", "https://a.com/shop/item-2", "https://a.com/contact", "https://a.com/",
		"https://a.com/file.pdf", "https://a.com/search?q=x", "https://other.org/x/y", "https://a.com/seen")
	got := sampleDiverse(urls, "a.com", 5, map[string]bool{"a.com/seen": true})
	if len(got) != 5 {
		t.Fatalf("%v", got)
	}
	sections := map[string]bool{}
	for _, g := range got {
		u, _ := url.Parse(g)
		sections[sectionOf(u)] = true
		if strings.Contains(g, "other.org") || strings.Contains(g, ".pdf") || strings.Contains(g, "?") || g == "https://a.com/" || strings.HasSuffix(g, "/seen") {
			t.Errorf("must not be chosen: %s", g)
		}
	}
	if !sections["blog"] || !sections["shop"] || !sections["contact"] {
		t.Errorf("every section must be represented: %v", got)
	}
	// Deterministic, and inside a section the picks are spread, not the first ones.
	again := sampleDiverse(urls, "a.com", 5, map[string]bool{"a.com/seen": true})
	if strings.Join(again, ",") != strings.Join(got, ",") {
		t.Error("not deterministic")
	}
	blog := sampleDiverse(urls[:40], "a.com", 3, nil)
	if blog[0] != "https://a.com/blog/post-20" || blog[1] == "https://a.com/blog/post-01" {
		t.Errorf("spread: %v", blog)
	}
}

func TestInterleave(t *testing.T) {
	got := interleave([]string{"https://a.com/1", "https://a.com/2"}, []string{"https://a.com/x", "https://a.com/1/", "https://a.com/y"})
	if strings.Join(got, " ") != "https://a.com/1 https://a.com/x https://a.com/2 https://a.com/y" {
		t.Errorf("%v", got)
	}
}
