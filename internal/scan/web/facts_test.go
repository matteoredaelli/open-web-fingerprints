// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"fmt"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

const factsPage = `<!doctype html><html lang="it-IT"><head>
<title>
  Acme &amp; Figli —   Home
</title>
<meta name="description" content="  Il sito di  Acme. ">
<meta name="robots" content="INDEX, Follow">
<meta property="og:title" content="Acme OG"><meta property="og:type" content="website"><meta property="og:site_name" content="Acme">
<meta property="og:title" content="second og title is ignored">
<link rel="canonical" href="/home?utm=1#top">
<link rel="alternate" hreflang="EN" href="/en/"><link rel="alternate" hreflang="it" href="/">
<link rel="alternate" type="application/rss+xml" href="/feed.xml"><link rel="alternate" type="application/atom+xml" href="https://other.example/atom">
<script type="application/ld+json">{"@context":"https://schema.org","@graph":[{"@type":"Organization"},{"@type":["WebSite","Thing"],"x":{"@type":"SearchAction"}}]}</script>
<script type="application/ld+json">{ not json </script>
<title>a second title is ignored</title>
</head><body>
<svg><title>an SVG title</title></svg>
<h1>  Benvenuti   in <b>Acme</b> </h1><h1>Secondo</h1><h2>a</h2><h2>b</h2><h2>c</h2>
<a class="cta" href="/buy">Compra</a><a class="cta" href="/try?x=1">Prova</a><a class="other">Altro</a>
</body></html>`

func TestPageFacts(t *testing.T) {
	f := PageFacts([]byte(factsPage), "https://www.acme.example/index.html")
	if f == nil {
		t.Fatal("no facts")
	}
	if f.Title != "Acme & Figli — Home" {
		t.Errorf("title (entities decoded, white space collapsed, the first one wins, not the SVG's): %q", f.Title)
	}
	if f.Description != "Il sito di Acme." || f.Lang != "it-IT" || f.RobotsMeta != "index, follow" {
		t.Errorf("description %q lang %q robots %q", f.Description, f.Lang, f.RobotsMeta)
	}
	if f.OpenGraph["title"] != "Acme OG" || f.OpenGraph["type"] != "website" || f.OpenGraph["site_name"] != "Acme" || len(f.OpenGraph) != 3 {
		t.Errorf("open graph: %v", f.OpenGraph)
	}
	if f.Canonical != "https://www.acme.example/home?utm=1" {
		t.Errorf("canonical (resolved, without the fragment): %q", f.Canonical)
	}
	if strings.Join(f.Hreflang, ",") != "en,it" {
		t.Errorf("hreflang: %v", f.Hreflang)
	}
	if strings.Join(f.Feeds, ",") != "https://other.example/atom,https://www.acme.example/feed.xml" {
		t.Errorf("feeds: %v", f.Feeds)
	}
	if strings.Join(f.JSONLDTypes, ",") != "Organization,SearchAction,Thing,WebSite" {
		t.Errorf("json-ld types (nested, arrays; the broken block is ignored): %v", f.JSONLDTypes)
	}
	if len(f.H1) != 2 || f.H1[0] != "Benvenuti in Acme" || f.H1Count != 2 || f.H2Count != 3 {
		t.Errorf("headings: %v h1=%d h2=%d", f.H1, f.H1Count, f.H2Count)
	}
}

func TestPageFactsNothing(t *testing.T) {
	for name, body := range map[string]string{"empty": "", "spaces": "  \n ", "no facts": "<p>just text</p>"} {
		if f := PageFacts([]byte(body), "https://x.example/"); f != nil {
			t.Errorf("%s: %+v", name, f)
		}
	}
}

func TestPageFactsAreBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><head><title>" + strings.Repeat("é", 1000) + "</title></head><body>")
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&b, "<h1>h%d</h1><link rel=alternate hreflang=l%d href=/%d>", i, i, i)
	}
	b.WriteString("</body></html>")
	f := PageFacts([]byte(b.String()), "https://x.example/")
	if n := utf8.RuneCountInString(f.Title); n != maxTitle+1 || !strings.HasSuffix(f.Title, "…") || !utf8.ValidString(f.Title) {
		t.Errorf("a long title is cut at a rune boundary: %d runes", n)
	}
	if len(f.H1) != maxH1Kept || f.H1Count != 40 {
		t.Errorf("h1: kept %d of %d", len(f.H1), f.H1Count)
	}
	if len(f.Hreflang) > maxListKept {
		t.Errorf("hreflang: %d", len(f.Hreflang))
	}
}

func TestPageFactsKeepMarkupAsText(t *testing.T) {
	f := PageFacts([]byte(`<html><head><title>&lt;script&gt;alert(1)&lt;/script&gt;</title></head></html>`), "https://x.example/")
	if f.Title != "<script>alert(1)</script>" {
		t.Errorf("the title is the text the site wrote: %q (the report escapes it)", f.Title)
	}
}

func TestSelect(t *testing.T) {
	sels, err := ParseSelectors([]string{"h1", "a.cta::attr(href)", "h2::text", "h3", "a.cta::attr(href)"})
	if err != nil {
		t.Fatal(err)
	}
	if len(sels) != 4 {
		t.Fatalf("a repeated selector counts once: %d", len(sels))
	}
	ex := Select([]byte(factsPage), "https://www.acme.example/", sels)
	got := map[string][]string{}
	total := map[string]int{}
	for _, e := range ex {
		got[e.Selector] = e.Values
		total[e.Selector] = e.Total
		if e.Page != "https://www.acme.example/" {
			t.Errorf("page: %q", e.Page)
		}
	}
	if strings.Join(got["h1"], "|") != "Benvenuti in Acme|Secondo" {
		t.Errorf("h1: %v", got["h1"])
	}
	if strings.Join(got["a.cta::attr(href)"], "|") != "/buy|/try?x=1" {
		t.Errorf("attr: %v (raw attribute values, not resolved)", got["a.cta::attr(href)"])
	}
	if strings.Join(got["h2::text"], "|") != "a|b|c" {
		t.Errorf("h2: %v", got["h2::text"])
	}
	if _, ok := got["h3"]; ok {
		t.Error("a selector that matched nothing must not appear")
	}
	if len(ex) != 3 {
		t.Errorf("extracts: %d", len(ex))
	}
}

func TestSelectIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("<body>")
	for i := 0; i < 80; i++ {
		fmt.Fprintf(&b, "<li>%s</li>", strings.Repeat("x", 500))
	}
	b.WriteString("<li></li></body>")
	sels, _ := ParseSelectors([]string{"li"})
	ex := Select([]byte(b.String()), "https://x.example/", sels)
	if len(ex) != 1 || ex[0].Total != 81 || len(ex[0].Values) != maxValues {
		t.Fatalf("total and kept: %+v", ex)
	}
	if n := utf8.RuneCountInString(ex[0].Values[0]); n != maxValueRunes+1 {
		t.Errorf("value length: %d", n)
	}
}

func TestParseSelectorRefusals(t *testing.T) {
	for name, spec := range map[string]string{
		"empty": "", "spaces": "   ", "only a suffix": "::text", "bad css": "h1[", "needs a browser": "div::prop(innerText)",
		"too long": strings.Repeat("a", 201),
	} {
		if _, err := ParseSelector(spec); err == nil {
			t.Errorf("%s: %q must be refused", name, spec)
		}
	}
	many := make([]string, MaxSelectors+1)
	for i := range many {
		many[i] = fmt.Sprintf("h%d", i%6+1) + strings.Repeat(" b", i)
	}
	if _, err := ParseSelectors(many); err == nil {
		t.Error("more than MaxSelectors must be refused")
	}
	if _, err := ParseSelector("a::attr(href)"); err != nil {
		t.Error(err)
	}
}

func TestSelectNothing(t *testing.T) {
	sels, _ := ParseSelectors([]string{"h1"})
	if Select(nil, "https://x.example/", sels) != nil || Select([]byte("<h1>x</h1>"), "https://x.example/", nil) != nil {
		t.Error("no body or no selector gives nothing")
	}
}

func TestTextFromTheSiteHasNoControlCharacters(t *testing.T) {
	f := PageFacts([]byte("<html><head><title>safe\x1b[2J\x1b[31mred\u202egnp.exe\x07 end</title></head><body><h1>a\x00b\u2028c</h1></body></html>"), "https://x.example/")
	for _, v := range []string{f.Title, f.H1[0]} {
		for _, r := range v {
			if unicode.IsControl(r) || r == '\u202e' || r == '\u2028' {
				t.Errorf("control character %U in %q", r, v)
			}
		}
	}
	if f.Title != "safe [2J [31mred gnp.exe end" || f.H1[0] != "ab c" {
		t.Errorf("title %q, h1 %q", f.Title, f.H1)
	}
}
