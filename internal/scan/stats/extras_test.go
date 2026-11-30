// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package stats

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/lifecycle"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/batch"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
	"github.com/matteoredaelli/open-web-fingerprints/schemas"
)

func ltech(id, name, version string) scan.Technology {
	return scan.Technology{ID: id, Name: name, Version: version, Confidence: 0.8, Categories: []string{"CMS"}, Evidence: []scan.Evidence{{Observation: "html"}}}
}

func lcDoc() *lifecycle.Document {
	d := func(s string) lifecycle.DateOrBool { return lifecycle.DateOrBool{Set: true, Date: s} }
	res := &lifecycle.Result{Products: []lifecycle.DocProduct{
		{Product: "wordpress", Name: "WordPress", TechnologyID: "tech_wp", TechnologySlug: "wordpress", Match: lifecycle.MatchMap, Cycles: []lifecycle.DocCycle{
			{Cycle: "6.4", EOL: d("2024-01-01")}, {Cycle: "6.5", EOL: d("2099-01-01")}}},
		{Product: "php", Name: "PHP", TechnologyID: "tech_php", TechnologySlug: "php", Match: lifecycle.MatchMap, Cycles: []lifecycle.DocCycle{
			{Cycle: "7.4", EOL: d("2022-11-28")}, {Cycle: "8.5", EOAS: d("2099-01-01"), EOL: d("2099-12-31")},
			{Cycle: "8.4", EOAS: d("2020-01-01"), EOL: d("2099-12-31")}}},
	}}
	doc := lifecycle.Build(res, "r1", "unreviewed", "", time.Now())
	return &doc
}

func siteResult(status int, techs []scan.Technology, links ...scan.Link) []byte {
	r := scan.Result{
		SchemaVersion: scan.SchemaVersion, ScannedAt: time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC),
		Pages: []scan.Page{{Status: status}}, Technologies: techs, Links: links,
		Coverage: scan.Coverage{RulesTotal: 10, RulesEvaluated: 6},
		Registry: scan.RegistryRef{ContentSHA256: "sha256:abc", Sources: []string{"s"}},
	}
	b, _ := json.Marshal(r)
	return b
}

func ext(kind, url, domain string) scan.Link {
	return scan.Link{URL: url, Kind: kind, Domain: domain, FoundIn: "https://x.example/"}
}

func batchOf(t *testing.T) *batch.Store {
	t.Helper()
	ctx := context.Background()
	st, err := batch.Open(ctx, filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	_, _ = st.Add(ctx, []batch.Site{{Domain: "a.example", Rank: 1}, {Domain: "b.example", Rank: 2}, {Domain: "c.example", Rank: 3}, {Domain: "d.example", Rank: 4}})
	now := time.Now()
	tags := ext("script", "https://tags.tracker.example/t.js", "tracker.example")
	img := ext("img", "https://cdn.example.net/a.png", "example.net")
	_ = st.SaveDone(ctx, "a.example", 200, siteResult(200, []scan.Technology{ltech("tech_wp", "WordPress", "6.4.1"), ltech("tech_php", "PHP", "7.4.3")}, tags, img), now)
	_ = st.SaveDone(ctx, "b.example", 200, siteResult(200, []scan.Technology{ltech("tech_wp", "WordPress", "6.4.2"), ltech("tech_php", "PHP", "8.5.1")}, tags), now)
	_ = st.SaveDone(ctx, "c.example", 200, siteResult(200, []scan.Technology{ltech("tech_wp", "WordPress", "6.5.0")}), now)
	_ = st.SaveDone(ctx, "d.example", 403, siteResult(403, []scan.Technology{ltech("tech_wp", "WordPress", "6.4.1")}, tags), now) // not reached
	return st
}

func TestLifecycleStats(t *testing.T) {
	st := batchOf(t)
	s, err := Compute(context.Background(), st, Options{MinSites: 2, Lifecycle: lcDoc()})
	if err != nil {
		t.Fatal(err)
	}
	l := s.Lifecycle
	if l == nil || l.Sites != 3 || l.Source != "endoflife-date" || l.Redistributable != "unreviewed" {
		t.Fatalf("lifecycle: %+v", l)
	}
	// a and b have WordPress 6.4 (eol); c has 6.5 (supported). d was not reached.
	got := map[string]int{}
	for _, c := range l.Statuses {
		got[c.Name] = c.Sites
	}
	if got["eol"] != 2 || got["supported"] != 1 || got["security_only"] != 0 || l.Statuses[0].Share != 0.6667 {
		t.Errorf("statuses: %+v", l.Statuses)
	}
	var wp, php *scan.StatLifecycleTech
	for i := range l.Technologies {
		switch l.Technologies[i].Name {
		case "WordPress":
			wp = &l.Technologies[i]
		case "PHP":
			php = &l.Technologies[i]
		}
	}
	if wp == nil || wp.Sites != 3 || wp.EOL != 2 || wp.Supported != 1 || wp.ShareEOL != 0.6667 {
		t.Errorf("WordPress: %+v", wp)
	}
	if php == nil || php.Sites != 2 || php.EOL != 1 || php.Supported != 1 {
		t.Errorf("PHP: %+v", php)
	}
	// "PHP 7.4 (eol)" is on one site, under min_sites: counted in the technology, not named as a line.
	if len(l.Lines) != 1 || l.Lines[0].Name != "WordPress 6.4 (eol)" || l.Lines[0].Sites != 2 {
		t.Errorf("lines: %+v", l.Lines)
	}
	b, _ := json.Marshal(s)
	if err := schemas.ValidateStats(b); err != nil {
		t.Fatalf("the statistics must satisfy their schema: %v", err)
	}
}

func TestLifecycleStatsNeedASource(t *testing.T) {
	s, err := Compute(context.Background(), batchOf(t), Options{MinSites: 2})
	if err != nil {
		t.Fatal(err)
	}
	if s.Lifecycle != nil {
		t.Errorf("without a lifecycle file and without scans that carry one there is no block: %+v", s.Lifecycle)
	}
}

func TestLifecycleStatsFromScansThatCarryIt(t *testing.T) {
	ctx := context.Background()
	st, err := batch.Open(ctx, filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	_, _ = st.Add(ctx, []batch.Site{{Domain: "a.example"}, {Domain: "b.example"}})
	for _, d := range []string{"a.example", "b.example"} {
		tc := ltech("", "PHP", "7.4.3")
		tc.Lifecycle = &scan.Lifecycle{Product: "php", Cycle: "7.4", Status: "eol", EOL: "2022-11-28"}
		r := scan.Result{SchemaVersion: scan.SchemaVersion, Pages: []scan.Page{{Status: 200}}, Technologies: []scan.Technology{tc},
			LifecycleSource: &scan.LifecycleRef{Source: "endoflife-date", URL: "https://example.org", Revision: "r1", License: "MIT", Redistributable: "unreviewed"}}
		b, _ := json.Marshal(r)
		_ = st.SaveDone(ctx, d, 200, b, time.Now())
	}
	s, err := Compute(ctx, st, Options{MinSites: 2})
	if err != nil {
		t.Fatal(err)
	}
	if s.Lifecycle == nil || s.Lifecycle.Sites != 2 || s.Lifecycle.Lines[0].Name != "PHP 7.4 (eol)" || s.Lifecycle.Revision != "r1" {
		t.Errorf("lifecycle: %+v", s.Lifecycle)
	}
}

func TestThirdPartyStats(t *testing.T) {
	s, err := Compute(context.Background(), batchOf(t), Options{MinSites: 2})
	if err != nil {
		t.Fatal(err)
	}
	tp := s.ThirdParties
	if tp == nil || tp.Sites != 3 || tp.WithThirdParties != 2 || tp.WithActive != 2 {
		t.Fatalf("third parties: %+v", tp)
	}
	// tracker.example is on two sites; example.net on one (under min_sites): not named.
	if len(tp.Domains) != 1 || tp.Domains[0].Name != "tracker.example" || tp.Domains[0].Sites != 2 || tp.Domains[0].Share != 0.6667 {
		t.Errorf("domains: %+v", tp.Domains)
	}
	if len(tp.ActiveDomains) != 1 || tp.ActiveDomains[0].Name != "tracker.example" {
		t.Errorf("active domains: %+v", tp.ActiveDomains)
	}
	if tp.MedianDomains != 1 || tp.MeanDomains != 1 {
		t.Errorf("median %d mean %v", tp.MedianDomains, tp.MeanDomains)
	}
	if tp.Listed != nil {
		t.Errorf("no lists were used: %+v", tp.Listed)
	}
	b, _ := json.Marshal(s)
	if err := schemas.ValidateStats(b); err != nil {
		t.Fatalf("the statistics must satisfy their schema: %v", err)
	}
	// No site name is in the output of this block.
	for _, name := range []string{"a.example", "b.example", "c.example"} {
		if containsStr(string(b), name) {
			t.Errorf("a site name leaked: %s", name)
		}
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestLifecycleWorstStatusOfASite(t *testing.T) {
	ctx := context.Background()
	st, err := batch.Open(ctx, filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	_, _ = st.Add(ctx, []batch.Site{{Domain: "a.example"}, {Domain: "b.example"}, {Domain: "c.example"}})
	now := time.Now()
	// a: one technology past life and one on security fixes only: the site counts as eol.
	_ = st.SaveDone(ctx, "a.example", 200, siteResult(200, []scan.Technology{ltech("tech_wp", "WordPress", "6.4.1"), ltech("tech_php", "PHP", "8.4.1")}), now)
	// b: security fixes only and supported: security_only. c: supported only.
	_ = st.SaveDone(ctx, "b.example", 200, siteResult(200, []scan.Technology{ltech("tech_php", "PHP", "8.4.2"), ltech("tech_wp", "WordPress", "6.5.0")}), now)
	_ = st.SaveDone(ctx, "c.example", 200, siteResult(200, []scan.Technology{ltech("tech_wp", "WordPress", "6.5.1")}), now)
	s, err := Compute(ctx, st, Options{MinSites: 1, Lifecycle: lcDoc()})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, c := range s.Lifecycle.Statuses {
		got[c.Name] = c.Sites
	}
	if got["eol"] != 1 || got["security_only"] != 1 || got["supported"] != 1 {
		t.Errorf("each site counts once, by its worst status: %+v", s.Lifecycle.Statuses)
	}
}

func TestStatsNeverCarryPageTextOrExtracts(t *testing.T) {
	ctx := context.Background()
	st, err := batch.Open(ctx, filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	_, _ = st.Add(ctx, []batch.Site{{Domain: "a.example"}, {Domain: "b.example"}, {Domain: "c.example"}})
	for _, d := range []string{"a.example", "b.example", "c.example"} {
		r := scan.Result{
			SchemaVersion: scan.SchemaVersion, ScannedAt: time.Now(),
			Pages: []scan.Page{{Status: 200, Facts: &scan.PageFacts{Title: "SECRET-TITLE", Description: "SECRET-DESC", H1: []string{"SECRET-H1"},
				Canonical: "https://secret-canonical.example/", Feeds: []string{"https://secret-feed.example/f"}}}},
			Extracts:     []scan.Extract{{Selector: "h1", Page: "https://secret-page.example/", Values: []string{"SECRET-EXTRACT"}, Total: 1}},
			Technologies: []scan.Technology{ltech("tech_wp", "WordPress", "6.5.0")},
			Registry:     scan.RegistryRef{ContentSHA256: "sha256:abc"},
		}
		b, _ := json.Marshal(r)
		_ = st.SaveDone(ctx, d, 200, b, time.Now())
	}
	s, err := Compute(ctx, st, Options{MinSites: 1})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(s)
	for _, leak := range []string{"SECRET", "secret-"} {
		if containsStr(string(b), leak) {
			t.Errorf("page text leaked into the statistics: %s", leak)
		}
	}
}

func advResult(status int, techs []scan.Technology) []byte {
	r := scan.Result{
		SchemaVersion: scan.SchemaVersion, ScannedAt: time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC),
		Pages: []scan.Page{{Status: status}}, Technologies: techs,
		Coverage: scan.Coverage{RulesTotal: 10, RulesEvaluated: 6},
		Registry: scan.RegistryRef{ContentSHA256: "sha256:abc", Sources: []string{"s"}},
		AdvisorySource: &scan.AdvisoryRef{Notice: "not a verdict",
			Sources: []scan.AdvisorySource{{Source: "nist-nvd", URL: "https://nvd.nist.gov", Revision: "abc", License: "x", Redistributable: "unreviewed"}}},
	}
	b, _ := json.Marshal(r)
	return b
}

func atech(name, version string, ids ...string) scan.Technology {
	t := ltech("tech_"+name, name, version)
	t.Advisories = &scan.Advisories{Listed: []scan.Advisory{}}
	for _, id := range ids {
		t.Advisories.Listed = append(t.Advisories.Listed, scan.Advisory{ID: id, KnownExploited: id == "CVE-2021-0002"})
	}
	return t
}

func TestAdvisoryStats(t *testing.T) {
	ctx := context.Background()
	st, err := batch.Open(ctx, filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	_, _ = st.Add(ctx, []batch.Site{{Domain: "a.example"}, {Domain: "b.example"}, {Domain: "c.example"}, {Domain: "d.example"}, {Domain: "e.example"}})
	now := time.Now()
	_ = st.SaveDone(ctx, "a.example", 200, advResult(200, []scan.Technology{atech("nginx", "1.18.0", "CVE-2021-0001", "CVE-2021-0002")}), now)
	_ = st.SaveDone(ctx, "b.example", 200, advResult(200, []scan.Technology{atech("nginx", "1.19.0", "CVE-2021-0001")}), now)
	_ = st.SaveDone(ctx, "c.example", 200, advResult(200, []scan.Technology{atech("nginx", "1.27.0")}), now)                 // covered, none listed
	_ = st.SaveDone(ctx, "d.example", 200, siteResult(200, []scan.Technology{ltech("x", "Hugo", "0.1")}), now)               // no advisories at all
	_ = st.SaveDone(ctx, "e.example", 403, advResult(403, []scan.Technology{atech("nginx", "1.1.0", "CVE-2021-0001")}), now) // not reached
	s, err := Compute(ctx, st, Options{MinSites: 2})
	if err != nil {
		t.Fatal(err)
	}
	a := s.Advisories
	if a == nil || a.Sites != 3 || a.WithListed != 2 || a.WithKEV != 1 {
		t.Fatalf("advisories: %+v", a)
	}
	if len(a.CVEs) != 1 || a.CVEs[0].Name != "CVE-2021-0001" || a.CVEs[0].Sites != 2 {
		t.Errorf("a CVE seen on one site (CVE-2021-0002) must not be named: %+v", a.CVEs)
	}
	if len(a.KnownExploited) != 0 {
		t.Errorf("a KEV CVE on one site must not be named: %+v", a.KnownExploited)
	}
	if len(a.Technologies) != 1 || a.Technologies[0].Name != "nginx" || a.Technologies[0].Sites != 3 || a.Technologies[0].WithListed != 2 || a.Technologies[0].WithKEV != 1 {
		t.Errorf("technologies: %+v", a.Technologies)
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.ValidateStats(b); err != nil {
		t.Fatalf("the statistics must satisfy the schema: %v", err)
	}
	// No site is named anywhere in the statistics.
	for _, d := range []string{"a.example", "b.example", "c.example"} {
		if containsStr(string(b), d) {
			t.Errorf("%s leaked into the statistics", d)
		}
	}
	// Without advisories in the results there is no block.
	st2 := batchOf(t)
	if s2, err := Compute(ctx, st2, Options{MinSites: 2}); err != nil || s2.Advisories != nil {
		t.Errorf("no advisories were stored: %v %+v", err, s2.Advisories)
	}
}
