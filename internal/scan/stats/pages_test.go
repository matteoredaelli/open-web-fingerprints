// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package stats

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/batch"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
	"github.com/matteoredaelli/open-web-fingerprints/schemas"
)

func yes() *bool { b := true; return &b }

func pageSite(lang, secret string, h *scan.Hygiene, ids []scan.Identifier, files *scan.SiteFiles, del *scan.Delivery, asn []scan.HostASN) []byte {
	r := scan.Result{
		SchemaVersion: scan.SchemaVersion, ScannedAt: time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC),
		Pages:       []scan.Page{{Status: 200, Facts: &scan.PageFacts{Title: secret, Lang: lang, Canonical: "https://" + secret + "/", JSONLDTypes: []string{"Organization", "evil<script>"}, H1Count: 1}, Hygiene: h}},
		Identifiers: ids, Freshness: &scan.Freshness{CopyrightYear: 2026, FeedLatest: "2026-10-01"},
		Coverage: scan.Coverage{RulesTotal: 10, RulesEvaluated: 6}, Registry: scan.RegistryRef{ContentSHA256: "sha256:abc", Sources: []string{"s"}},
	}
	if files != nil || del != nil {
		r.Checks = &scan.Checks{Files: files, Delivery: del}
	}
	if asn != nil {
		r.Host = &scan.Host{IPs: []string{"1.0.0.7"}, ASN: asn}
	}
	b, _ := json.Marshal(r)
	return b
}

func TestPagesDeliveryHostingStats(t *testing.T) {
	ctx := context.Background()
	st, err := batch.Open(ctx, filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	_, _ = st.Add(ctx, []batch.Site{{Domain: "a.example", Rank: 1}, {Domain: "b.example", Rank: 2}, {Domain: "c.example", Rank: 3}})
	now := time.Now()
	bad := &scan.Hygiene{Images: scan.ImageHygiene{Total: 2, NoAlt: 1}, Scripts: scan.ScriptHygiene{ThirdParty: 2, ThirdPartySRI: 2}, MixedContent: 1, Viewport: true,
		Forms: []scan.FormFact{{Method: "post", Domain: "pay.example", External: true, Password: true, Fields: 1}}}
	ok := &scan.Hygiene{Images: scan.ImageHygiene{Total: 1}, Viewport: true}
	files := &scan.SiteFiles{Sitemap: &scan.SitemapCheck{Present: true, Index: true, LastmodMax: "2026-06-01"}, AdsTxt: &scan.FileCheck{Present: true}}
	del := &scan.Delivery{HTTP: &scan.SchemeCheck{Status: 200, ToHTTPS: true, Permanent: true}, Compression: "gzip", Better: "br", IPv4: true, IPv6: true}
	asn := []scan.HostASN{{IP: "1.0.0.7", ASN: 13335, Org: "CLOUDFLARENET", Country: "US"}}
	gid := []scan.Identifier{{Kind: "google_analytics", Value: "UA-1234567-1"}}
	_ = st.SaveDone(ctx, "a.example", 200, pageSite("en-GB", "SECRET-TITLE-A", bad, gid, files, del, asn), now)
	_ = st.SaveDone(ctx, "b.example", 200, pageSite("en", "SECRET-TITLE-B", ok, nil, files, del, asn), now)
	_ = st.SaveDone(ctx, "c.example", 200, pageSite("it", "SECRET-TITLE-C", ok, gid, nil, nil, nil), now)

	s, err := Compute(ctx, st, Options{MinSites: 2})
	if err != nil {
		t.Fatal(err)
	}
	get := func(l []scan.StatCount, name string) int {
		for _, c := range l {
			if c.Name == name {
				return c.Sites
			}
		}
		return 0
	}
	p := s.Pages
	if p == nil || p.Sites != 3 {
		t.Fatalf("pages: %+v", p)
	}
	for name, want := range map[string]int{"lang attribute": 3, "canonical link": 3, "JSON-LD": 3, "viewport": 3} {
		if get(p.Declares, name) != want {
			t.Errorf("declares %q = %d, want %d", name, get(p.Declares, name), want)
		}
	}
	for name, want := range map[string]int{"an image without alt": 1, "mixed content (http resource on an https page)": 1, "a form with a password field": 1,
		"a password form sent to another domain": 1, "third-party scripts all with integrity": 1} {
		if get(p.Hygiene, name) != want {
			t.Errorf("hygiene %q = %d, want %d", name, get(p.Hygiene, name), want)
		}
	}
	if get(p.Languages, "en") != 2 || get(p.Languages, "it") != 0 {
		t.Errorf("languages (it is under min_sites): %+v", p.Languages)
	}
	if get(p.JSONLDTypes, "Organization") != 3 || get(p.JSONLDTypes, "evil<script>") != 0 {
		t.Errorf("jsonld types: %+v", p.JSONLDTypes)
	}
	if get(p.Identifiers, "google_analytics") != 2 || get(p.Freshness, "copyright year: this year") != 3 || get(p.Freshness, "newest feed entry within 90 days") != 3 {
		t.Errorf("identifiers/freshness: %+v %+v", p.Identifiers, p.Freshness)
	}
	d := s.Delivery
	if d == nil || d.FilesSites != 2 || d.DeliverySites != 2 {
		t.Fatalf("delivery: %+v", d)
	}
	if get(d.Files, "sitemap found") != 2 || get(d.Files, "ads.txt found") != 2 || get(d.Delivery, "http:// leads to https") != 2 ||
		get(d.Delivery, "brotli or zstd offered") != 2 || get(d.Delivery, "IPv6 address") != 2 {
		t.Errorf("delivery counts: %+v %+v", d.Files, d.Delivery)
	}
	if d.Delivery[0].Share != 1 {
		t.Errorf("a share is of the sites asked, not of those reached: %+v", d.Delivery[0])
	}
	h := s.Hosting
	if h == nil || h.Sites != 2 || get(h.Networks, "AS13335 CLOUDFLARENET") != 2 || get(h.Countries, "US") != 2 {
		t.Errorf("hosting: %+v", h)
	}

	// Nothing a site wrote, and no identifier value, reaches the statistics.
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"SECRET-TITLE", "UA-1234567-1", "pay.example", "evil<script>", "a.example", "b.example"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("the statistics carry %q", leak)
		}
	}
	if err := schemas.ValidateStats(b); err != nil {
		t.Fatalf("the statistics must satisfy their schema: %v", err)
	}
}

func TestLifecycleStatsCountsPatchLag(t *testing.T) {
	ctx := context.Background()
	st, err := batch.Open(ctx, filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	_, _ = st.Add(ctx, []batch.Site{{Domain: "a.example", Rank: 1}, {Domain: "b.example", Rank: 2}, {Domain: "c.example", Rank: 3}})
	mk := func(version string, behind *bool) []byte {
		tc := ltech("tech_php", "PHP", version)
		tc.Lifecycle = &scan.Lifecycle{Product: "php", Cycle: "8.2", Status: "supported", Latest: "8.2.36", BehindLatest: behind}
		var r scan.Result
		_ = json.Unmarshal(siteResult(200, []scan.Technology{tc}), &r)
		r.LifecycleSource = &scan.LifecycleRef{Source: "endoflife-date", URL: "u", Revision: "r", License: "MIT", Redistributable: "unreviewed"}
		b, _ := json.Marshal(r)
		return b
	}
	no := false
	_ = st.SaveDone(ctx, "a.example", 200, mk("8.2.1", yes()), time.Now())
	_ = st.SaveDone(ctx, "b.example", 200, mk("8.2.36", &no), time.Now())
	_ = st.SaveDone(ctx, "c.example", 200, mk("8.2", nil), time.Now())
	s, err := Compute(ctx, st, Options{MinSites: 1})
	if err != nil {
		t.Fatal(err)
	}
	if s.Lifecycle == nil || len(s.Lifecycle.Technologies) != 1 {
		t.Fatalf("%+v", s.Lifecycle)
	}
	if p := s.Lifecycle.Technologies[0]; p.Sites != 3 || p.Compared != 2 || p.Behind != 1 {
		t.Errorf("PHP: %+v", p)
	}
	b, _ := json.Marshal(s)
	if err := schemas.ValidateStats(b); err != nil {
		t.Fatal(err)
	}
}

func TestWeightStats(t *testing.T) {
	ctx := context.Background()
	st, err := batch.Open(ctx, filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	_, _ = st.Add(ctx, []batch.Site{{Domain: "a.example", Rank: 1}, {Domain: "b.example", Rank: 2}, {Domain: "c.example", Rank: 3}})
	mk := func(bytes, ms int, cached bool, nScripts int) []byte {
		pg := scan.Page{Status: 200, FinalURL: "https://x.example/", Bytes: bytes, DurationMS: ms, Cached: cached, Facts: &scan.PageFacts{}}
		r := scan.Result{SchemaVersion: scan.SchemaVersion, ScannedAt: time.Now(), Pages: []scan.Page{pg}, Registry: scan.RegistryRef{ContentSHA256: "sha256:a"}}
		for i := 0; i < nScripts; i++ {
			r.Links = append(r.Links, scan.Link{URL: "https://x.example/s" + string(rune('a'+i)) + ".js", Kind: "script", FoundIn: pg.FinalURL})
		}
		r.Links = append(r.Links, scan.Link{URL: "https://x.example/a.css", Kind: "link", Rel: "stylesheet", FoundIn: pg.FinalURL},
			scan.Link{URL: "https://x.example/page", Kind: "a", FoundIn: pg.FinalURL},
			scan.Link{URL: "https://x.example/other.js", Kind: "script", FoundIn: "https://x.example/other"})
		b, _ := json.Marshal(r)
		return b
	}
	_ = st.SaveDone(ctx, "a.example", 200, mk(1000, 100, false, 1), time.Now())
	_ = st.SaveDone(ctx, "b.example", 200, mk(3000, 300, false, 3), time.Now())
	_ = st.SaveDone(ctx, "c.example", 200, mk(2000, 50, true, 2), time.Now())
	s, err := Compute(ctx, st, Options{MinSites: 1})
	if err != nil {
		t.Fatal(err)
	}
	w := s.Pages.Weight
	if w == nil || w.Sites != 3 || w.TimedSites != 2 || w.HTMLBytes.Median != 2000 || w.HTMLBytes.P90 != 3000 || w.ResponseMS.Median != 300 {
		t.Fatalf("weight: %+v", w)
	}
	// Scripts 1,3,2 plus one style sheet each; links, and scripts of other pages, are not resources.
	if w.Scripts.Median != 2 || w.Resources.Median != 3 || w.Resources.P90 != 4 {
		t.Errorf("resources: %+v", w)
	}
	b, _ := json.Marshal(s)
	if err := schemas.ValidateStats(b); err != nil {
		t.Fatal(err)
	}
}
