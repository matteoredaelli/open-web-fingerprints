// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package statspage

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

func sample() *scan.Stats {
	return &scan.Stats{
		SchemaVersion: scan.StatsSchemaVersion, GeneratedAt: time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC), Scanner: "owfscan test", List: "sites.txt",
		Registry: scan.StatsSource{ContentSHA256: "sha256:0123456789abcdef0123", Sources: []string{"a"}, Notice: "unreviewed data: internal use only"},
		Filters:  scan.StatsFilter{MinSites: 3, ExcludedTech: []string{"noisy"}},
		Sites:    scan.StatsSites{Listed: 100, Scanned: 90, Reached: 80, Failed: 10},
		Technologies: []scan.StatTech{
			{Name: "<script>alert(1)</script>", Categories: []string{"CMS"}, Sites: 40, Share: 0.5},
			{Name: "nginx", Categories: []string{"Web servers"}, Sites: 20, Share: 0.25},
		},
		Families:      []scan.StatFamily{{Name: "Web servers and proxies", Sites: 20, Share: 0.25, Technologies: []scan.StatTech{{Name: "nginx", Sites: 20, Share: 0.25}}}},
		DomainSignals: []scan.StatTech{{Name: "Google Workspace", Sites: 10, Share: 0.125}},
		Categories:    []scan.StatCount{{Name: "CMS", Sites: 40, Share: 0.5}},
		Headers:       []scan.StatCount{{Name: "strict-transport-security", Sites: 30, Share: 0.375}},
		Pairs:         []scan.StatPair{{A: "nginx", B: "PHP", Sites: 9, Share: 0.11}},
		Coverage:      scan.StatsCoverage{MeanPercent: 61.4, MedianTechs: 3, MeanTechs: 3.2},
		Other:         scan.StatsOther{TechnologiesHidden: 7},
		Notes:         []string{"a note"},
	}
}

func render(t *testing.T, s *scan.Stats) string {
	t.Helper()
	var b bytes.Buffer
	if err := Render(&b, s, Options{}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestRendersTheSections(t *testing.T) {
	out := render(t, sample())
	for _, want := range []string{
		"Web technology statistics", "sites.txt", "Internal use", "Categories", "nginx", "Domain signals", "Google Workspace",
		"By family", "Web servers and proxies", "Seen together", "nginx &#43; PHP", "strict-transport-security", "50.0%", "7 technologies", "noisy", "a note", "How to read this page",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

func TestEscapesAndHasNoScript(t *testing.T) {
	out := render(t, sample())
	if strings.Contains(out, "<script") || strings.Contains(out, "onerror") && strings.Contains(out, "<img") {
		t.Error("unescaped markup in the page")
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Error("the hostile name was not escaped")
	}
	if strings.Contains(out, "http://") || strings.Contains(out, "https://") {
		t.Error("the page refers to the network")
	}
}

func TestDeterministic(t *testing.T) {
	a, b := render(t, sample()), render(t, sample())
	if a != b {
		t.Error("two renders differ")
	}
}

func TestEmptyAndNil(t *testing.T) {
	if err := Render(&bytes.Buffer{}, nil, Options{}); err == nil {
		t.Error("nil statistics must fail")
	}
	out := render(t, &scan.Stats{})
	if !strings.Contains(out, "No technology was seen") {
		t.Error("empty statistics not explained")
	}
}

func TestRendersChecks(t *testing.T) {
	s := sample()
	if strings.Contains(render(t, s), "Mailbox providers") {
		t.Error("no checks, no section")
	}
	s.Checks = &scan.StatsChecks{Sites: 50, MailReviewed: 40, MailSites: 30,
		Headers:       []scan.StatHeaderStatus{{Name: "strict-transport-security", OK: 30, Weak: 5, Missing: 15}},
		Connection:    []scan.StatCount{{Name: "HTTP/2", Sites: 40, Share: 0.8}},
		Cookies:       scan.StatsCookies{Sites: 20, NoHTTPOnly: 10},
		Policies:      []scan.StatCount{{Name: "security.txt present", Sites: 5, Share: 0.1}},
		AIBots:        []scan.StatCount{{Name: "GPTBot", Sites: 6, Share: 0.12}},
		SPF:           []scan.StatCount{{Name: "-all", Sites: 15, Share: 0.5}},
		DMARC:         []scan.StatCount{{Name: "p=reject", Sites: 9, Share: 0.3}},
		MailProviders: []scan.StatCount{{Name: "<b>Evil</b>", Sites: 9, Share: 0.3}},
	}
	out := render(t, s)
	for _, want := range []string{"Mail and DNS", "30 of 40 reviewed", "security.txt present", "GPTBot", "p=reject", "without HttpOnly", "50.0%", "&lt;b&gt;Evil&lt;/b&gt;"} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(out, "<b>Evil") || strings.Contains(out, "<script") {
		t.Error("escaping")
	}
}

func TestRendersLifecycleAndThirdParties(t *testing.T) {
	s := sample()
	out := render(t, s)
	if strings.Contains(out, "Support status of the versions found") || strings.Contains(out, "<h2>Third parties</h2>") {
		t.Error("no data, no section")
	}
	s.Lifecycle = &scan.StatsLifecycle{Source: "endoflife-date", Revision: "601e296789afdd2110b87cdcc32ae86acd9d41a6", License: "MIT",
		Redistributable: "unreviewed", Notice: "internal use only", Sites: 40,
		Statuses:     []scan.StatCount{{Name: "eol", Sites: 10, Share: 0.25}, {Name: "supported", Sites: 30, Share: 0.75}},
		Technologies: []scan.StatLifecycleTech{{Name: "PHP <i>", Sites: 30, EOL: 9, SecurityOnly: 3, Supported: 18, ShareEOL: 0.3}},
		Lines:        []scan.StatCount{{Name: "PHP 7.4 (eol)", Sites: 8, Share: 0.2}},
	}
	s.ThirdParties = &scan.StatsThirdParties{Sites: 50, WithThirdParties: 45, WithActive: 40, MedianDomains: 7, MeanDomains: 8.46,
		Domains:       []scan.StatCount{{Name: "googleapis.com", Sites: 30, Share: 0.6}},
		ActiveDomains: []scan.StatCount{{Name: "googletagmanager.com", Sites: 25, Share: 0.5}},
		Technologies:  []scan.StatCount{{Name: "Google Tag Manager", Sites: 25, Share: 0.5}},
		Listed:        []scan.StatCount{{Name: "tracking", Sites: 20, Share: 0.4}},
	}
	out = render(t, s)
	for _, want := range []string{
		"Support status of the versions found", "601e296789af", "PHP 7.4 (eol)", "PHP &lt;i&gt;", "30.0%", "Not a measure of how safe",
		"<h2>Third parties</h2>", "googletagmanager.com", "45 of 50 sites (90.0%)", "median 7 domains, mean 8.5", "On the lists used", "not that it does harm",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(out, "<i>") || strings.Contains(out, "<script") {
		t.Error("escaping")
	}
}

func TestRendersPagesDeliveryHosting(t *testing.T) {
	s := sample()
	out := render(t, s)
	if strings.Contains(out, "<h2>Home pages</h2>") || strings.Contains(out, "<h2>Hosting</h2>") {
		t.Error("no data, no section")
	}
	s.Pages = &scan.StatsPages{Sites: 40,
		Declares: []scan.StatCount{{Name: "canonical link", Sites: 30, Share: 0.75}}, Hygiene: []scan.StatCount{{Name: "an image without alt", Sites: 20, Share: 0.5}},
		Languages: []scan.StatCount{{Name: "<b>en</b>", Sites: 25, Share: 0.625}}, Identifiers: []scan.StatCount{{Name: "google_analytics", Sites: 15, Share: 0.375}},
		Freshness: []scan.StatCount{{Name: "copyright year: this year", Sites: 10, Share: 0.25}},
		Weight:    &scan.StatsWeight{Sites: 40, TimedSites: 40, HTMLBytes: scan.StatSpread{Median: 52000, P90: 180000}}}
	s.Delivery = &scan.StatsDelivery{FilesSites: 10, DeliverySites: 8,
		Files: []scan.StatCount{{Name: "sitemap found", Sites: 7, Share: 0.7}}, Delivery: []scan.StatCount{{Name: "IPv6 address", Sites: 4, Share: 0.5}}}
	s.Hosting = &scan.StatsHosting{Sites: 9, Networks: []scan.StatCount{{Name: "AS13335 CLOUDFLARENET", Sites: 5, Share: 0.5556}}, Countries: []scan.StatCount{{Name: "US", Sites: 6, Share: 0.6667}}}
	out = render(t, s)
	for _, want := range []string{"<h2>Home pages</h2>", "Size and speed", "52 KB", "180 KB", "canonical link", "75.0%", "an image without alt", "google_analytics",
		"<h2>Files and delivery</h2>", "sitemap found", "10 for files, 8 for delivery", "<h2>Hosting</h2>", "AS13335 CLOUDFLARENET", "US"} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(out, "<b>en</b>") {
		t.Error("escaping")
	}
}

func TestRendersAdvisories(t *testing.T) {
	s := sample()
	if strings.Contains(render(t, s), "Published advisories") {
		t.Error("no data, no section")
	}
	s.Advisories = &scan.StatsAdvisories{
		Sources: []scan.AdvisorySource{{Source: "nist-nvd", Revision: "0123456789abcdef0123", License: "x", Redistributable: "unreviewed"}},
		Notice:  "not a verdict <b>", Sites: 40, WithListed: 10, WithKEV: 4, ShareListed: 0.25, ShareKEV: 0.1,
		Technologies:   []scan.StatAdvisoryTech{{Name: "nginx <i>", Sites: 30, WithListed: 10, WithKEV: 4}},
		CVEs:           []scan.StatCount{{Name: "CVE-2021-23017", Sites: 8, Share: 0.2}},
		KnownExploited: []scan.StatCount{{Name: "CVE-2023-44487", Sites: 4, Share: 0.1}},
	}
	out := render(t, s)
	for _, want := range []string{"Published advisories for the versions found", "nist-nvd @ 0123456789ab", "CVE-2021-23017", "CVE-2023-44487",
		"10 of 40 sites with a covered version (25.0%)", "nginx &lt;i&gt;", "not a verdict &lt;b&gt;", "Not a verdict on a site"} {
		if !strings.Contains(out, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}
