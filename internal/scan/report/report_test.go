// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

func sample() *scan.Result {
	return &scan.Result{
		SchemaVersion: scan.SchemaVersion, ScannedAt: time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC), Scanner: "owfscan test",
		Target: scan.Target{Input: "x.example", URL: "https://www.x.example/", Host: "www.x.example", RegistrableDomain: "x.example"},
		Pages: []scan.Page{{FinalURL: "https://www.x.example/", Status: 200, Bytes: 1000, HeadersFiltered: true,
			Headers: map[string]string{"strict-transport-security": "max-age=63072000", "server": "nginx"}}},
		Technologies: []scan.Technology{
			{Name: "WordPress", Version: "6.4", Vendor: "Automattic", Categories: []string{"CMS", "Blogs"}, Confidence: 0.8, Sources: []string{"a"},
				Evidence: []scan.Evidence{{Observation: "meta_tag", Target: "generator", Matched: "WordPress 6.4", Health: "ok", Source: "a"}}},
			{Name: "<img src=x onerror=alert(1)>", Categories: []string{"Analytics"}, Confidence: 0.5, Sources: []string{"b"},
				Evidence: []scan.Evidence{{Observation: "html", Matched: `"><script>alert(2)</script>`, Health: "unknown", Source: "b"}}},
		},
		Implied:    []scan.Implied{{Name: "PHP", ImpliedBy: []string{"WordPress"}, Confidence: 0.5}},
		Suppressed: []scan.Suppressed{{Name: "Underscore.js", Reason: scan.SuppressedExcluded, By: []string{"Lodash"}}},
		Socials: []scan.Social{
			{Platform: "linkedin", Handle: "x-co", URL: "https://www.linkedin.com/company/x-co"},
			{Platform: "evil", Handle: "h", URL: "javascript:alert(3)"},
		},
		Contacts: []scan.Contact{{Kind: "email", Value: "info@x.example"}, {Kind: "phone", Value: "+390212345678"}},
		Domains:  []scan.Domain{{Domain: "x.example", Internal: true, Links: 50}, {Domain: "google.com", Links: 3}},
		Host: &scan.Host{IPs: []string{"203.0.113.9"}, DNS: map[string][]string{"NS": {"ns1.x.example"}},
			TLS: &scan.TLS{Issuer: "CN=R3", NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}},
		Related: &scan.Related{Candidates: 2, Checked: 2, Probable: []string{"x.org"}, Domains: []scan.RelatedDomain{
			{Domain: "x.org", Level: scan.RelatedProbable, Evidence: []scan.RelatedEvidence{{Kind: "cert_org", Strength: "strong"}}},
			{Domain: "x.net", Level: scan.RelatedCandidate},
		}},
		Friends:  &scan.Friends{Candidates: 1, Checked: 1, Domains: []scan.Friend{{Domain: "friend.example", Status: scan.FriendYes}}},
		Coverage: scan.Coverage{RulesTotal: 100, RulesEvaluated: 60, RulesUnsupported: 40, Skipped: map[string]int{"needs a browser": 30, "probe disabled": 10}},
		Registry: scan.RegistryRef{ContentSHA256: "sha256:0123456789abcdef0123", Sources: []string{"a", "b"}, Notice: "unreviewed data: internal use only"},
	}
}

func render(t *testing.T, r *scan.Result) string {
	t.Helper()
	var b bytes.Buffer
	if err := Render(&b, r, Options{}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestRendersTheSections(t *testing.T) {
	out := render(t, sample())
	for _, want := range []string{
		"x.example", "HTTP 200", "WordPress", "6.4", "Automattic", "CMS", "Implied", "PHP", "Matched but not reported", "Underscore.js",
		"203.0.113.9", "ns1.x.example", "CN=R3", "days left", "1 of 6 present", "not a security assessment",
		"linkedin", "mailto:info@x.example", "tel:&#43;390212345678", "google.com", "friend.example", "x.org", "cert org",
		"60%", "needs a browser", "What was not seen", "unreviewed data: internal use only", "sha256:0123456789ab",
		"Content-Security-Policy", "<svg",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if strings.Contains(out, "<script") {
		t.Error("the page must contain no script")
	}
}

func TestHostileValuesAreEscaped(t *testing.T) {
	out := render(t, sample())
	for _, bad := range []string{"<img src=x", "onerror=alert(1)>", `"><script>`, "javascript:"} {
		if strings.Contains(out, bad) {
			t.Errorf("unescaped or unsafe content %q reached the page", bad)
		}
	}
	if !strings.Contains(out, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Error("the hostile name must appear as text")
	}
}

func TestSameResultSamePage(t *testing.T) {
	a, b := render(t, sample()), render(t, sample())
	if a != b {
		t.Error("the page must be a function of the result")
	}
}

func TestEmptyResultStillRenders(t *testing.T) {
	out := render(t, &scan.Result{SchemaVersion: scan.SchemaVersion, Target: scan.Target{Host: "h.example"}})
	if !strings.Contains(out, "No technology matched") || !strings.Contains(out, "h.example") {
		t.Errorf("empty result:\n%s", out[:min(len(out), 400)])
	}
	if err := Render(&bytes.Buffer{}, nil, Options{}); err == nil {
		t.Error("a nil result is an error")
	}
}

func TestTitleOption(t *testing.T) {
	var b bytes.Buffer
	if err := Render(&b, sample(), Options{Title: "Client <A>"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "Client &lt;A&gt;") {
		t.Error("title")
	}
}

func TestPrimaryCategory(t *testing.T) {
	if got := primary([]string{"Miscellaneous", "CMS", "Blogs"}); got != "CMS" {
		t.Errorf("%s", got)
	}
	if got := primary(nil); got != "Other" {
		t.Errorf("%s", got)
	}
	if safeURL("javascript:alert(1)") != "" || safeURL("data:text/html,x") != "" || safeURL("https://a.example/x") == "" {
		t.Error("safeURL")
	}
}

func TestRendersChecks(t *testing.T) {
	r := sample()
	r.Checks = &scan.Checks{
		Headers: &scan.HeaderChecks{Page: "https://x.example/", HTTPS: true, OK: 1, Weak: 1, Missing: 1, Note: "one request",
			Headers: []scan.HeaderCheck{
				{Name: "strict-transport-security", Present: true, Value: "max-age=1", Status: scan.CheckWeak, Note: "max-age is under 180 days"},
				{Name: "content-security-policy", Status: scan.CheckMissing, Note: "<img src=x onerror=alert(1)>"},
			},
			Cookies: []scan.CookieCheck{{Name: "sid", Secure: true, SameSite: "lax", Issues: []string{"no_httponly"}}}},
		Mail: &scan.MailChecks{Domain: "x.example", MX: []string{"1 aspmx.l.google.com."},
			Providers: []scan.Provider{{Name: "Google Workspace", Role: scan.RoleMailbox, Via: "aspmx.l.google.com."}},
			SPF:       &scan.SPF{Record: "v=spf1 -all", Status: scan.CheckOK}, DMARC: &scan.DMARC{Policy: "none", Status: scan.CheckWeak, Note: "p=none"},
			DKIMSelTried: 16, MTASTS: &scan.Tag{}},
	}
	out := render(t, r)
	for _, want := range []string{"Checks", "1 ok · 1 weak · 1 missing", "c-weak", "c-missing", "no httponly", "Google Workspace", "DMARC", "p=none", "values are never kept"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if strings.Contains(out, "<img src=x onerror") || strings.Contains(out, "1 of 6 present") {
		t.Error("hostile text must be escaped, and the basic header list is replaced by the checks")
	}
	if strings.Contains(render(t, sample()), `id="checks"`) {
		t.Error("no checks, no section")
	}
}

func withLifecycleAndThirdParties() *scan.Result {
	r := sample()
	r.Technologies[0].Lifecycle = &scan.Lifecycle{Product: "wordpress", Cycle: "6.4", Status: "eol", EOL: "2024-01-01", Latest: "6.4.9"}
	r.Technologies[1].Version = "1.2"
	r.Technologies[1].Lifecycle = &scan.Lifecycle{Product: "x", Cycle: "1", Status: "security_only", EOAS: "2025-05-05"}
	r.ThirdParties = []scan.ThirdParty{
		{Domain: "cdn.example", Hosts: []string{"img.cdn.example"}, Resources: map[string]int{"image": 4}, Count: 4},
		{Domain: "tags.example", Hosts: []string{"t.tags.example"}, Resources: map[string]int{"script": 1, "frame": 1}, Count: 2, Active: true,
			Technologies: []string{"Google Tag Manager"}, Listed: &scan.ListHit{List: "mine.txt", Category: "tracking"}},
		{Domain: "<b>evil</b>.example", Resources: map[string]int{"script": 1}, Count: 1, Active: true},
	}
	r.Host.TLS.NotAfter = r.ScannedAt.Add(10 * 24 * time.Hour)
	r.Checks = &scan.Checks{
		Headers: &scan.HeaderChecks{HTTPS: true, Headers: []scan.HeaderCheck{
			{Name: "strict-transport-security", Status: scan.CheckMissing}, {Name: "content-security-policy", Status: scan.CheckMissing}, {Name: "x-frame-options", Status: scan.CheckOK}}},
		Mail: &scan.MailChecks{Domain: "x.example", MX: []string{"10 mx.x.example"}, DMARC: &scan.DMARC{Status: scan.CheckMissing}},
	}
	return r
}

func TestWorthALookAndLifecycleBadges(t *testing.T) {
	out := render(t, withLifecycleAndThirdParties())
	for _, want := range []string{
		"Worth a look", "not a score and not a verdict",
		"WordPress 6.4: release line 6.4 has reached end of life (2024-01-01).",
		"release line 1 gets security fixes only (active support ended 2025-05-05)",
		"The certificate has 10 days left.",
		"1 third-party domains are on your tracking lists: tags.example.",
		"2 third-party domains can run code",
		"no Strict-Transport-Security header", "no Content-Security-Policy header", "publishes no DMARC record",
		`>end of life</span>`, `>security fixes only</span>`, "The maintainers&#39; calendar, not a verdict on this site.",
	} {
		if !strings.Contains(out, want) && !strings.Contains(out, strings.ReplaceAll(want, "'", "&#39;")) {
			t.Errorf("page lacks %q", want)
		}
	}
	// What is bad comes before what is only worth a note.
	if strings.Index(out, "has reached end of life") > strings.Index(out, "can run code") {
		t.Error("attention items must come first")
	}
}

func TestThirdPartiesSection(t *testing.T) {
	out := render(t, withLifecycleAndThirdParties())
	for _, want := range []string{`id="third-parties"`, "tags.example", "Google Tag Manager", "tracking: mine.txt", "frame 1, script 1", "image 4", "runs code"} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// Code-running domains first.
	if strings.Index(out, "tags.example</b>") > strings.Index(out, "cdn.example</b>") {
		t.Error("domains that can run code come first")
	}
	// A domain name from a page is data: escaped.
	if strings.Contains(out, "<b>evil</b>") || !strings.Contains(out, "&lt;b&gt;evil&lt;/b&gt;.example") {
		t.Error("third-party domain not escaped")
	}
	// Without any of it the sections are absent.
	plain := render(t, sample())
	for _, absent := range []string{"Worth a look", `id="third-parties"`, "end of life"} {
		if strings.Contains(plain, absent) {
			t.Errorf("no data, but the page has %q", absent)
		}
	}
}

func TestReportWithLifecycleIsDeterministic(t *testing.T) {
	first := render(t, withLifecycleAndThirdParties())
	second := render(t, withLifecycleAndThirdParties())
	if first != second {
		t.Error("the same result must give the same bytes")
	}
}

func TestPageSaysAndExtracted(t *testing.T) {
	r := sample()
	if out := render(t, r); strings.Contains(out, "The page says") || strings.Contains(out, `id="extracts"`) {
		t.Error("no facts and no extracts: no sections")
	}
	r.Pages[0].Facts = &scan.PageFacts{Title: "Acme <b>Home</b>", Description: "d", H1: []string{"One", "Two"}, Lang: "it",
		JSONLDTypes: []string{"Organization"}, H1Count: 2}
	r.Extracts = []scan.Extract{{Selector: "a.cta::attr(href)", Page: "https://x.example/", Values: []string{"/buy", `"><script>alert(1)</script>`}, Total: 5}}
	out := render(t, r)
	for _, want := range []string{"The page says", "Acme &lt;b&gt;Home&lt;/b&gt;", "One | Two", "Organization", `id="extracts"`, "a.cta::attr(href)", "3 more not shown", "/buy"} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(out, "<b>Home</b>") || strings.Contains(out, "<script>alert(1)") {
		t.Error("text of the site must be escaped")
	}
}

func TestDetailsSections(t *testing.T) {
	r := sample()
	if out := render(t, r); strings.Contains(out, "How the first page is built") || strings.Contains(out, "<h2>Delivery</h2>") {
		t.Error("nothing read: no sections")
	}
	r.Pages[0].Hygiene = &scan.Hygiene{Images: scan.ImageHygiene{Total: 3, NoAlt: 1}, MixedContent: 2,
		Forms: []scan.FormFact{{Method: "post", Domain: `evil"><script>x</script>`, External: true, Password: true, Fields: 2}}}
	r.Identifiers = []scan.Identifier{{Kind: "google_analytics", Value: "UA-1234567-1"}}
	r.Freshness = &scan.Freshness{CopyrightYear: 2024, FeedLatest: "2025-01-02"}
	r.Legal = &scan.Legal{VAT: []string{"IT01234567890"}, Pages: []scan.LegalPage{{Kind: "privacy", URL: "https://x.example/privacy"}}}
	r.Host = &scan.Host{IPs: []string{"1.0.0.7"}, ASN: []scan.HostASN{{IP: "1.0.0.7", ASN: 13335, Org: "CLOUDFLARENET <b>", Country: "US"}}}
	age := 600
	r.Checks = &scan.Checks{
		Files: &scan.SiteFiles{Sitemap: &scan.SitemapCheck{Present: true, URLs: 12, LastmodMin: "2024-01-01", LastmodMax: "2025-01-01", URL: "https://x.example/sitemap.xml"}, AdsTxt: &scan.FileCheck{Present: true, Entries: 3}},
		Delivery: &scan.Delivery{HTTP: &scan.SchemeCheck{ToHTTPS: true, Hops: 1, Permanent: true}, Compression: "gzip", Better: "br", IPv4: true,
			Alternate: &scan.HostCheck{Host: "www.x.example", Resolves: true, Redirects: true}, Cache: scan.CacheFacts{CacheControl: true, MaxAge: &age, ETag: true}},
	}
	out := render(t, r)
	for _, want := range []string{"How the first page is built", "3, of which 1 without alt", "google_analytics", "UA-1234567-1", "Freshness", "2024",
		"IT01234567890", "AS13335 CLOUDFLARENET &lt;b&gt; US", "Site files", "12 URLs", "ads.txt", "<h2>Delivery</h2>", "leads to https in 1 hop(s), permanent",
		"gzip, br offered", "max-age 600 s"} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(out, "<script>x</script>") || strings.Contains(out, "<b>") && strings.Contains(out, "CLOUDFLARENET <b>") {
		t.Error("text of the site must be escaped")
	}
}

func TestCrawlSection(t *testing.T) {
	r := sample()
	r.Crawl = &scan.CrawlReport{Depth: 1, MaxPages: 10, Read: 4, Known: 20, NotRead: 16, Stopped: "page_limit",
		Sections:  []scan.CrawlSection{{Name: "<b>blog</b>", Read: 2, Known: 10}},
		Problems:  []scan.CrawlProblem{{URL: "https://x.example/missing", Kind: "error", Status: 404}},
		Review:    &scan.SiteReview{Pages: 3, DuplicateTitle: 2, Headers: []scan.HeaderCoverage{{Name: "strict-transport-security", Pages: 1}}},
		Languages: []scan.LanguageVersion{{Lang: "it", URL: "https://x.example/it/", Technologies: []string{"PHP"}, OnlyHere: []string{"PHP"}}}}
	out := render(t, r)
	for _, want := range []string{"<h2>Crawl</h2>", "4 read of 20 addresses known", "page_limit", "on 1 of 3 pages", "only here: PHP", "error (404)"} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(out, "<b>blog</b>") {
		t.Error("text of the site must be escaped")
	}
}

func TestAdvisoryBadgesAndWorthALook(t *testing.T) {
	r := sample()
	r.Technologies[0].Version = "1.18.0"
	r.Technologies[0].Advisories = &scan.Advisories{Unclear: 2, Listed: []scan.Advisory{
		{ID: "CVE-2021-0001", KnownExploited: true}, {ID: "CVE-2021-0002"}, {ID: "CVE-2021-0003"}}}
	r.Technologies[1].Version = "2.0"
	r.Technologies[1].Advisories = &scan.Advisories{Listed: []scan.Advisory{}}
	out := render(t, r)
	for _, want := range []string{
		">3 advisories, 1 in KEV</span>", ">no listed advisory</span>", "2 that could not be judged", "Not a verdict on this site",
		"3 published advisories list this version as affected, 1 in CISA&#39;s list of exploited CVEs (CVE-2021-0001).",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if out != render(t, r) {
		t.Error("the report must stay deterministic")
	}
	if strings.Contains(render(t, sample()), "advisor") {
		t.Error("without a vulnerabilities file the page says nothing about advisories")
	}
}
