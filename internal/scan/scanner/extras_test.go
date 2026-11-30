// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/asn"
)

const extrasHome = `<!doctype html><html lang="en"><head><title>Acme</title>
<meta name="viewport" content="width=device-width"><link rel="alternate" type="application/rss+xml" href="/feed.xml">
<script async src="https://www.googletagmanager.com/gtag/js?id=G-ABCDEF1234"></script>
<script src="https://cdn.other.net/a.js"></script></head>
<body><img src="/a.png"><a href="https://x.org" target="_blank">x</a>
<form method="post" action="/login"><input type="password"></form>
<footer>© 2019-2025 Acme S.p.A. P.IVA IT01234567890 <a href="/privacy">Privacy</a></footer></body></html>`

// extrasNet is a fake network for two host names. It serves what a well-kept site serves.
type extrasNet struct {
	seen []string
}

func (n *extrasNet) RoundTrip(r *http.Request) (*http.Response, error) {
	n.seen = append(n.seen, r.URL.String())
	h := http.Header{}
	status, body := 200, ""
	switch {
	case r.URL.Scheme == "http":
		status = 301
		h.Set("Location", "https://example.com"+r.URL.Path)
	case r.URL.Host == "www.example.com":
		status = 301
		h.Set("Location", "https://example.com"+r.URL.Path)
	default:
		switch r.URL.Path {
		case "/":
			h.Set("Content-Type", "text/html")
			h.Set("Cache-Control", "public, max-age=600")
			h.Set("ETag", `"x"`)
			h.Set("Last-Modified", "Mon, 02 Jan 2023 15:04:05 GMT")
			body = extrasHome
			if strings.Contains(r.Header.Get("Accept-Encoding"), "br") {
				h.Set("Content-Encoding", "br")
			}
		case "/robots.txt":
			h.Set("Content-Type", "text/plain")
			body = "User-agent: *\nDisallow: /humans.txt\nSitemap: https://example.com/sm.xml\n"
		case "/sm.xml":
			h.Set("Content-Type", "application/xml")
			body = `<urlset><url><loc>https://example.com/</loc><lastmod>2024-05-06</lastmod></url></urlset>`
		case "/ads.txt":
			h.Set("Content-Type", "text/plain")
			body = "google.com, pub-1, DIRECT\n"
		case "/llms.txt":
			h.Set("Content-Type", "text/plain")
			body = "# Acme\n- [Docs](https://example.com/d)\n"
		case "/feed.xml":
			h.Set("Content-Type", "application/rss+xml")
			body = `<rss><channel><item><pubDate>Tue, 05 Mar 2024 10:00:00 +0000</pubDate></item></channel></rss>`
		default:
			status = 404
		}
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: h, Proto: "HTTP/1.1",
		Body: io.NopCloser(strings.NewReader(body)), Request: r, Uncompressed: r.Header.Get("Accept-Encoding") == ""}, nil
}

type dualStack struct{ mailDNS }

func (dualStack) LookupIP(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("1.0.0.7"), netip.MustParseAddr("2001:db8::1")}, nil
}
func (dualStack) LookupCNAME(context.Context, string) (string, error) { return "", nil }

func TestScanExtras(t *testing.T) {
	net := &extrasNet{}
	opt := options(t)
	opt.Fetch.Transport, opt.Fetch.AllowPrivate = net, false
	opt.Resolver = dualStack{}
	opt.SiteFiles, opt.Delivery, opt.Legal = true, true, true
	db, err := asn.Parse(strings.NewReader("1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n"))
	if err != nil {
		t.Fatal(err)
	}
	opt.ASN = db
	res, err := Scan(context.Background(), opt, "https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(res); err != nil {
		t.Fatalf("the result must satisfy its schema: %v", err)
	}
	h := res.Pages[0].Hygiene
	if h == nil || !h.Viewport || h.Images.NoAlt != 1 || h.BlankNoOpener != 1 || h.Scripts.ThirdParty != 2 || h.Scripts.ThirdPartySRI != 0 ||
		len(h.Forms) != 1 || !h.Forms[0].Password {
		t.Errorf("hygiene: %+v", h)
	}
	if len(res.Identifiers) != 1 || res.Identifiers[0].Kind != "google_analytics" || res.Identifiers[0].Value != "G-ABCDEF1234" {
		t.Errorf("identifiers: %+v", res.Identifiers)
	}
	fr := res.Freshness
	if fr == nil || fr.CopyrightYear != 2025 || fr.LastModified != "2023-01-02T15:04:05Z" || fr.FeedLatest != "2024-03-05" || fr.SitemapLastmod != "2024-05-06" {
		t.Errorf("freshness: %+v", fr)
	}
	if res.Legal == nil || len(res.Legal.VAT) != 1 || res.Legal.VAT[0] != "IT01234567890" || len(res.Legal.Pages) != 1 {
		t.Errorf("legal: %+v", res.Legal)
	}
	if res.Host == nil || len(res.Host.ASN) != 1 || res.Host.ASN[0].ASN != 13335 {
		t.Errorf("asn: %+v", res.Host)
	}
	c := res.Checks
	if c == nil || c.Files == nil || c.Delivery == nil {
		t.Fatalf("checks: %+v", c)
	}
	f := c.Files
	if f.Sitemap == nil || !f.Sitemap.Present || f.Sitemap.URLs != 1 {
		t.Errorf("sitemap: %+v", f.Sitemap)
	}
	if f.AdsTxt == nil || !f.AdsTxt.Present || f.LLMsTxt == nil || f.LLMsTxt.Entries != 1 {
		t.Errorf("ads/llms: %+v %+v", f.AdsTxt, f.LLMsTxt)
	}
	if f.Humans == nil || f.Humans.Present {
		t.Errorf("humans.txt is disallowed by robots.txt and must not be requested: %+v", f.Humans)
	}
	for _, u := range net.seen {
		if strings.HasSuffix(u, "/humans.txt") {
			t.Errorf("robots.txt was not honoured: %v", net.seen)
		}
	}
	if f.Feed == nil || f.Feed.Items != 1 || f.Feed.Latest != "2024-03-05" {
		t.Errorf("feed: %+v", f.Feed)
	}
	d := c.Delivery
	if d.HTTP == nil || !d.HTTP.ToHTTPS || !d.HTTP.Permanent || d.HTTP.Hops != 1 {
		t.Errorf("http: %+v", d.HTTP)
	}
	if d.Alternate == nil || d.Alternate.Host != "www.example.com" || !d.Alternate.Redirects || d.Alternate.Same {
		t.Errorf("alternate: %+v", d.Alternate)
	}
	if d.Compression != "gzip" || d.Better != "br" || !d.IPv4 || !d.IPv6 {
		t.Errorf("delivery: %+v", d)
	}
	if d.Cache.MaxAge == nil || *d.Cache.MaxAge != 600 || !d.Cache.ETag || !d.Cache.LastModified || d.Cache.NoStore {
		t.Errorf("cache: %+v", d.Cache)
	}
}

func TestScanExtrasAreOptIn(t *testing.T) {
	net := &extrasNet{}
	opt := options(t)
	opt.Fetch.Transport, opt.Fetch.AllowPrivate = net, false
	res, err := Scan(context.Background(), opt, "https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if res.Checks != nil || res.Legal != nil || (res.Host != nil && len(res.Host.ASN) != 0) {
		t.Errorf("nothing extra was asked for: %+v", res.Checks)
	}
	for _, u := range net.seen {
		if !strings.HasPrefix(u, "https://example.com/") || strings.Contains(u, "sm.xml") || strings.Contains(u, "ads.txt") {
			t.Errorf("unexpected request %s", u)
		}
	}
	if res.Pages[0].Hygiene == nil || len(res.Identifiers) != 1 {
		t.Error("hygiene and identifiers need no request and are always read")
	}
}

func TestAlternateHost(t *testing.T) {
	for in, want := range map[string]string{
		"example.com": "www.example.com", "www.example.com": "example.com", "blog.example.com": "",
		"example.co.uk": "www.example.co.uk", "www.example.co.uk": "example.co.uk", "localhost": "", "www.com": "www.www.com",
	} {
		if got := alternateHost(in); got != want {
			t.Errorf("alternateHost(%q) = %q, want %q", in, got, want)
		}
	}
}
