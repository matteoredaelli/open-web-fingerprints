// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package checks

import (
	"bytes"
	"compress/gzip"
	"testing"
	"time"
)

const sitemapXML = `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">
<url><loc>https://a.com/</loc><lastmod>2024-03-01T10:00:00+00:00</lastmod><xhtml:link rel="alternate" hreflang="it" href="https://a.com/it"/><xhtml:link rel="alternate" hreflang="en" href="https://a.com/"/></url>
<url><loc>https://a.com/b</loc><lastmod>2023-12-31</lastmod></url></urlset>`

func TestSitemap(t *testing.T) {
	c := Sitemap("https://a.com/sitemap.xml", []byte(sitemapXML), false)
	if !c.Present || c.Index || c.URLs != 2 || c.LastmodMin != "2023-12-31" || c.LastmodMax != "2024-03-01" || len(c.Languages) != 2 || c.Languages[0] != "en" {
		t.Errorf("%+v", c)
	}
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	_, _ = zw.Write([]byte(sitemapXML))
	_ = zw.Close()
	if z := Sitemap("u", zb.Bytes(), true); z.URLs != 2 || !z.Truncated {
		t.Errorf("gzip %+v", z)
	}
	idx := Sitemap("u", []byte(`<sitemapindex><sitemap><loc>x</loc></sitemap><sitemap><loc>y</loc></sitemap></sitemapindex>`), false)
	if !idx.Index || idx.Sitemaps != 2 || idx.URLs != 0 {
		t.Errorf("index %+v", idx)
	}
	if h := Sitemap("u", []byte(`<html><body>404</body></html>`), false); h.Present || h.Note == "" {
		t.Errorf("html is not a sitemap: %+v", h)
	}
	if h := Sitemap("u", []byte(`plain text`), false); h.Present {
		t.Errorf("%+v", h)
	}
}

func TestAdsLLMsHumans(t *testing.T) {
	ads := AdsTxt("u", []byte("# c\ngoogle.com, pub-1, DIRECT, f08c47fec0942fa0\nGoogle.com, pub-2, RESELLER\nopenx.com, 5, RESELLER # x\nCONTACT=a@b.c\n"))
	if !ads.Present || ads.Entries != 3 || ads.Sellers != 2 {
		t.Errorf("%+v", ads)
	}
	if AdsTxt("u", []byte("<html>")).Present {
		t.Error("html is not ads.txt")
	}
	l := LLMsTxt("u", []byte("# Site\n> about\n- [Docs](https://a.com/d): x\n- [API](/api)\n"))
	if !l.Present || l.Entries != 2 {
		t.Errorf("%+v", l)
	}
	if Humans("u", []byte(" \n")).Present {
		t.Error("empty humans.txt is not present")
	}
}

func TestFeed(t *testing.T) {
	now := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	rss := `<rss><channel><pubDate>Mon, 01 Jan 2030 00:00:00 +0000</pubDate><item><pubDate>Tue, 05 Mar 2024 10:00:00 +0000</pubDate></item><item><pubDate>Mon, 1 Jan 2024 10:00:00 GMT</pubDate></item></channel></rss>`
	f := Feed("u", []byte(rss), now)
	if !f.Present || f.Format != "rss" || f.Items != 2 || f.Latest != "2024-03-05" || f.Oldest != "2024-01-01" {
		t.Errorf("%+v", f)
	}
	atom := `<feed><updated>2026-01-01T00:00:00Z</updated><entry><updated>2025-02-03T04:05:06Z</updated></entry></feed>`
	if a := Feed("u", []byte(atom), now); a.Format != "atom" || a.Items != 1 || a.Latest != "2025-02-03" {
		t.Errorf("%+v", a)
	}
	if Feed("u", []byte("<html></html>"), now).Present {
		t.Error("html is not a feed")
	}
}

func TestSitemapEntries(t *testing.T) {
	urls, maps := SitemapEntries([]byte(sitemapXML))
	if len(urls) != 2 || urls[1] != "https://a.com/b" || len(maps) != 0 {
		t.Errorf("%v %v", urls, maps)
	}
	urls, maps = SitemapEntries([]byte(`<sitemapindex><sitemap><loc> https://a.com/s1.xml </loc></sitemap><sitemap><loc>https://a.com/s2.xml</loc></sitemap></sitemapindex>`))
	if len(urls) != 0 || len(maps) != 2 || maps[0] != "https://a.com/s1.xml" {
		t.Errorf("%v %v", urls, maps)
	}
	if u, m := SitemapEntries([]byte(`<html><body><loc>x</loc></body></html>`)); u != nil || m != nil {
		t.Error("not a sitemap")
	}
}
