// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func htmlPage(w http.ResponseWriter, head, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte("<!doctype html><html><head>" + head + "</head><body>" + body + "</body></html>"))
}

// bigSite has a home page that links to one section only, a sitemap that lists three, a broken
// link, a redirect chain, an Italian version and pages that differ in titles and headers.
func bigSite(t *testing.T) (*httptest.Server, *atomic.Int32) {
	var sitemapHits atomic.Int32
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "User-agent: *\nDisallow: /secret\nSitemap: %s/sitemap.xml\n", srv.URL)
	})
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, _ *http.Request) {
		sitemapHits.Add(1)
		var b strings.Builder
		b.WriteString(`<urlset>`)
		for i := 0; i < 12; i++ {
			fmt.Fprintf(&b, "<url><loc>%s/blog/post-%02d</loc></url>", srv.URL, i)
		}
		for _, p := range []string{"/shop/item-1", "/shop/item-2", "/help/start", "/secret/x"} {
			fmt.Fprintf(&b, "<url><loc>%s%s</loc></url>", srv.URL, p)
		}
		b.WriteString(`</urlset>`)
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(b.String()))
	})
	mux.HandleFunc("/old", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/older", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/older", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/landing", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=1")
		switch {
		case r.URL.Path == "/":
			htmlPage(w, `<title>Home</title><link rel="alternate" hreflang="it" href="/it/"><link rel="alternate" hreflang="x-default" href="/">`,
				`<h1>Home</h1><a href="/contact">c</a> <a href="/missing">m</a> <a href="/old">o</a>`)
		case r.URL.Path == "/it/":
			w.Header().Set("X-Powered-By", "PHP/8.2.1")
			htmlPage(w, `<title>Casa</title><script>ga('create','UA-1234567-1')</script>`, `<h1>Casa</h1>`)
		case r.URL.Path == "/landing":
			htmlPage(w, `<title>Landing</title>`, `<h1>Landing</h1>`)
		case r.URL.Path == "/contact":
			htmlPage(w, `<title>Same</title>`, `<h1>One</h1><h1>Two</h1>`)
		case strings.HasPrefix(r.URL.Path, "/blog/"):
			htmlPage(w, `<title>Same</title><meta name="robots" content="noindex">`, `<img src="/a.png"><h1>Post</h1>`)
		case strings.HasPrefix(r.URL.Path, "/shop/"), strings.HasPrefix(r.URL.Path, "/help/"):
			htmlPage(w, `<title>`+r.URL.Path+`</title>`, `<h1>x</h1>`)
		default:
			http.NotFound(w, r)
		}
	})
	srv = httptest.NewServer(mux)
	return srv, &sitemapHits
}

func TestCrawlFromSitemapLanguagesAndReport(t *testing.T) {
	srv, hits := bigSite(t)
	defer srv.Close()
	opt := options(t)
	opt.Depth, opt.MaxPages, opt.Delay = 1, 12, time.Millisecond
	opt.FromSitemap, opt.Languages = true, true
	res, err := Scan(context.Background(), opt, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(res); err != nil {
		t.Fatalf("the result must satisfy its schema: %v", err)
	}
	c := res.Crawl
	if c == nil || c.Read != len(res.Pages) || c.MaxPages != 12 || hits.Load() != 1 || c.Sitemap == nil || c.Sitemap.Fetches != 1 {
		t.Fatalf("crawl: %+v hits=%d", c, hits.Load())
	}
	// 16 addresses in the sitemap, one disallowed by robots.txt; of the rest the sample is spread over blog, shop and help.
	secs := map[string]int{}
	for _, s := range c.Sections {
		secs[s.Name] = s.Read
	}
	if secs["shop"] == 0 || secs["help"] == 0 || secs["blog"] == 0 {
		t.Errorf("pages must come from every section: %+v", c.Sections)
	}
	for _, p := range res.Pages {
		if strings.Contains(p.FinalURL, "/secret") {
			t.Errorf("robots.txt disallows it: %s", p.FinalURL)
		}
	}
	if c.Known <= c.Read || c.NotRead != c.Known-c.Read {
		t.Errorf("known %d read %d notread %d", c.Known, c.Read, c.NotRead)
	}
	if c.Stopped != "page_limit" {
		t.Errorf("stopped: %q", c.Stopped)
	}
	// An error page and a redirect chain are listed, with the page that links to them.
	kinds := map[string]string{}
	for _, p := range c.Problems {
		kinds[p.Kind] = p.From
	}
	if kinds["error"] == "" || kinds["redirect_chain"] == "" {
		t.Errorf("problems: %+v", c.Problems)
	}
	// Language version: PHP and an analytics identifier only there.
	if len(c.Languages) != 1 || c.Languages[0].Lang != "it" || !c.Languages[0].IdentifiersDiffer {
		t.Fatalf("languages: %+v", c.Languages)
	}
	only := strings.Join(c.Languages[0].OnlyHere, ",")
	if !strings.Contains(only, "PHP") {
		t.Errorf("only here: %v", c.Languages[0])
	}
	// The review.
	v := c.Review
	if v == nil || v.Pages < 5 || v.DuplicateTitle < 2 || v.Noindex == 0 || v.MultipleH1 != 1 || v.ImagesWithoutAlt == 0 {
		t.Errorf("review: %+v", v)
	}
	var hsts int
	for _, h := range v.Headers {
		if h.Name == "strict-transport-security" {
			hsts = h.Pages
		}
	}
	if hsts == 0 || hsts > v.Pages {
		t.Errorf("hsts on %d of %d", hsts, v.Pages)
	}
	// PHP is on the Italian page only: the technology says so.
	if php := tech(res, "PHP"); php == nil || php.Pages != 1 {
		t.Errorf("PHP pages: %+v", php)
	}
}

func TestCrawlReportWithoutSitemapOrLanguages(t *testing.T) {
	srv, hits := bigSite(t)
	defer srv.Close()
	opt := options(t)
	opt.Depth, opt.Delay = 1, time.Millisecond
	res, err := Scan(context.Background(), opt, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 || res.Crawl == nil || res.Crawl.Sitemap != nil || len(res.Crawl.Languages) != 0 {
		t.Errorf("sitemap and languages are opt-in: hits=%d %+v", hits.Load(), res.Crawl)
	}
	home, _ := Scan(context.Background(), options(t), srv.URL)
	if home.Crawl != nil {
		t.Error("no crawl, no report")
	}
}

func TestCrawlSlowsDownAndStopsWhenBlocked(t *testing.T) {
	var n atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			var b strings.Builder
			for i := 0; i < 10; i++ {
				fmt.Fprintf(&b, `<a href="/p%d">p</a>`, i)
			}
			htmlPage(w, "", b.String())
			return
		}
		if r.URL.Path == "/robots.txt" {
			http.NotFound(w, r)
			return
		}
		n.Add(1)
		w.Header().Set("Retry-After", "0")
		http.Error(w, "no", http.StatusTooManyRequests)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	opt := options(t)
	opt.Depth, opt.Delay, opt.MaxDelay = 1, time.Millisecond, 5*time.Millisecond
	res, err := Scan(context.Background(), opt, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if n.Load() != blockedStreak || res.Crawl.Stopped != "blocked" || res.Crawl.Throttled != blockedStreak {
		t.Errorf("requests %d, crawl %+v", n.Load(), res.Crawl)
	}
	found := false
	for _, w := range res.Warnings {
		found = found || w.Code == "crawl_blocked"
	}
	if !found {
		t.Error("a warning must say why the crawl stopped")
	}
	if err := Validate(res); err != nil {
		t.Fatal(err)
	}
}
