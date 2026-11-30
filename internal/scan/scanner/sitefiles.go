// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/checks"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/fetch"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/robots"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/web"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// The paths of the files read by --site-files.
const (
	sitemapPath = "/sitemap.xml"
	adsPath     = "/ads.txt"
	llmsPath    = "/llms.txt"
	humansPath  = "/humans.txt"
)

// MaxSiteFileRequests is how many requests --site-files makes at most: the sitemap, the three
// text files and one feed. A request is skipped when robots.txt asks crawlers to stay away from it.
const MaxSiteFileRequests = 5

// robotsText returns the robots.txt of the site, from the crawl or, if the crawl did not read it,
// one request. fetched is false when it could not be read (everything is then allowed).
func robotsText(ctx context.Context, opt Options, crawl *Crawled, final *url.URL) (text string, fetched bool) {
	if crawl.RobotsFetched {
		return crawl.Robots, true
	}
	origin := (&url.URL{Scheme: final.Scheme, Host: final.Host}).String()
	_, text, fetched = fetchRobots(ctx, fetch.New(opt.Fetch), origin)
	// Remembered, so that the next check does not ask again.
	crawl.Robots, crawl.RobotsFetched = text, fetched
	return text, fetched
}

// sitemapsIn lists the Sitemap lines of a robots.txt.
func sitemapsIn(text string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "sitemap") {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

// runSiteFiles reads the sitemap, ads.txt, llms.txt, humans.txt and the first feed of the home
// page, at most MaxSiteFileRequests requests, none to a path robots.txt asks crawlers to avoid
// (unless robots.txt is ignored, which the user chose). fresh gets the dates found.
func runSiteFiles(ctx context.Context, opt Options, crawl *Crawled, final *url.URL, domain string, feeds []string, fresh *scan.Freshness, now time.Time) (*scan.SiteFiles, []scan.Warning) {
	var warns []scan.Warning
	text, fetched := robotsText(ctx, opt, crawl, final)
	rules := robots.Parse(text, userAgentToken)
	allowed := func(u *url.URL) bool { return !fetched || opt.IgnoreRobots || rules.Allowed(u.EscapedPath()) }
	f := fetch.New(opt.Fetch)
	at := func(path string) *url.URL { return &url.URL{Scheme: final.Scheme, Host: final.Host, Path: path} }
	out := &scan.SiteFiles{}
	sameSite := func(raw string) (*url.URL, bool) {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return nil, false
		}
		if _, err := netip.ParseAddr(u.Hostname()); err == nil {
			return u, u.Host == final.Host
		}
		return u, domain != "" && web.RegistrableDomain(u.Hostname()) == domain
	}
	get := func(u *url.URL, code string) *fetch.Response {
		if !allowed(u) || !sleep(ctx, opt.Delay) {
			return nil
		}
		r, err := f.Get(ctx, u.String())
		if err != nil {
			warns = append(warns, scan.Warning{Code: code, Message: err.Error(), Ref: u.String()})
			return nil
		}
		return r
	}
	ok := func(r *fetch.Response) bool { return r != nil && r.Status >= 200 && r.Status < 300 }

	// The sitemap: the first one robots.txt names on this site, or /sitemap.xml.
	su := at(sitemapPath)
	for _, s := range sitemapsIn(text) {
		if u, same := sameSite(s); same {
			su = u
			break
		}
	}
	out.Sitemap = &scan.SitemapCheck{URL: su.String()}
	if r := get(su, "site_files_sitemap"); ok(r) {
		out.Sitemap = checks.Sitemap(r.FinalURL, r.Body, r.Truncated)
		if out.Sitemap.Present && out.Sitemap.LastmodMax != "" {
			fresh.SitemapLastmod = out.Sitemap.LastmodMax
		}
	}
	for _, t := range []struct {
		path string
		set  func(*scan.FileCheck)
		read func(string, []byte) *scan.FileCheck
	}{
		{adsPath, func(c *scan.FileCheck) { out.AdsTxt = c }, checks.AdsTxt},
		{llmsPath, func(c *scan.FileCheck) { out.LLMsTxt = c }, checks.LLMsTxt},
		{humansPath, func(c *scan.FileCheck) { out.Humans = c }, checks.Humans},
	} {
		u := at(t.path)
		c := &scan.FileCheck{URL: u.String()}
		if r := get(u, "site_files_"+strings.TrimSuffix(strings.TrimPrefix(t.path, "/"), ".txt")); ok(r) && !strings.Contains(strings.ToLower(r.ContentType), "html") {
			c = t.read(r.FinalURL, r.Body)
		}
		t.set(c)
	}
	for _, raw := range feeds {
		u, same := sameSite(raw)
		if !same {
			continue
		}
		out.Feed = &scan.FeedCheck{URL: u.String()}
		if r := get(u, "site_files_feed"); ok(r) {
			out.Feed = checks.Feed(r.FinalURL, r.Body, now)
			out.Feed.Truncated = r.Truncated && out.Feed.Present
			if out.Feed.Latest != "" {
				fresh.FeedLatest = out.Feed.Latest
			}
		}
		break
	}
	return out, warns
}

// runDelivery looks at how the site answers on http://, on the other form of its host name, and
// with compression. It makes up to three requests to the host's home page, and none when
// robots.txt asks crawlers to avoid "/".
func runDelivery(ctx context.Context, opt Options, crawl *Crawled, final *url.URL) (*scan.Delivery, []scan.Warning) {
	var warns []scan.Warning
	ob := crawl.Main
	d := &scan.Delivery{Compression: ob.Page.Encoding, Cache: checks.Cache(ob.Page.Headers)}
	for _, s := range ob.Host.IPs {
		if a, err := netip.ParseAddr(s); err == nil {
			if a.Unmap().Is4() {
				d.IPv4 = true
			} else {
				d.IPv6 = true
			}
		}
	}
	text, fetched := robotsText(ctx, opt, crawl, final)
	if fetched && !opt.IgnoreRobots && !robots.Parse(text, userAgentToken).Allowed("/") {
		return d, append(warns, scan.Warning{Code: "delivery_skipped", Message: "robots.txt asks crawlers to stay away from /: no request was made", Ref: final.Host})
	}
	f := fetch.New(opt.Fetch)
	host := final.Hostname()
	_, ipErr := netip.ParseAddr(host)
	isIP := ipErr == nil

	// http:// of the same host, on the default port (a site on another port is not asked).
	if final.Port() == "" && !isIP && sleep(ctx, opt.Delay) {
		u := "http://" + final.Host + "/"
		r, err := f.Get(ctx, u)
		if err != nil {
			d.HTTP = &scan.SchemeCheck{Error: err.Error()}
			warns = append(warns, scan.Warning{Code: "delivery_http", Message: err.Error(), Ref: u})
		} else {
			d.HTTP = &scan.SchemeCheck{Status: r.Status, Final: r.FinalURL, Hops: len(r.Redirects), Redirect: len(r.Redirects) > 0}
			d.HTTP.ToHTTPS = strings.HasPrefix(r.FinalURL, "https://")
			if len(r.Redirects) > 0 {
				s := r.Redirects[0].Status
				d.HTTP.Permanent = s == http.StatusMovedPermanently || s == http.StatusPermanentRedirect
			}
		}
	}
	// The other form of the host name.
	if alt := alternateHost(host); alt != "" && !isIP && final.Port() == "" {
		h := &scan.HostCheck{Host: alt, Resolves: true}
		if opt.Resolver != nil {
			if ips, err := opt.Resolver.LookupIP(ctx, alt); err != nil || len(ips) == 0 {
				h.Resolves = false
			}
		}
		if h.Resolves && sleep(ctx, opt.Delay) {
			u := final.Scheme + "://" + alt + "/"
			r, err := f.Get(ctx, u)
			if err != nil {
				h.Error = err.Error()
				warns = append(warns, scan.Warning{Code: "delivery_alternate", Message: err.Error(), Ref: u})
			} else {
				h.Status, h.Final = r.Status, r.FinalURL
				fu, _ := url.Parse(r.FinalURL)
				if fu != nil {
					h.Redirects = len(r.Redirects) > 0 && strings.EqualFold(fu.Hostname(), host)
					h.Same = r.Status >= 200 && r.Status < 300 && strings.EqualFold(fu.Hostname(), alt)
				}
			}
		}
		d.Alternate = h
	}
	// Does the server offer a better coding than gzip when asked?
	if sleep(ctx, opt.Delay) {
		r, err := f.GetWith(ctx, ob.Page.FinalURL, http.Header{"Accept-Encoding": {"br, zstd"}})
		switch {
		case err != nil:
			warns = append(warns, scan.Warning{Code: "delivery_encoding", Message: err.Error(), Ref: ob.Page.FinalURL})
		case r.Encoding == "br" || r.Encoding == "zstd":
			d.Better = r.Encoding
		}
	}
	return d, warns
}

// alternateHost returns www.<host> for an apex name and the name without www. for a www one;
// "" for any other host.
func alternateHost(host string) string {
	host = strings.ToLower(host)
	if rest, ok := strings.CutPrefix(host, "www."); ok && strings.Contains(rest, ".") && web.RegistrableDomain(rest) == rest {
		return rest
	}
	if reg := web.RegistrableDomain(host); reg == host && strings.Contains(host, ".") {
		return "www." + host
	}
	return ""
}
