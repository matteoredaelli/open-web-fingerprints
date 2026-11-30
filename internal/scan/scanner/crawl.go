// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"context"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/checks"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/fetch"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/observe"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/robots"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/web"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// CrawlOptions control how far a scan goes beyond the page it was asked for.
type CrawlOptions struct {
	Fetch     fetch.Options
	Resolver  observe.Resolver
	NoFavicon bool
	// Depth is how many link levels to follow from the first page (0: only that
	// page). MaxPages bounds the pages fetched in total, the first included.
	Depth, MaxPages int
	// Delay is the pause before each further request. A larger Crawl-delay in
	// robots.txt wins, up to MaxDelay.
	Delay time.Duration
	// IgnoreRobots fetches pages that robots.txt asks crawlers to avoid. The page
	// the user names is always fetched.
	IgnoreRobots bool
	// MaxDelay caps a robots.txt Crawl-delay (default MaxDelay).
	MaxDelay time.Duration
	// FromSitemap reads the sitemap (at most MaxSitemapFetches requests) and takes part of the
	// pages from it, spread over the sections of the site.
	FromSitemap bool
	// Languages reads the first page's other language versions (hreflang) on the same site, at
	// most LanguagesMax of them (default DefaultMaxLanguages). They count in MaxPages.
	Languages    bool
	LanguagesMax int
}

// Defaults for a crawl.
const (
	DefaultMaxPages = 50
	DefaultDelay    = 500 * time.Millisecond
	MaxDelay        = 10 * time.Second
	userAgentToken  = "owfscan"
	// MaxSitemapFetches bounds the sitemap files read by --from-sitemap (an index and two children).
	MaxSitemapFetches = 3
	// DefaultMaxLanguages bounds the language versions read by --languages.
	DefaultMaxLanguages = 10
	// blockedStreak is how many answers of 403 or 429 in a row stop the crawl.
	blockedStreak = 3
)

// Crawled is what a crawl found: the observation of the first page and of each
// page followed.
type Crawled struct {
	Main   *observe.Observed
	Pages  []*observe.Observed // every page, the first one included, in fetch order
	Robots string              // robots.txt of the first page's host, when fetched
	// RobotsFetched is true when the first page's robots.txt was read (it may be
	// absent or empty: Robots is then "").
	RobotsFetched bool
	Warnings      []scan.Warning
	// SitemapURLs are the addresses listed by the sitemap files read (--from-sitemap), and
	// Sitemap says what was done with them.
	SitemapURLs []string
	Sitemap     *scan.SitemapSample
	// Alternates maps a page's key to its language, for the pages read as language versions.
	Alternates map[string]string
	// Stopped says why the crawl ended early: page_limit or blocked. Throttled counts slowdowns.
	Stopped   string
	Throttled int
}

// Crawl observes a page and, if asked, the pages it links to on the same site, those
// most likely to say something about it first: contact, about, press, legal and similar. It stays
// on the registrable domain of the first page, follows only ordinary links, skips
// files and addresses with a query, honours robots.txt, pauses between requests and
// never fetches more than MaxPages pages.
func Crawl(ctx context.Context, opt CrawlOptions, target string) (*Crawled, error) {
	f := fetch.New(opt.Fetch)
	main, err := observe.Observe(ctx, observe.Options{Fetcher: f, Resolver: opt.Resolver, NoFavicon: opt.NoFavicon}, target)
	if err != nil {
		return nil, err
	}
	c := &Crawled{Main: main, Pages: []*observe.Observed{main}, Warnings: append([]scan.Warning{}, main.Warnings...)}
	if opt.Depth <= 0 {
		return c, nil
	}
	if opt.MaxPages <= 0 {
		opt.MaxPages = DefaultMaxPages
	}
	maxDelay := opt.MaxDelay
	if maxDelay <= 0 {
		maxDelay = MaxDelay
	}
	final, err := url.Parse(main.Page.FinalURL)
	if err != nil {
		return nil, fmt.Errorf("crawl: %w", err)
	}
	site := web.RegistrableDomain(final.Hostname())

	// robots.txt is read once per host. A host whose robots.txt cannot be read
	// (server error) is not crawled: the site cannot be asked, so it is not assumed
	// to agree.
	type hostRobots struct {
		rules *robots.Rules
		ok    bool
	}
	hosts := map[string]hostRobots{}
	robotsOf := func(u *url.URL) hostRobots {
		origin := u.Scheme + "://" + u.Host
		if h, seen := hosts[origin]; seen {
			return h
		}
		h := hostRobots{ok: true}
		if !opt.IgnoreRobots {
			r, text, ok := fetchRobots(ctx, f, origin)
			h = hostRobots{rules: r, ok: ok}
			if origin == final.Scheme+"://"+final.Host {
				c.Robots, c.RobotsFetched = text, ok
			}
			if !ok {
				c.Warnings = append(c.Warnings, scan.Warning{Code: "robots_unavailable",
					Message: "robots.txt could not be read, so no further pages of this host are fetched", Ref: origin})
			}
		}
		hosts[origin] = h
		return h
	}
	// The first page's robots.txt is read in any case when crawling: the rules that
	// read it need it, and the crawl depends on it.
	robotsOf(final)

	visited := map[string]bool{key(final): true}
	for _, p := range c.Pages {
		visited[key(mustParse(p.Page.FinalURL))] = true
	}
	delayFor := func(h hostRobots) time.Duration {
		wait := opt.Delay
		if h.rules != nil && h.rules.CrawlDelay > wait {
			wait = h.rules.CrawlDelay
		}
		return min(wait, maxDelay)
	}
	if opt.FromSitemap {
		c.Sitemap = &scan.SitemapSample{}
		queue := sitemapsIn(c.Robots)
		if len(queue) == 0 {
			queue = append(queue, final.Scheme+"://"+final.Host+sitemapPath)
		}
		for len(queue) > 0 && c.Sitemap.Fetches < MaxSitemapFetches && ctx.Err() == nil {
			raw := queue[0]
			queue = queue[1:]
			u := mustParse(raw)
			if !pageLike(&url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/x"}) || web.RegistrableDomain(u.Hostname()) != site {
				continue
			}
			h := robotsOf(u)
			if !h.ok || (h.rules != nil && !h.rules.Allowed(raw)) || !sleep(ctx, delayFor(h)) {
				continue
			}
			r, err := f.Get(ctx, raw)
			c.Sitemap.Fetches++
			if err != nil || r.Status < 200 || r.Status >= 300 {
				continue
			}
			urls, children := checks.SitemapEntries(r.Body)
			c.SitemapURLs = append(c.SitemapURLs, urls...)
			queue = append(queue, children...)
		}
		for _, raw := range c.SitemapURLs {
			if u, err := url.Parse(raw); err == nil && web.RegistrableDomain(u.Hostname()) == site {
				c.Sitemap.URLs++
			}
		}
		if c.Sitemap.URLs == 0 {
			c.Sitemap.Note = "no sitemap could be read, or it lists no page of this site; the pages were chosen from links"
		}
	}
	var langFirst []string
	if opt.Languages {
		max := opt.LanguagesMax
		if max <= 0 {
			max = DefaultMaxLanguages
		}
		c.Alternates = map[string]string{}
		for _, a := range web.Alternates(main.HTML, main.Page.FinalURL) {
			u := mustParse(a.URL)
			if a.Lang == "x-default" || len(langFirst) >= max || !pageLike(u) || web.RegistrableDomain(u.Hostname()) != site || visited[key(u)] {
				continue
			}
			if _, dup := c.Alternates[key(u)]; dup {
				continue
			}
			c.Alternates[key(u)] = a.Lang
			langFirst = append(langFirst, a.URL)
		}
	}
	backoff, blocked := time.Duration(0), 0
	prev := c.Pages
	for level := 1; level <= opt.Depth && len(c.Pages) < opt.MaxPages; level++ {
		var pages []web.Page
		for _, p := range prev {
			if len(p.HTML) > 0 {
				pages = append(pages, web.Page{URL: p.Page.FinalURL, Body: p.HTML})
			}
		}
		ex := web.Extract(pages, final.Hostname())
		cands := selectLinks(ex.Links, site, visited)
		if level == 1 {
			if opt.FromSitemap && c.Sitemap != nil {
				sample := sampleDiverse(c.SitemapURLs, site, opt.MaxPages, visited)
				c.Sitemap.Sampled = len(sample)
				cands = interleave(cands, sample)
			}
			// The language versions of the first page come before the rest.
			cands = interleave(langFirst, cands)
		}
		var added []*observe.Observed
		for _, cand := range cands {
			if len(c.Pages) >= opt.MaxPages || ctx.Err() != nil {
				break
			}
			u := mustParse(cand)
			h := robotsOf(u)
			if !h.ok || (h.rules != nil && !h.rules.Allowed(cand)) {
				visited[key(u)] = true
				continue
			}
			wait := max(delayFor(h), backoff)
			if !sleep(ctx, wait) {
				break
			}
			visited[key(u)] = true
			o, err := observe.Observe(ctx, observe.Options{Fetcher: f, NoFavicon: true}, cand)
			if err != nil {
				c.Warnings = append(c.Warnings, scan.Warning{Code: "page_failed", Message: err.Error(), Ref: cand})
				continue
			}
			// A site that says "slow down" (429, 503) gets longer pauses, which grow while it
			// keeps saying so and shrink when it stops; one that refuses (403, 429) several
			// times in a row is left alone.
			switch o.Page.Status {
			case 429, 503:
				c.Throttled++
				backoff = min(max(backoff*2, 2*time.Second), maxDelay)
				if ra, err := strconv.Atoi(strings.TrimSpace(o.Page.Headers["retry-after"])); err == nil && ra > 0 {
					backoff = min(max(backoff, time.Duration(ra)*time.Second), maxDelay)
				}
			default:
				backoff /= 2
			}
			if st := o.Page.Status; st == 403 || st == 429 {
				blocked++
			} else {
				blocked = 0
			}
			if blocked >= blockedStreak {
				c.Stopped = "blocked"
				c.Warnings = append(c.Warnings, scan.Warning{Code: "crawl_blocked", Message: fmt.Sprintf("the site answered 403 or 429 %d times in a row: the crawl stopped", blockedStreak), Ref: cand})
				c.Pages = append(c.Pages, o)
				return c, ctx.Err()
			}
			// A redirect can lead to a page already seen or out of the site.
			fu := mustParse(o.Page.FinalURL)
			if web.RegistrableDomain(fu.Hostname()) != site || (visited[key(fu)] && key(fu) != key(u)) {
				continue
			}
			visited[key(fu)] = true
			c.Warnings = append(c.Warnings, o.Warnings...)
			c.Pages = append(c.Pages, o)
			added = append(added, o)
		}
		if len(added) == 0 {
			break
		}
		prev = added
	}
	if n := len(c.Pages); n >= opt.MaxPages {
		c.Stopped = "page_limit"
		c.Warnings = append(c.Warnings, scan.Warning{Code: "page_limit",
			Message: fmt.Sprintf("stopped at %d pages (--max-pages); other candidate pages were not fetched", n)})
	}
	return c, ctx.Err()
}

func mustParse(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		return &url.URL{}
	}
	return u
}

// key identifies a page for the purpose of not fetching it twice: host, path without
// a trailing slash, no query.
func key(u *url.URL) string {
	p := strings.TrimSuffix(u.EscapedPath(), "/")
	return strings.ToLower(u.Hostname()) + p
}

func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// fetchRobots reads /robots.txt of an origin. A missing file (4xx) allows everything;
// a server error or a network failure means the site cannot be asked, and ok is false.
func fetchRobots(ctx context.Context, f *fetch.Fetcher, origin string) (rules *robots.Rules, text string, ok bool) {
	rules, text, ok, _ = fetchRobotsErr(ctx, f, origin)
	return rules, text, ok
}

// fetchRobotsErr is fetchRobots that also returns the network error, if any, so a caller
// can tell a site that cannot be reached from one that answers with a server error.
func fetchRobotsErr(ctx context.Context, f *fetch.Fetcher, origin string) (rules *robots.Rules, text string, ok bool, err error) {
	resp, err := f.Get(ctx, origin+"/robots.txt")
	switch {
	case err != nil:
		return &robots.Rules{}, "", false, err
	case resp.Status >= 500:
		return &robots.Rules{}, "", false, nil
	case resp.Status >= 400 || resp.Status < 200:
		return robots.Parse("", userAgentToken), "", true, nil
	}
	body := resp.Body
	if len(body) > 512<<10 {
		body = body[:512<<10]
	}
	text = string(body)
	return robots.Parse(text, userAgentToken), text, true, nil
}

// skipExt are files, not pages.
var skipExt = map[string]bool{
	".pdf": true, ".zip": true, ".gz": true, ".tar": true, ".rar": true, ".7z": true, ".exe": true, ".dmg": true, ".apk": true,
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".svg": true, ".webp": true, ".ico": true, ".avif": true,
	".mp3": true, ".mp4": true, ".mov": true, ".avi": true, ".webm": true, ".wav": true,
	".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".ppt": true, ".pptx": true, ".csv": true,
	".xml": true, ".json": true, ".rss": true, ".atom": true, ".css": true, ".js": true, ".woff": true, ".woff2": true, ".ttf": true,
}

// keywords score a path segment: the pages that most often list a company's social
// profiles, contact details and legal entity. Matching is on whole words of the path
// (split on / - _ and .), in the languages that appear most on company sites.
var keywords = map[string]int{
	"contact": 10, "contacts": 10, "contacts-us": 10, "contatti": 10, "contatto": 10, "kontakt": 10, "contacto": 10, "contactez": 10, "contato": 10, "contactenos": 10,
	"about": 8, "about-us": 8, "company": 8, "who-we-are": 8, "chi-siamo": 8, "azienda": 8, "ueber-uns": 8, "uber-uns": 8, "a-propos": 8, "quienes-somos": 8, "sobre": 8, "nosotros": 8, "profile": 6,
	"imprint": 7, "impressum": 7, "legal": 7, "legal-notice": 7, "mentions-legales": 7, "note-legali": 7, "aviso-legal": 7,
	"press": 6, "media": 5, "newsroom": 6, "stampa": 6, "presse": 6, "pressemitteilungen": 6, "prensa": 6,
	"social": 6, "follow-us": 6, "community": 4,
	"careers": 5, "career": 5, "jobs": 5, "lavora-con-noi": 5, "karriere": 5, "carrieres": 5, "empleo": 5,
	"team": 5, "people": 4, "leadership": 5, "management": 4,
	"support": 4, "help": 3, "faq": 3, "assistenza": 4, "service": 3,
	"investors": 4, "investor-relations": 4, "sustainability": 3, "esg": 3,
	"privacy": 2, "cookies": 2, "cookie-policy": 2, "terms": 2,
	"locations": 3, "stores": 3, "dealers": 3, "offices": 4, "sedi": 4,
}

// score rates a path: the best keyword it contains, with a small preference for short
// paths. Zero means no keyword: the page is still followed, after those that have one.
func score(p string) int {
	best := 0
	segs := strings.FieldsFunc(strings.ToLower(p), func(r rune) bool { return r == '/' })
	for _, seg := range segs {
		seg = strings.TrimSuffix(seg, path.Ext(seg))
		if v := keywords[seg]; v > best {
			best = v
		}
		for _, w := range strings.FieldsFunc(seg, func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
			if v := keywords[w]; v > best {
				best = v
			}
		}
	}
	if best == 0 {
		return 0
	}
	// A page near the root is more likely the page itself than an article about it.
	if d := len(segs); d > 3 {
		best -= d - 3
	}
	if best < 1 {
		best = 1
	}
	return best
}

// selectLinks picks the links to follow: ordinary links (not stylesheets, scripts,
// images) to the same registrable domain, over http or https, without a query,
// that are not files and not seen, ordered by score (pages with a keyword first) and
// then by address. It marks
// nothing visited; the caller does that when it fetches.
func selectLinks(links []scan.Link, site string, visited map[string]bool) []string {
	type cand struct {
		url   string
		score int
	}
	seen := map[string]bool{}
	var cs []cand
	for _, l := range links {
		if l.Kind != "a" || l.Domain != site {
			continue
		}
		u, err := url.Parse(l.URL)
		if err != nil || u.RawQuery != "" || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		if skipExt[strings.ToLower(path.Ext(u.Path))] {
			continue
		}
		k := key(u)
		if visited[k] || seen[k] {
			continue
		}
		seen[k] = true
		cs = append(cs, cand{l.URL, score(u.Path)})
	}
	sort.SliceStable(cs, func(i, j int) bool {
		if cs[i].score != cs[j].score {
			return cs[i].score > cs[j].score
		}
		return cs[i].url < cs[j].url
	})
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.url
	}
	return out
}
