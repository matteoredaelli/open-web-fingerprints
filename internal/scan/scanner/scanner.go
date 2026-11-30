// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package scanner runs a complete scan: it fetches and observes a target, applies
// the rules of a registry export, extracts links, domains, social profiles and
// contacts, and assembles the result.
package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/domain"
	"github.com/matteoredaelli/open-web-fingerprints/internal/export"
	"github.com/matteoredaelli/open-web-fingerprints/internal/lifecycle"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/asn"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/browser"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/checks"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/engine"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/fetch"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/jarm"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/observe"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/thirdparty"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/web"
	"github.com/matteoredaelli/open-web-fingerprints/internal/vuln"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
	"github.com/matteoredaelli/open-web-fingerprints/schemas"
)

// Registry is a verified registry export, indexed for scanning.
type Registry struct {
	Engine *engine.Engine
	Ref    scan.RegistryRef
}

// LoadRegistry reads an export written by `owf export`. The file must satisfy the
// schema and its manifest (content hash and counts), so a damaged or edited file
// is refused. Sources whose redistribution is unreviewed are accepted: the
// scanner only reads the data, and the result repeats the export's notice.
func LoadRegistry(path string) (*Registry, error) {
	b, err := os.ReadFile(path) //nolint:gosec // user-supplied path
	if err != nil {
		return nil, err
	}
	return ParseRegistry(b)
}

// verifyRev changes whenever what verification checks changes, so stamps written by
// an older scanner are not trusted.
const verifyRev = "1"

// LoadRegistryCached is LoadRegistry, but remembers in stampDir that a file with
// exactly these bytes (by SHA-256) has been verified, and then skips the schema
// validation and the manifest checks, which take about half a second for a registry
// of 22000 rules. The stamp proves nothing about any other content: change one byte
// and the file is verified again. An empty stampDir verifies every time. A stamp that
// cannot be read or written is ignored.
func LoadRegistryCached(path, stampDir string) (*Registry, error) {
	b, err := os.ReadFile(path) //nolint:gosec // user-supplied path
	if err != nil {
		return nil, err
	}
	if stampDir == "" {
		return ParseRegistry(b)
	}
	sum := sha256.Sum256(b)
	stamp := filepath.Join(stampDir, hex.EncodeToString(sum[:])+"."+verifyRev)
	if _, err := os.Stat(stamp); err == nil { //nolint:gosec // the name is a hash inside the user's own directory
		if reg, err := decodeRegistry(b); err == nil {
			return reg, nil
		}
		// A stamp for a file that no longer decodes: verify again to get the error.
	}
	reg, err := ParseRegistry(b)
	if err != nil {
		return nil, err
	}
	if os.MkdirAll(stampDir, 0o750) == nil {
		_ = os.WriteFile(stamp, []byte(reg.Ref.ContentSHA256+"\n"), 0o600) //nolint:gosec // the name is a hash inside the user's own directory
	}
	return reg, nil
}

// ParseRegistry is LoadRegistry on bytes.
func ParseRegistry(b []byte) (*Registry, error) {
	reg, err := export.Verify(b)
	if err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	return newRegistry(&reg), nil
}

// decodeRegistry reads an export that is already known to be verified.
func decodeRegistry(b []byte) (*Registry, error) {
	var reg domain.Registry
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&reg); err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	if reg.Manifest == nil {
		return nil, fmt.Errorf("registry: no manifest")
	}
	return newRegistry(&reg), nil
}

func newRegistry(reg *domain.Registry) *Registry {
	ref := scan.RegistryRef{ContentSHA256: reg.Manifest.ContentSHA256, SchemaVersion: reg.SchemaVersion, Sources: []string{}}
	for _, s := range reg.Manifest.Sources {
		ref.Sources = append(ref.Sources, s.Slug)
	}
	if reg.Export != nil {
		ref.Notice = reg.Export.Notice
	}
	return &Registry{Engine: engine.New(reg), Ref: ref}
}

// Options configure a scan.
type Options struct {
	Registry  *Registry
	Fetch     fetch.Options
	Resolver  observe.Resolver // nil: no DNS
	NoFavicon bool
	// Depth, MaxPages, Delay and IgnoreRobots control how many pages beyond the one
	// asked for are read; see CrawlOptions. Depth 0 reads only that page.
	Depth, MaxPages int
	Delay           time.Duration
	IgnoreRobots    bool
	// FromSitemap takes part of the crawled pages from the sitemap, spread over the sections of
	// the site; Languages also reads the first page's other language versions (at most
	// LanguagesMax). Both need Depth above 0.
	FromSitemap, Languages bool
	LanguagesMax           int
	// Friends looks for friend domains (see FindFriends); FriendsMax bounds how many
	// other sites are contacted (0: DefaultMaxFriends).
	Friends bool
	// Related looks for domains that may belong to the same owner (see FindRelated);
	// RelatedMax bounds how many other sites are contacted (0: DefaultMaxRelated).
	Related    bool
	RelatedMax int
	// RelatedTLDs also tries the target's name under these TLDs (needs Resolver).
	RelatedTLDs []string
	// Active sends the approved probes (see RunProbes); ActiveMax bounds the requests.
	Active    bool
	ActiveMax int
	// Checks adds the header and cookie review of the first page and, when Resolver is set, the
	// mail and name server records of the domain (see package checks). No HTTP request is added.
	Checks bool
	// Lifecycle, when set, adds the support status of the release line of each detected version
	// (see package lifecycle). It is a lookup: nothing is fetched.
	Lifecycle *lifecycle.Document
	// Vulns, when set, lists the advisories that name each detected version as affected (see
	// package vuln). It is a lookup: nothing is fetched or tested.
	Vulns *vuln.Document
	// Extract are the selectors whose values are read from every page (see web.ParseSelectors).
	Extract []web.Selector
	// ThirdPartyLists mark the third-party domains found on the pages with the user's lists
	// (nil: no marks). The third parties themselves are always listed.
	ThirdPartyLists *thirdparty.Lists
	// SiteFiles also reads the sitemap, ads.txt, llms.txt, humans.txt and the first feed (see
	// MaxSiteFileRequests). Delivery looks at http://, the other form of the host name and
	// compression (up to three requests). Both honour robots.txt and are part of Checks.
	SiteFiles bool
	Delivery  bool
	// JARM opens ten TLS handshakes to the host (never completed, no HTTP) and keeps the JARM
	// fingerprint of its TLS stack. Opt-in.
	JARM bool
	// Legal reads VAT numbers and policy links from the pages (personal data in some cases: opt-in).
	Legal bool
	// ASN, when set, adds the network of each address of the host (see package asn).
	ASN *asn.DB
	// Zone, with Checks and Resolver, adds the CAA and DNSSEC records (nil: not asked).
	Zone checks.Zone
	// Browser also opens the first page in headless Chrome (see package browser).
	// BrowserPath names the executable (empty: the usual places); BrowserTimeout bounds the run.
	Browser        bool
	BrowserPath    string
	BrowserTimeout time.Duration
	// BrowserSettle is the wait after the load for late scripts, and BrowserMaxRequests
	// bounds the requests the page may make (0: the browser package's defaults).
	BrowserSettle      time.Duration
	BrowserMaxRequests int
	// BrowserPages is how many pages of a crawl (--depth) are opened in the browser, the first
	// one included (0 or 1: only the first; at most MaxBrowserPages). Each page costs a browser
	// run: its load, the settle wait and the requests its scripts make.
	BrowserPages int
	// ScreenshotFile, with Browser, is a file the screenshot of the first page is written to
	// (PNG, mode 0600). Empty: none is taken.
	ScreenshotFile string
	// MaxDelay caps a robots.txt Crawl-delay; ActiveMaxBody is how much of a probe answer
	// is kept; MaxEvidence is how many matching rules are listed for a technology
	// (0: the defaults of each).
	MaxDelay      time.Duration
	ActiveMaxBody int
	MaxEvidence   int
	// DropHeaders lists response headers left out of the result's pages (names, or
	// prefixes ending in "*"). The rules still see them.
	DropHeaders []string
	FriendsMax  int
	MinHealth   string
	// Version names the scanner in the result.
	Version string
	Now     func() time.Time
}

// Scan scans a target.
func Scan(ctx context.Context, opt Options, target string) (*scan.Result, error) {
	if opt.Registry == nil {
		return nil, fmt.Errorf("scanner: no registry")
	}
	if opt.MinHealth != "" && !engine.ValidHealth(opt.MinHealth) {
		return nil, fmt.Errorf("scanner: unknown health %q (broken, degraded, unknown or ok)", opt.MinHealth)
	}
	now := time.Now
	if opt.Now != nil {
		now = opt.Now
	}
	started := now().UTC()
	crawl, err := Crawl(ctx, CrawlOptions{
		Fetch: opt.Fetch, Resolver: opt.Resolver, NoFavicon: opt.NoFavicon,
		Depth: opt.Depth, MaxPages: opt.MaxPages, Delay: opt.Delay, IgnoreRobots: opt.IgnoreRobots, MaxDelay: opt.MaxDelay,
		FromSitemap: opt.FromSitemap, Languages: opt.Languages, LanguagesMax: opt.LanguagesMax,
	}, target)
	if err != nil {
		return nil, err
	}
	ob := crawl.Main
	final, err := url.Parse(ob.Page.FinalURL)
	if err != nil {
		return nil, fmt.Errorf("scanner: %w", err)
	}
	ob.Observation.Robots = crawl.Robots
	var probed *Probed
	if opt.Active {
		if plan := opt.Registry.Engine.ApprovedProbes(); len(plan) == 0 {
			probed = &Probed{Warnings: []scan.Warning{{Code: "no_approved_probes",
				Message: "--active was given but no probe is approved in this registry (see `owf probe list`)"}}}
		} else {
			probed = RunProbes(ctx, ActiveOptions{Fetch: opt.Fetch, Max: opt.ActiveMax, Delay: opt.Delay, MaxBody: opt.ActiveMaxBody}, final, web.RegistrableDomain(final.Hostname()), plan)
			ob.Observation.Probes = probed.Responses
		}
	}
	var browserInfo *scan.Browser
	var browserWarn []scan.Warning
	if opt.Browser {
		ua := opt.Fetch.UserAgent
		if ua == "" {
			ua = fetch.DefaultUserAgent
		}
		br, err := browser.Run(ctx, browser.Options{
			ChromePath: opt.BrowserPath, Timeout: opt.BrowserTimeout, Settle: opt.BrowserSettle, MaxRequests: opt.BrowserMaxRequests, AllowPrivate: opt.Fetch.AllowPrivate,
			Paths: opt.Registry.Engine.JSGlobals(), UserAgent: ua, Screenshot: opt.ScreenshotFile != "",
		}, ob.Page.FinalURL)
		switch {
		case errors.Is(err, browser.ErrNoChrome):
			return nil, err
		case err != nil:
			browserWarn = append(browserWarn, scan.Warning{Code: "browser_failed", Message: err.Error(), Ref: ob.Page.FinalURL})
		default:
			ob.Observation.JS, ob.Observation.XHR, ob.Observation.RequestHosts = br.Globals, br.XHR, br.Hosts
			staticHosts := web.HTMLHosts(ob.HTML, ob.Page.FinalURL)
			// The document after scripts ran replaces the source for the rules and the extraction.
			ob.HTML, ob.Observation.HTML = []byte(br.DOM), br.DOM
			browserInfo = &scan.Browser{Version: br.Version, Requests: br.Requests, Blocked: br.Blocked, TimedOut: br.TimedOut, Globals: len(br.Globals),
				Resources: browserResources(br.Resources, staticHosts, web.RegistrableDomain(final.Hostname()))}
			if opt.ScreenshotFile != "" {
				if len(br.Screenshot) == 0 {
					browserWarn = append(browserWarn, scan.Warning{Code: "screenshot_failed", Message: "the browser could not capture the page", Ref: ob.Page.FinalURL})
				} else if err := os.WriteFile(opt.ScreenshotFile, br.Screenshot, 0o600); err != nil {
					browserWarn = append(browserWarn, scan.Warning{Code: "screenshot_failed", Message: err.Error(), Ref: opt.ScreenshotFile})
				} else {
					browserInfo.Screenshot = &scan.Screenshot{File: opt.ScreenshotFile, Bytes: len(br.Screenshot), Width: 1280, Height: 800}
				}
			}
			if br.TimedOut {
				browserWarn = append(browserWarn, scan.Warning{Code: "browser_timeout", Message: "the page had not settled in time; what had loaded was used", Ref: ob.Page.FinalURL})
			}
		}
	}
	browsed := map[int]bool{}
	if browserInfo != nil {
		browsed[0] = true
		browserInfo.Pages = 1
		for i := 1; i < len(crawl.Pages) && i < min(opt.BrowserPages, MaxBrowserPages); i++ {
			p := crawl.Pages[i]
			br, err := browser.Run(ctx, browser.Options{
				ChromePath: opt.BrowserPath, Timeout: opt.BrowserTimeout, Settle: opt.BrowserSettle, MaxRequests: opt.BrowserMaxRequests, AllowPrivate: opt.Fetch.AllowPrivate,
				Paths: opt.Registry.Engine.JSGlobals(), UserAgent: browserUA(opt),
			}, p.Page.FinalURL)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				browserWarn = append(browserWarn, scan.Warning{Code: "browser_failed", Message: err.Error(), Ref: p.Page.FinalURL})
				continue
			}
			p.Observation.JS, p.Observation.XHR, p.Observation.RequestHosts = br.Globals, br.XHR, br.Hosts
			p.HTML, p.Observation.HTML = []byte(br.DOM), br.DOM
			browsed[i] = true
			browserInfo.Pages++
			browserInfo.Requests += br.Requests
			browserInfo.Blocked += br.Blocked
			if br.TimedOut {
				browserWarn = append(browserWarn, scan.Warning{Code: "browser_timeout", Message: "the page had not settled in time; what had loaded was used", Ref: p.Page.FinalURL})
			}
		}
	}

	var pages []web.Page
	var outs []engine.Output
	for i, p := range crawl.Pages {
		if len(p.HTML) > 0 {
			pages = append(pages, web.Page{URL: p.Page.FinalURL, Body: p.HTML})
		}
		in := engine.Input{Observation: &p.Observation, Page: p.Page.FinalURL}
		if i == 0 {
			// Host-level observations belong to the first page.
			in.DNSLooked, in.HasTLS, in.FaviconTried, in.RobotsFetched = ob.DNSLooked, ob.Host.TLS != nil, ob.FaviconTried, crawl.RobotsFetched
			in.HasBrowser = browsed[0]
			if probed != nil {
				in.ActiveOn, in.ProbesSent = true, probed.Sent
			}
		}
		if i > 0 {
			in.HasBrowser = browsed[i]
		}
		outs = append(outs, opt.Registry.Engine.Run(in, engine.Options{MinHealth: opt.MinHealth}))
	}
	ex := web.Extract(pages, final.Hostname())
	out := opt.Registry.Engine.Resolve(engine.Merge(outs, opt.MaxEvidence))
	ex.Warnings = append(append(append(append([]scan.Warning{}, crawl.Warnings...), browserWarn...), probedWarnings(probed)...), ex.Warnings...)

	res := &scan.Result{
		Schema: "https://github.com/matteoredaelli/open-web-fingerprints/schemas/scan-result.schema.json", SchemaVersion: scan.SchemaVersion,
		ScannedAt: started, Scanner: "owfscan " + opt.Version,
		Target:       scan.Target{Input: target, URL: ob.Page.FinalURL, Host: final.Hostname(), RegistrableDomain: web.RegistrableDomain(final.Hostname())},
		Technologies: out.Technologies, Suppressed: out.Suppressed, Implied: out.Implied,
		Links: ex.Links, Domains: ex.Domains, Socials: ex.Socials, Contacts: ex.Contacts,
		Coverage: out.Coverage, Registry: opt.Registry.Ref,
		Warnings: append(append([]scan.Warning{}, ex.Warnings...), out.Warnings...),
	}
	res.Technologies, res.DomainSignals = splitDomainSignals(res.Technologies)
	if len(outs) > 1 {
		countPages(outs, res.Technologies)
		countPages(outs, res.DomainSignals)
	}
	res.ThirdParties = thirdparty.Summarize(res, opt.ThirdPartyLists)
	redactVolatile(res.Technologies, opt.DropHeaders)
	if opt.Lifecycle != nil {
		res.LifecycleSource, res.Warnings = applyLifecycle(opt.Lifecycle, res.Technologies, res.Registry.ContentSHA256, started, res.Warnings)
	}
	if opt.Vulns != nil {
		res.AdvisorySource, res.Warnings = applyAdvisories(opt.Vulns, res.Technologies, res.Registry.ContentSHA256, res.Warnings)
	}
	res.Browser = browserInfo
	if probed != nil {
		r := probed.Report
		res.Active = &r
	}
	for _, p := range crawl.Pages {
		pg := p.Page
		if len(opt.DropHeaders) > 0 {
			pg.Headers, pg.HeadersFiltered = observe.FilterHeaders(pg.Headers, opt.DropHeaders), true
		}
		pg.Facts = web.PageFacts(p.HTML, pg.FinalURL)
		pg.Hygiene = web.PageHygiene(p.HTML, pg.FinalURL)
		pg.BodyHash = web.BodyHash(p.HTML)
		res.Identifiers = mergeIdentifiers(res.Identifiers, web.PageIdentifiers(p.HTML, pg.FinalURL))
		res.Extracts = append(res.Extracts, web.Select(p.HTML, pg.FinalURL, opt.Extract)...)
		res.Pages = append(res.Pages, pg)
	}
	fresh := &scan.Freshness{CopyrightYear: web.CopyrightYear(ob.HTML, started.Year())}
	if lm := ob.Page.Headers["last-modified"]; lm != "" {
		if t, err := http.ParseTime(lm); err == nil && !t.After(started.Add(48*time.Hour)) {
			fresh.LastModified = t.UTC().Format(time.RFC3339)
		}
	}
	if opt.Depth > 0 {
		res.Crawl = buildCrawlReport(opt, crawl, ex.Links, outs, res.Pages, final.Hostname())
	}
	if opt.Checks {
		c, w := runChecks(ctx, opt, crawl, ob, final, res.Target.RegistrableDomain, started)
		res.Checks = c
		res.Warnings = append(res.Warnings, w...)
	}
	if opt.SiteFiles || opt.Delivery {
		if res.Checks == nil {
			res.Checks = &scan.Checks{}
		}
		if opt.SiteFiles {
			var feeds []string
			if len(res.Pages) > 0 && res.Pages[0].Facts != nil {
				feeds = res.Pages[0].Facts.Feeds
			}
			files, w := runSiteFiles(ctx, opt, crawl, final, res.Target.RegistrableDomain, feeds, fresh, started)
			res.Checks.Files = files
			res.Warnings = append(res.Warnings, w...)
		}
		if opt.Delivery {
			dl, w := runDelivery(ctx, opt, crawl, final)
			res.Checks.Delivery = dl
			res.Warnings = append(res.Warnings, w...)
		}
	}
	if *fresh != (scan.Freshness{}) {
		res.Freshness = fresh
	}
	if opt.Legal && len(pages) > 0 {
		res.Legal = web.PageLegal(ob.HTML, ob.Page.FinalURL)
	}
	if opt.Friends {
		// Only the home page counts: the page that was asked for, not the pages a crawl added.
		homeLinks := web.Extract([]web.Page{{URL: ob.Page.FinalURL, Body: ob.HTML}}, final.Hostname()).Links
		res.Friends = FindFriends(ctx, FriendsOptions{Fetch: opt.Fetch, Max: opt.FriendsMax, Delay: opt.Delay},
			Home{Domain: res.Target.RegistrableDomain, Links: homeLinks})
	}
	if opt.Related {
		res.Related = FindRelated(ctx, RelatedOptions{Fetch: opt.Fetch, Max: opt.RelatedMax, Delay: opt.Delay, TLDs: opt.RelatedTLDs, Resolver: opt.Resolver}, HomeInfo{
			Domain: res.Target.RegistrableDomain, URL: ob.Page.FinalURL, HTML: crawl.Main.HTML, Links: homeLinks(crawl, final), TLS: ob.Host.TLS,
		})
	}
	if len(ob.Host.IPs) > 0 || ob.Host.DNS != nil || ob.Host.TLS != nil {
		h := ob.Host
		if opt.ASN != nil {
			h.ASN = lookupASN(opt.ASN, h.IPs)
		}
		if opt.JARM {
			if w := runJARM(ctx, opt, final, &h); w != nil {
				res.Warnings = append(res.Warnings, *w)
			}
		}
		res.Host = &h
	}
	if opt.Version == "" {
		res.Scanner = "owfscan"
	}
	if res.Registry.Sources == nil {
		res.Registry.Sources = []string{}
	}
	return res, nil
}

// Validate checks a result against the published schema.
func Validate(r *scan.Result) error {
	b, err := marshal(r)
	if err != nil {
		return err
	}
	return schemas.ValidateScanResult(b)
}

func marshal(r *scan.Result) ([]byte, error) {
	return json.Marshal(r)
}

func probedWarnings(p *Probed) []scan.Warning {
	if p == nil {
		return nil
	}
	return p.Warnings
}

// homeLinks are the links of the first page alone: what the site says on the page that was
// asked for, not on the pages a crawl added.
func homeLinks(c *Crawled, final *url.URL) []scan.Link {
	return web.Extract([]web.Page{{URL: c.Main.Page.FinalURL, Body: c.Main.HTML}}, final.Hostname()).Links
}

// redactVolatile empties the matched value of evidence that comes from a header or cookie
// on the drop list. The rule did match it (that is the trace), but a request id or a
// cookie value would make two scans of the same site differ.
func redactVolatile(techs []scan.Technology, drop []string) {
	if len(drop) == 0 {
		return
	}
	for i := range techs {
		ev := techs[i].Evidence
		for j := range ev {
			e := &ev[j]
			switch e.Observation {
			case "http_header":
				if observe.Dropped(e.Target, drop) {
					e.Matched = ""
				}
			case "set_cookie", "cookie":
				if observe.Dropped("set-cookie", drop) {
					e.Matched = ""
				}
			}
		}
	}
}

// splitDomainSignals moves the technologies whose every piece of evidence is a DNS record out
// of the list: they describe the services of the domain's owner, not the site.
func splitDomainSignals(all []scan.Technology) (web, domain []scan.Technology) {
	web = make([]scan.Technology, 0, len(all))
	for _, t := range all {
		only := len(t.Evidence) > 0
		for _, e := range t.Evidence {
			if e.Observation != "dns_record" {
				only = false
				break
			}
		}
		if only {
			domain = append(domain, t)
		} else {
			web = append(web, t)
		}
	}
	return web, domain
}

// mergeIdentifiers adds the identifiers of one page to those already found: each (kind, value)
// is kept once, with the first page it was seen on.
func mergeIdentifiers(have, more []scan.Identifier) []scan.Identifier {
	for _, m := range more {
		dup := false
		for _, h := range have {
			if h.Kind == m.Kind && h.Value == m.Value {
				dup = true
				break
			}
		}
		if !dup {
			have = append(have, m)
		}
	}
	return have
}

// lookupASN names the network of each address of the host.
func lookupASN(db *asn.DB, ips []string) []scan.HostASN {
	var out []scan.HostASN
	for _, s := range ips {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		if e, ok := db.Lookup(a); ok {
			out = append(out, scan.HostASN{IP: s, ASN: e.ASN, Org: e.Org, Country: e.Country})
		}
	}
	return out
}

// MaxBrowserPages is the most pages of one scan that are opened in the browser.
const MaxBrowserPages = 5

func browserUA(opt Options) string {
	if opt.Fetch.UserAgent != "" {
		return opt.Fetch.UserAgent
	}
	return fetch.DefaultUserAgent
}

// browserResources turns the browser's per-host request counts into the result's list, sorted by
// the number of requests (then by host). own is the site's registrable domain.
func browserResources(counts map[string]map[string]int, static map[string]bool, own string) []scan.BrowserHost {
	var out []scan.BrowserHost
	for host, types := range counts {
		h := scan.BrowserHost{Host: host, Domain: web.RegistrableDomain(host), Types: types, InHTML: static[host]}
		for _, n := range types {
			h.Count += n
		}
		h.ThirdParty = h.Domain != own
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Host < out[j].Host
	})
	return out
}

// runJARM fingerprints the TLS stack of the final host and records it in h.TLS. It connects to
// the first address the scan resolved, through the same address guard as the page fetches, and
// pauses between probes. A site that is not on https, or has no address, is skipped with a warning.
func runJARM(ctx context.Context, opt Options, final *url.URL, h *scan.Host) *scan.Warning {
	skip := func(msg string) *scan.Warning {
		return &scan.Warning{Code: "jarm_skipped", Message: msg, Ref: final.Host}
	}
	if final.Scheme != "https" {
		return skip("the site was not read over https")
	}
	if len(h.IPs) == 0 {
		return skip("no address was resolved")
	}
	port := 443
	if p := final.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return skip("bad port")
		}
		port = n
	}
	fo := opt.Fetch
	r, err := jarm.Fingerprint(ctx, fetch.NewTransport(fo).DialContext, final.Hostname(), port, jarm.Options{
		Address: net.JoinHostPort(h.IPs[0], strconv.Itoa(port)), Pause: opt.Delay,
	})
	if err != nil {
		return &scan.Warning{Code: "jarm_failed", Message: err.Error(), Ref: final.Host}
	}
	if h.TLS == nil {
		h.TLS = &scan.TLS{}
	}
	h.TLS.JARM = r.Hash
	return nil
}
