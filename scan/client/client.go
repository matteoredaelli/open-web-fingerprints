// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package client scans a site with the rules of a registry export: the same code
// as the `owfscan scan` command, for programs written in Go.
//
//	reg, err := client.LoadRegistry("registry.json")
//	res, err := client.Scan(ctx, reg, client.Options{DNS: true}, "https://example.org")
//
// The result is a [scan.Result]. The guards of the command hold here too: only GET
// requests, no private addresses (also after redirects, unless AllowPrivate is set),
// robots.txt honoured when links are followed, probes only if approved and asked for.
// Scan only sites you are allowed to scan.
package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/lifecycle"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/asn"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/dnsx"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/fetch"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/observe"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/scanner"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/thirdparty"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/web"
	"github.com/matteoredaelli/open-web-fingerprints/internal/vuln"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
	"github.com/matteoredaelli/open-web-fingerprints/schemas"
)

var errBadURL = errors.New("client: the page address must be an http(s) URL")

// Registry is a verified registry export, indexed for scanning. It is safe to share
// between concurrent scans.
type Registry struct{ r *scanner.Registry }

// LoadRegistry reads an export written by `owf export`. The file must satisfy the
// schema and its manifest, so a damaged or edited file is refused.
func LoadRegistry(path string) (*Registry, error) {
	r, err := scanner.LoadRegistry(path)
	if err != nil {
		return nil, err
	}
	return &Registry{r}, nil
}

// LoadRegistryCached is LoadRegistry, but remembers in stampDir that a file with these
// exact bytes was verified, which makes loading faster. An empty stampDir verifies
// every time.
func LoadRegistryCached(path, stampDir string) (*Registry, error) {
	r, err := scanner.LoadRegistryCached(path, stampDir)
	if err != nil {
		return nil, err
	}
	return &Registry{r}, nil
}

// ParseRegistry is LoadRegistry on bytes.
func ParseRegistry(b []byte) (*Registry, error) {
	r, err := scanner.ParseRegistry(b)
	if err != nil {
		return nil, err
	}
	return &Registry{r}, nil
}

// Ref identifies the registry: content hash, schema version, sources and the export's notice.
func (r *Registry) Ref() scan.RegistryRef { return r.r.Ref }

// ASNDatabase maps addresses to networks. The project ships none: use a file in the format of
// iptoasn.com's ip2asn-combined.tsv (see package internal/scan/asn and docs/owfscan.md).
type ASNDatabase struct{ d *asn.DB }

// LoadASN reads a database file (plain or gzip).
func LoadASN(path string) (*ASNDatabase, error) {
	d, err := asn.Load(path)
	if err != nil {
		return nil, err
	}
	return &ASNDatabase{d}, nil
}

// Ranges is how many address ranges the database has.
func (a *ASNDatabase) Ranges() int { return a.d.Len() }

// Lifecycle is a lifecycle file written by `owf lifecycle build`: the support dates of release
// lines, linked to registry technologies. It is safe to share between concurrent scans.
type Lifecycle struct{ d *lifecycle.Document }

// LoadLifecycle reads a lifecycle file. It must satisfy the lifecycle schema.
func LoadLifecycle(path string) (*Lifecycle, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the path is the caller's
	if err != nil {
		return nil, err
	}
	return ParseLifecycle(b)
}

// ParseLifecycle is LoadLifecycle on bytes.
func ParseLifecycle(b []byte) (*Lifecycle, error) {
	if err := schemas.ValidateLifecycle(b); err != nil {
		return nil, fmt.Errorf("lifecycle: %w", err)
	}
	d, err := lifecycle.Parse(b)
	if err != nil {
		return nil, err
	}
	return &Lifecycle{d}, nil
}

// MaxBrowserPages is the most pages of one scan that Options.BrowserPages can open in the browser.
const MaxBrowserPages = scanner.MaxBrowserPages

// Vulns is a vulnerabilities file written by `owf vuln build`: published advisories keyed by CPE
// vendor and product. It is safe to share between concurrent scans.
type Vulns struct{ d *vuln.Document }

// LoadVulns reads a vulnerabilities file. It must satisfy the vulnerabilities schema.
func LoadVulns(path string) (*Vulns, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the path is the caller's
	if err != nil {
		return nil, err
	}
	return ParseVulns(b)
}

// ParseVulns is LoadVulns on bytes.
func ParseVulns(b []byte) (*Vulns, error) {
	if err := schemas.ValidateVulnerabilities(b); err != nil {
		return nil, fmt.Errorf("vulns: %w", err)
	}
	d, err := vuln.Parse(b)
	if err != nil {
		return nil, err
	}
	return &Vulns{d}, nil
}

// ThirdPartyLists are lists of domains the caller chose (an ads or tracking list, in hosts,
// domains or adblock format) used to mark the third-party domains found on the pages. The project
// ships none: check the licence of a list before using it.
type ThirdPartyLists struct{ l *thirdparty.Lists }

// LoadThirdPartyLists reads lists from files. A spec is "category=format:path", for example
// "tracking=adblock:easyprivacy.txt"; the category is one of adult, gambling, malware, phishing,
// ads, tracking, other, and the format hosts, domains or adblock. A list is named after its file.
func LoadThirdPartyLists(specs []string) (*ThirdPartyLists, error) {
	l := thirdparty.NewLists()
	for _, spec := range specs {
		cat, format, path, err := thirdparty.ParseSpec(spec)
		if err != nil {
			return nil, err
		}
		f, err := os.Open(path) //nolint:gosec // the path is the caller's
		if err != nil {
			return nil, err
		}
		_, err = l.Add(filepath.Base(path), cat, format, f)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("list %s: %w", path, err)
		}
	}
	return &ThirdPartyLists{l}, nil
}

// Options configure a scan. The zero value reads one page, with the defaults of each
// limit, and does no DNS lookup, crawling, probing or browsing.
type Options struct {
	// Network. Zero limits mean the defaults.
	Timeout      time.Duration
	MaxBody      int64
	MaxRedirects int
	UserAgent    string
	// AllowPrivate lets requests reach private and local addresses (your own network).
	AllowPrivate bool
	// Insecure accepts invalid TLS certificates.
	Insecure bool
	// CacheDir caches responses on disk, for MaxAge.
	CacheDir string
	MaxAge   time.Duration
	// Transport replaces the network transport. Whoever sets it owns the guards: the
	// refusal of private addresses, and TLS settings, are part of the default transport and
	// are not applied to this one. It is meant for a program that makes many scans and wants
	// one connection pool, a shared rate limit and a robots.txt cache (owfscan's crawler).
	Transport http.RoundTripper

	// DNS looks up DNS records of the site.
	DNS bool
	// NoFavicon skips the favicon.
	NoFavicon bool
	// KeepHTML keeps the page body in what Observe returns.
	KeepHTML bool

	// Depth follows links this many levels to pages likely to list contacts and
	// profiles; 0 reads only the page given. MaxPages bounds the pages in total, Delay
	// is the pause before each further page, MaxDelay caps a robots.txt Crawl-delay.
	Depth, MaxPages int
	Delay, MaxDelay time.Duration
	// IgnoreRobots fetches pages that robots.txt asks crawlers to avoid.
	IgnoreRobots bool

	// Friends looks for friend domains; Related for domains that may share the owner,
	// also trying the name under RelatedTLDs (needs DNS). Both contact other sites,
	// at most FriendsMax and RelatedMax of them.
	Friends, Related       bool
	FriendsMax, RelatedMax int
	RelatedTLDs            []string

	// Active sends the probes a reviewer approved, at most ActiveMax requests, keeping
	// ActiveMaxBody bytes of each answer.
	Active        bool
	ActiveMax     int
	ActiveMaxBody int

	// Checks adds the header and cookie review of the first page and, with DNS, the mail and
	// name server records of the domain (no HTTP request is added).
	Checks bool

	// FromSitemap takes part of the crawled pages from the sitemap, spread over the sections of
	// the site (up to three requests for sitemap files). Needs Depth above 0.
	FromSitemap bool
	// Languages also reads the first page's other language versions (hreflang, same site), at most
	// LanguagesMax of them (0: 10); they count in MaxPages. Needs Depth above 0.
	Languages    bool
	LanguagesMax int

	// SiteFiles also reads the sitemap, ads.txt, llms.txt, humans.txt and the first feed (up to
	// five requests, robots.txt honoured); the result's Checks.Files and Freshness have them.
	SiteFiles bool
	// Delivery looks at http://, the other form of the host name and compression (up to three
	// requests); the result's Checks.Delivery has it.
	Delivery bool
	// JARM adds the JARM fingerprint of the host's TLS stack: ten TLS handshakes that are not
	// completed, no HTTP. Opt-in.
	JARM bool
	// Legal reads VAT numbers and the links to privacy, cookie, terms and imprint pages. Opt-in:
	// a VAT number can identify a person.
	Legal bool
	// ASN adds the network (AS number, organization, country) of each address of the host. Nil: not asked.
	ASN *ASNDatabase

	// Lifecycle adds the support status of the release line of every detected technology that
	// has a version and that the file knows. Nothing is fetched. Nil: not asked.
	Lifecycle *Lifecycle

	// Vulns lists, for every detected technology that has a version and that the file knows, the
	// advisories that name the version as affected. Nothing is fetched or tested. It is not a
	// verdict on the site (see the notice in the result). Nil: not asked.
	Vulns *Vulns

	// Extract are CSS selectors whose values are read from every page: "h1", "h2::text",
	// "a.cta::attr(href)" (the suffixes of the registry's dom rules; nothing is executed). At
	// most ten. The values are text from the site: untrusted. See ValidateSelectors.
	Extract []string

	// ThirdPartyLists mark the third-party domains with the caller's lists. Nil: the third
	// parties are listed without marks.
	ThirdPartyLists *ThirdPartyLists

	// Browser also opens the first page in headless Chrome (runs the page's JavaScript).
	Browser            bool
	BrowserPath        string
	BrowserTimeout     time.Duration
	BrowserSettle      time.Duration
	BrowserMaxRequests int
	// BrowserPages is how many pages of a crawl (Depth) are opened in the browser, the first one
	// included (0 or 1: only the first; at most 5). Each costs a browser run.
	BrowserPages int
	// ScreenshotFile, with Browser, is a file the first page's screenshot is written to (PNG).
	ScreenshotFile string

	// MinHealth keeps only rules at least this healthy: broken (all), degraded, unknown, ok.
	MinHealth string
	// MaxEvidence is how many matching rules are listed for a technology.
	MaxEvidence int
	// DropHeaders lists response headers left out of the result (names, or prefixes
	// ending in "*"). The rules still see them.
	DropHeaders []string
	// Version names the scanner in the result.
	Version string
	// Now is the clock (tests).
	Now func() time.Time
}

func (o Options) internal(reg *Registry) scanner.Options {
	io := scanner.Options{
		Registry:  reg.r,
		Fetch:     o.fetchOptions(),
		NoFavicon: o.NoFavicon,
		Depth:     o.Depth, MaxPages: o.MaxPages, Delay: o.Delay, MaxDelay: o.MaxDelay, IgnoreRobots: o.IgnoreRobots,
		Friends: o.Friends, FriendsMax: o.FriendsMax,
		Related: o.Related, RelatedMax: o.RelatedMax, RelatedTLDs: o.RelatedTLDs,
		Active: o.Active, ActiveMax: o.ActiveMax, ActiveMaxBody: o.ActiveMaxBody, Checks: o.Checks,
		Browser: o.Browser, BrowserPath: o.BrowserPath, BrowserTimeout: o.BrowserTimeout,
		BrowserSettle: o.BrowserSettle, BrowserMaxRequests: o.BrowserMaxRequests, BrowserPages: o.BrowserPages, ScreenshotFile: o.ScreenshotFile,
		MinHealth: o.MinHealth, MaxEvidence: o.MaxEvidence, DropHeaders: o.DropHeaders,
		Version: o.Version, Now: o.Now,
	}
	io.SiteFiles, io.Delivery, io.Legal, io.JARM = o.SiteFiles, o.Delivery, o.Legal, o.JARM
	io.FromSitemap, io.Languages, io.LanguagesMax = o.FromSitemap, o.Languages, o.LanguagesMax
	if o.ASN != nil {
		io.ASN = o.ASN.d
	}
	if o.Lifecycle != nil {
		io.Lifecycle = o.Lifecycle.d
	}
	if o.Vulns != nil {
		io.Vulns = o.Vulns.d
	}
	if o.ThirdPartyLists != nil {
		io.ThirdPartyLists = o.ThirdPartyLists.l
	}
	if o.DNS {
		io.Resolver = observe.SystemResolver{}
		io.Zone = dnsx.Client{}
	}
	return io
}

// ValidateSelectors checks the selectors of Options.Extract without scanning, so that a
// program making many scans can refuse a bad one once.
func ValidateSelectors(specs []string) error {
	_, err := web.ParseSelectors(specs)
	return err
}

// Scan scans target (a URL or a host name) with the rules of reg. A selector in opt.Extract
// that does not parse is an error before any request is made.
func Scan(ctx context.Context, reg *Registry, opt Options, target string) (*scan.Result, error) {
	if reg == nil {
		return scanner.Scan(ctx, scanner.Options{}, target) // reports "no registry"
	}
	sels, err := web.ParseSelectors(opt.Extract)
	if err != nil {
		return nil, fmt.Errorf("client: %w", err)
	}
	io := opt.internal(reg)
	io.Extract = sels
	return scanner.Scan(ctx, io, target)
}

// Validate checks a result against the public JSON Schema of scan results.
func Validate(r *scan.Result) error { return scanner.Validate(r) }

func (o Options) fetchOptions() fetch.Options {
	return fetch.Options{
		Timeout: o.Timeout, MaxBody: o.MaxBody, MaxRedirects: o.MaxRedirects, UserAgent: o.UserAgent,
		AllowPrivate: o.AllowPrivate, Insecure: o.Insecure, CacheDir: o.CacheDir, MaxAge: o.MaxAge,
		Transport: o.Transport,
	}
}
