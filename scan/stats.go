// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scan

import "time"

// StatsSchemaVersion is the version of the statistics format (a draft, like the others).
const StatsSchemaVersion = "0.1.0"

// Stats are aggregates over many scans of home pages (owfscan stats). Every share has
// the number of sites reached as its denominator, and "reached" means the home page
// answered 2xx: a figure says "detected on the home page", never "used by the site".
// No address, handle or contact detail of a site is in it.
type Stats struct {
	SchemaVersion string    `json:"schema_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	Scanner       string    `json:"scanner,omitempty"`
	// List is where the sites came from (a file name; for Tranco its list id belongs in the note).
	List     string      `json:"list,omitempty"`
	Registry StatsSource `json:"registry"`
	Filters  StatsFilter `json:"filters"`
	Sites    StatsSites  `json:"sites"`
	// Technologies are web technologies: something the page or its headers show.
	Technologies []StatTech `json:"technologies"`
	// DomainSignals are technologies seen only in DNS records (a domain verification for
	// a vendor, a mail provider): true of the domain, not part of the web stack.
	DomainSignals []StatTech `json:"domain_signals"`
	// Families group the technologies by kind (CMS, web server, CDN...); each technology is
	// in one family. Sites counts the sites with at least one technology of the family.
	Families   []StatFamily  `json:"families"`
	Categories []StatCount   `json:"categories"`
	Headers    []StatCount   `json:"headers"`
	TLS        StatsTLS      `json:"tls"`
	Social     []StatCount   `json:"social"`
	Pairs      []StatPair    `json:"pairs"`
	Coverage   StatsCoverage `json:"coverage"`
	Other      StatsOther    `json:"other"`
	// Checks is present only when the scans were made with --checks.
	Checks *StatsChecks `json:"checks,omitempty"`
	// Lifecycle is present only when a lifecycle file was given (owfscan stats --lifecycle) or the
	// scans carry one.
	Lifecycle *StatsLifecycle `json:"lifecycle,omitempty"`
	// Advisories is present when the scans were made with --vulns and at least one reached site
	// has a technology the file covers.
	Advisories *StatsAdvisories `json:"advisories,omitempty"`
	// ThirdParties is present when at least one reached site has a resource from another domain.
	ThirdParties *StatsThirdParties `json:"third_parties,omitempty"`
	// Pages is present when at least one reached site has an HTML home page.
	Pages *StatsPages `json:"pages,omitempty"`
	// Delivery is present only when the scans were made with --site-files or --delivery.
	Delivery *StatsDelivery `json:"delivery,omitempty"`
	// Hosting is present only when the scans were made with --asn.
	Hosting *StatsHosting `json:"hosting,omitempty"`
	Notes   []string      `json:"notes"`
}

// StatsSource says which registry the rules came from.
type StatsSource struct {
	ContentSHA256 string   `json:"content_sha256,omitempty"`
	Sources       []string `json:"sources,omitempty"`
	Notice        string   `json:"notice,omitempty"`
}

// StatsFilter lists what was left out of the figures, so they can be read correctly.
type StatsFilter struct {
	MinConfidence float64  `json:"min_confidence"`
	MinSites      int      `json:"min_sites"`
	ExcludedTech  []string `json:"excluded_technologies,omitempty"`
	// ExcludedGeneric is true when technologies the registry marks as generic were left out.
	ExcludedGeneric bool `json:"excluded_generic,omitempty"`
}

// StatsSites counts the list and what became of it.
type StatsSites struct {
	Listed  int         `json:"listed"`
	Scanned int         `json:"scanned"`
	Reached int         `json:"reached"` // the denominator of every share
	Failed  int         `json:"failed"`
	Pending int         `json:"pending"`
	Status  []StatCount `json:"http_status"`
	Errors  []StatCount `json:"failures"`
}

// StatCount is a number of sites and its share of the sites reached.
type StatCount struct {
	Name  string  `json:"name"`
	Sites int     `json:"sites"`
	Share float64 `json:"share"`
}

// StatTech is a technology with how many sites show it.
type StatTech struct {
	Name       string      `json:"name"`
	Categories []string    `json:"categories,omitempty"`
	Sites      int         `json:"sites"`
	Share      float64     `json:"share"`
	Versions   []StatCount `json:"versions,omitempty"`
}

// StatFamily is a family of technologies, with the ones named (seen on enough sites).
type StatFamily struct {
	Name         string     `json:"name"`
	Sites        int        `json:"sites"`
	Share        float64    `json:"share"`
	Technologies []StatTech `json:"technologies"`
}

// StatPair is two technologies seen together.
type StatPair struct {
	A     string  `json:"a"`
	B     string  `json:"b"`
	Sites int     `json:"sites"`
	Share float64 `json:"share"`
}

// StatsTLS summarises certificates.
type StatsTLS struct {
	WithCertificate int         `json:"with_certificate"`
	DaysLeft        []StatCount `json:"days_left"`
	Issuers         []StatCount `json:"issuers"`
}

// StatsCoverage is how much of the registry could be applied.
type StatsCoverage struct {
	MeanPercent   float64 `json:"mean_percent"`
	MedianTechs   int     `json:"median_technologies_per_site"`
	MeanTechs     float64 `json:"mean_technologies_per_site"`
	SitesWithNone int     `json:"sites_without_technology"`
}

// StatsOther counts what was too rare to list one by one (fewer than filters.min_sites).
type StatsOther struct {
	TechnologiesHidden int `json:"technologies_hidden"`
}

// StatsChecks aggregates the checks of the scans (owfscan scan --checks). It has its own
// denominators, stated in each field, because not every site has every check: the mail
// review needs DNS and a domain with no mail exchanger is left out of the mail shares.
type StatsChecks struct {
	// Sites is how many reached sites have a header review: the denominator of Headers,
	// Connection, Cookies and Policies.
	Sites   int                `json:"sites"`
	Headers []StatHeaderStatus `json:"headers"`
	// Connection counts sites by protocol and TLS version (a site can be in several lines).
	Connection []StatCount  `json:"connection"`
	Cookies    StatsCookies `json:"cookies"`
	// Policies counts robots.txt, security.txt and AI crawler bans (see AIBots).
	Policies []StatCount `json:"policies"`
	// AIBots counts, per crawler, the sites whose robots.txt has a group for it that bans it from
	// the whole site. A blanket ban under "*" is not counted here: it says nothing about that crawler.
	AIBots []StatCount `json:"ai_bots"`
	// MailReviewed is how many reached sites have a mail review; MailSites how many of them have
	// a mail exchanger: the denominator of SPF, DMARC, Mail and the provider lists below,
	// except DNSProviders, which is of MailReviewed.
	MailReviewed int `json:"mail_reviewed"`
	MailSites    int `json:"mail_sites"`
	// SPF counts sites by the closing qualifier of their record (or "no record", "no all").
	SPF []StatCount `json:"spf"`
	// DMARC counts sites by policy (or "no record").
	DMARC []StatCount `json:"dmarc"`
	// Mail counts DKIM (a common selector found), MTA-STS, TLS-RPT, BIMI and SPF trees over ten lookups.
	Mail             []StatCount `json:"mail"`
	MailProviders    []StatCount `json:"mail_providers"`
	SendingProviders []StatCount `json:"sending_providers"`
	DNSProviders     []StatCount `json:"dns_providers"`
}

// StatHeaderStatus counts the sites by the status of one header.
type StatHeaderStatus struct {
	Name    string `json:"name"`
	OK      int    `json:"ok"`
	Weak    int    `json:"weak"`
	Missing int    `json:"missing"`
	Info    int    `json:"info"`
}

// StatsCookies counts sites, not cookies.
type StatsCookies struct {
	Sites      int `json:"sites"`       // sites that set at least one cookie on the first response
	NoSecure   int `json:"no_secure"`   // ... at least one without Secure (over https)
	NoHTTPOnly int `json:"no_httponly"` // ... at least one without HttpOnly
	NoSameSite int `json:"no_samesite"` // ... at least one without SameSite
}

// StatsLifecycle says how many sites run a release line that its maintainers no longer fully
// support. It is the maintainers' calendar applied to the versions the home pages show, judged at
// the time of each scan: not a measure of how safe a site is (a distribution may keep fixing a
// line, and a site may hide or fake its version).
type StatsLifecycle struct {
	Source          string `json:"source"`
	Revision        string `json:"revision"`
	License         string `json:"license"`
	Redistributable string `json:"redistributable"`
	Notice          string `json:"notice,omitempty"`
	// Sites are the reached sites with at least one technology whose detected version is in a
	// release line of the file: the denominator of Statuses and Lines.
	Sites int `json:"sites"`
	// Statuses counts those sites by the worst status among their technologies: eol,
	// security_only, supported.
	Statuses []StatCount `json:"statuses"`
	// Technologies counts, per technology, the sites by status of the version found. Shares
	// are of the sites with that technology and a known line.
	Technologies []StatLifecycleTech `json:"technologies"`
	// Lines are the release lines found past end of life or in security-only support
	// ("PHP 7.4 (eol)"), on at least min_sites sites.
	Lines []StatCount `json:"lines"`
}

// StatLifecycleTech is the status of the versions found of one technology.
type StatLifecycleTech struct {
	Name         string  `json:"name"`
	Sites        int     `json:"sites"`
	EOL          int     `json:"eol"`
	SecurityOnly int     `json:"security_only"`
	Supported    int     `json:"supported"`
	ShareEOL     float64 `json:"share_eol"`
	// Compared is how many of the sites had a version that could be compared with the newest
	// release of its line; Behind how many of those run an older release (a patch release behind).
	Compared int `json:"compared"`
	Behind   int `json:"behind_latest"`
}

// StatsAdvisories counts the sites whose detected versions are named as affected by published
// advisories, from the stored results (the lookup was done at scan time, in the user's feeds).
// An advisory that lists a version is not a verdict on a site: the version can be wrong, fixes
// can be backported, and a configuration can make an advisory not apply. A CVE or a technology
// is named only when at least min_sites sites have it.
type StatsAdvisories struct {
	Sources []AdvisorySource `json:"sources"`
	Notice  string           `json:"notice,omitempty"`
	// Sites are the reached sites with at least one technology (with a version) the file covers:
	// the denominator of the shares.
	Sites int `json:"sites"`
	// WithListed counts those sites with at least one listed advisory; WithKEV those with one
	// that CISA KEV lists.
	WithListed  int     `json:"with_listed"`
	WithKEV     int     `json:"with_kev"`
	ShareListed float64 `json:"share_listed"`
	ShareKEV    float64 `json:"share_kev"`
	// Technologies counts, per technology, the covered sites and those with a listed advisory.
	Technologies []StatAdvisoryTech `json:"technologies"`
	// CVEs and KnownExploited count sites per advisory (the second only for CVEs in KEV).
	CVEs           []StatCount `json:"cves"`
	KnownExploited []StatCount `json:"known_exploited"`
}

// StatAdvisoryTech is the advisories found for the versions of one technology.
type StatAdvisoryTech struct {
	Name       string `json:"name"`
	Sites      int    `json:"sites"`
	WithListed int    `json:"with_listed"`
	WithKEV    int    `json:"with_kev"`
}

// StatsThirdParties aggregates the resources the home pages load from other domains. Shares are
// of the sites reached. A domain is named only when at least min_sites sites load from it. It is
// read from the HTML, so what scripts load later is not counted.
type StatsThirdParties struct {
	Sites            int `json:"sites"`
	WithThirdParties int `json:"with_third_parties"`
	// WithActive is the sites with a script or a frame from another domain.
	WithActive    int     `json:"with_active"`
	MedianDomains int     `json:"median_domains"`
	MeanDomains   float64 `json:"mean_domains"`
	// Domains and ActiveDomains count sites per third-party domain (the second only for scripts and frames).
	Domains       []StatCount `json:"domains"`
	ActiveDomains []StatCount `json:"active_domains"`
	// Technologies counts sites where a third-party domain is attributed to the technology.
	Technologies []StatCount `json:"technologies"`
	// Listed counts sites with at least one third-party domain on a list of the category;
	// present only when lists were used in the scans. The lists are the user's.
	Listed []StatCount `json:"listed,omitempty"`
}

// StatsPages counts what the home pages declare and how they are built. Every share is of Sites,
// the reached sites whose home page was HTML. They are facts about one page ("has a canonical
// link"), not marks of quality, and no text or identifier of a site is in them: languages and
// JSON-LD types are named only when enough sites have them, and identifiers only by kind.
type StatsPages struct {
	Sites int `json:"sites"`
	// Declares counts what the page says about itself: lang, canonical, description, Open Graph,
	// JSON-LD, hreflang alternates, a feed link, noindex, viewport, manifest, more than one h1.
	Declares []StatCount `json:"declares"`
	// Hygiene counts how the page is built: images without alt, mixed content, links that open a
	// window without noopener, scripts that block the parser, forms (with a password field, to
	// another domain, with an upload) and the Subresource Integrity of third-party scripts.
	Hygiene []StatCount `json:"hygiene"`
	// Languages are the primary language codes of the lang attribute.
	Languages []StatCount `json:"languages"`
	// JSONLDTypes are the types found in JSON-LD blocks.
	JSONLDTypes []StatCount `json:"jsonld_types"`
	// Identifiers counts sites by kind of analytics, advertising or tag identifier (never the value).
	Identifiers []StatCount `json:"identifiers"`
	// Freshness counts the copyright year in the footer against the year of the scan, and the
	// newest feed entry; each is a weak sign.
	Freshness []StatCount `json:"freshness"`
	// Weight is the size and speed of the home pages; nil when no page had them.
	Weight *StatsWeight `json:"weight,omitempty"`
}

// StatsWeight gives the median and the 90th percentile of what a home page costs: the size of its
// HTML, the time the first response took, and how many scripts, style sheets, images and frames the
// HTML asks for. It is the page the scanner got (no JavaScript run, nothing loaded), from one
// machine and one moment: a figure to compare lists with each other, not a measure of any site.
type StatsWeight struct {
	// Sites is the denominator of the byte and resource figures; TimedSites that of the times
	// (a response read from the cache has no time).
	Sites       int        `json:"sites"`
	TimedSites  int        `json:"timed_sites"`
	HTMLBytes   StatSpread `json:"html_bytes"`
	ResponseMS  StatSpread `json:"response_ms"`
	Resources   StatSpread `json:"resources"`
	Scripts     StatSpread `json:"scripts"`
	ThirdScript StatSpread `json:"third_party_scripts"`
}

// StatSpread is the median and the 90th percentile of a number over sites.
type StatSpread struct {
	Median int `json:"median"`
	P90    int `json:"p90"`
}

// StatsDelivery counts what --site-files and --delivery found. FilesSites and DeliverySites are the
// denominators of Files and Delivery: the reached sites that were asked.
type StatsDelivery struct {
	FilesSites    int         `json:"files_sites"`
	Files         []StatCount `json:"files"`
	DeliverySites int         `json:"delivery_sites"`
	Delivery      []StatCount `json:"delivery"`
}

// StatsHosting counts the networks and countries of the addresses of the hosts, from the
// database the scans were given. Sites is the number of reached sites with an address in it: the
// denominator of both lists, a site counted once per network and once per country.
type StatsHosting struct {
	Sites     int         `json:"sites"`
	Networks  []StatCount `json:"networks"`
	Countries []StatCount `json:"countries"`
}
