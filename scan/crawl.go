// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scan

// CrawlReport says what a crawl (--depth above 0) read and what it left unread, and what the pages
// read showed as a whole. It is a fact sheet about the pages the scanner fetched, not a verdict on
// the site: a crawl reads a few pages, and "none of the pages read" is not "none on the site".
type CrawlReport struct {
	Depth    int `json:"depth"`
	MaxPages int `json:"max_pages"`
	// Read is the pages fetched, the first included. Known is the distinct addresses of the site
	// seen in the links of those pages and in the sitemap; NotRead is Known minus Read.
	Read    int `json:"read"`
	Known   int `json:"known"`
	NotRead int `json:"not_read"`
	// Stopped says why the crawl ended before running out of pages: page_limit, blocked (the
	// site answered 403 or 429 several times in a row) or empty when it ran out of links.
	Stopped string `json:"stopped,omitempty"`
	// Throttled is how many times the crawl slowed down because the site answered 429 or 503.
	Throttled int `json:"throttled,omitempty"`
	// Sitemap is present only with --from-sitemap.
	Sitemap *SitemapSample `json:"sitemap,omitempty"`
	// Sections count, by first part of the path, the pages read and the addresses known.
	Sections []CrawlSection `json:"sections"`
	// Problems are pages that answered an error, and redirect chains of several hops.
	Problems []CrawlProblem `json:"problems,omitempty"`
	// Review sums up the HTML pages read that answered 2xx; nil when there were none.
	Review *SiteReview `json:"review,omitempty"`
	// Languages are the other language versions of the first page that were read (--languages).
	Languages []LanguageVersion `json:"languages,omitempty"`
}

// SitemapSample says how the pages were chosen from the sitemap.
type SitemapSample struct {
	// URLs is how many addresses of this site the sitemap lists (at most what was read of it).
	URLs int `json:"urls"`
	// Fetches is the requests made to sitemap files; Sampled the addresses chosen from them.
	Fetches int `json:"fetches"`
	Sampled int `json:"sampled"`
	// Note says when the sitemap could not be used.
	Note string `json:"note,omitempty"`
}

// CrawlSection is one part of the site, named by the first segment of the path ("/" for the root).
type CrawlSection struct {
	Name  string `json:"name"`
	Read  int    `json:"read"`
	Known int    `json:"known"`
}

// CrawlProblem is a page worth a look among those read.
type CrawlProblem struct {
	URL  string `json:"url"`
	Kind string `json:"kind"` // error, redirect_chain
	// Status is the final status; Hops the redirects followed.
	Status int `json:"status"`
	Hops   int `json:"hops,omitempty"`
	// From is a page that links to it.
	From string `json:"from,omitempty"`
	// Final is where a redirect chain ended.
	Final string `json:"final,omitempty"`
}

// SiteReview counts, over the HTML pages read that answered 2xx, what each one declares and
// contains. A count says how many of the Pages have the feature.
type SiteReview struct {
	Pages                int `json:"pages"`
	NoTitle              int `json:"no_title"`
	DuplicateTitle       int `json:"duplicate_title"`
	NoDescription        int `json:"no_description"`
	DuplicateDescription int `json:"duplicate_description"`
	NoH1                 int `json:"no_h1"`
	MultipleH1           int `json:"multiple_h1"`
	Noindex              int `json:"noindex"`
	// CanonicalElsewhere counts pages whose canonical link points to another address than the page's.
	CanonicalElsewhere int `json:"canonical_elsewhere"`
	ImagesWithoutAlt   int `json:"images_without_alt"`
	MixedContent       int `json:"mixed_content"`
	BlankNoOpener      int `json:"blank_without_noopener"`
	PasswordForms      int `json:"password_forms"`
	// Headers counts, for each security header, the pages that have it. A figure below Pages means
	// the header is set on some pages and not on others.
	Headers []HeaderCoverage `json:"headers"`
}

// HeaderCoverage is the pages that have one header.
type HeaderCoverage struct {
	Name  string `json:"name"`
	Pages int    `json:"pages"`
}

// LanguageVersion is another language version of the site, found through hreflang.
type LanguageVersion struct {
	Lang   string `json:"lang"`
	URL    string `json:"url"`
	Status int    `json:"status"`
	// Technologies are the names detected on it; OnlyHere those the first page does not show,
	// Missing those the first page shows and this one does not.
	Technologies []string `json:"technologies"`
	OnlyHere     []string `json:"only_here,omitempty"`
	Missing      []string `json:"missing,omitempty"`
	// Identifiers differ is true when its analytics identifiers are not those of the first page.
	IdentifiersDiffer bool `json:"identifiers_differ,omitempty"`
}
