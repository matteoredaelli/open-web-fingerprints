// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scan

// Hygiene counts what one page's HTML says about how it is built. These are facts to read, not
// a score and not a verdict: a page with images without alt text is not "bad", it is a page
// with that many images without alt text. Nothing is fetched to make them.
type Hygiene struct {
	Images  ImageHygiene  `json:"images"`
	Scripts ScriptHygiene `json:"scripts"`
	// BlankNoOpener counts links that open a new window (target=_blank) with neither rel=noopener
	// nor rel=noreferrer. Browsers have treated target=_blank as noopener for years, so this
	// matters little today; it is counted because it is still common.
	BlankNoOpener int `json:"blank_without_noopener"`
	// MixedContent counts resources (scripts, images, styles, frames, media) addressed with
	// http:// on a page served over https; zero for a page served over http.
	MixedContent int  `json:"mixed_content"`
	Viewport     bool `json:"viewport"` // a <meta name="viewport"> is present
	Manifest     bool `json:"manifest"` // a web app manifest is linked
	// Icons counts the icon links (rel icon, shortcut icon, apple-touch-icon, mask-icon).
	Icons int        `json:"icons"`
	Forms []FormFact `json:"forms,omitempty"`
}

// ImageHygiene counts the <img> elements of a page.
type ImageHygiene struct {
	Total int `json:"total"`
	// NoAlt counts images with no alt attribute at all (alt="" is a deliberate choice for a
	// decorative image and is not counted).
	NoAlt int `json:"no_alt"`
	// Lazy counts loading="lazy"; Modern counts sources in WebP or AVIF (by file extension or
	// declared type, srcset and <picture> sources included).
	Lazy   int `json:"lazy"`
	Modern int `json:"modern_format"`
}

// ScriptHygiene counts the <script> elements that load a file.
type ScriptHygiene struct {
	Total      int `json:"total"`
	ThirdParty int `json:"third_party"`
	// ThirdPartySRI counts third-party scripts with an integrity attribute (Subresource
	// Integrity); the same for stylesheets is not counted.
	ThirdPartySRI int `json:"third_party_sri"`
	Async         int `json:"async"`
	Defer         int `json:"defer"`
	// Blocking counts scripts in the head that stop the parser: no async, no defer, not a module.
	Blocking int `json:"blocking"`
	Inline   int `json:"inline"`
}

// FormFact describes one form without keeping any value. The destination is a domain, never a
// full address.
type FormFact struct {
	Method string `json:"method"`           // get or post
	Domain string `json:"domain,omitempty"` // registrable domain it submits to; empty: the page itself
	// External is true when it submits to another registrable domain than the page's.
	External bool `json:"external"`
	Password bool `json:"password"` // has a password field
	Upload   bool `json:"upload"`   // has a file field
	Fields   int  `json:"fields"`   // input, select and textarea elements that are not hidden or buttons
}

// Identifier is an account or container identifier a page carries for an analytics, advertising
// or tag service. Two sites with the same identifier are usually run by the same party, which is
// why the related-domain search compares them. It is the page's own text, restricted to the
// shape of the identifier.
type Identifier struct {
	// Kind is google_analytics, google_tag_manager, google_ads, google_adsense, facebook_pixel,
	// hotjar, microsoft_clarity or matomo.
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Page  string `json:"page,omitempty"` // the first page it was seen on
}

// Freshness gathers signs of how recently the site was maintained. Each one is weak on its own:
// a footer can say 2019 on a live site, and Last-Modified is often the time of the response.
type Freshness struct {
	// CopyrightYear is the latest year written next to a © sign or the word copyright on the first
	// page (a range such as 2012-2024 gives its end).
	CopyrightYear int `json:"copyright_year,omitempty"`
	// LastModified is the Last-Modified header of the first page, as an RFC 3339 time.
	LastModified string `json:"last_modified,omitempty"`
	// FeedLatest is the newest entry date of the first feed the page links to (--site-files).
	FeedLatest string `json:"feed_latest,omitempty"`
	// SitemapLastmod is the newest lastmod of the sitemap (--site-files).
	SitemapLastmod string `json:"sitemap_lastmod,omitempty"`
}

// Legal holds what the pages say about the company behind them. It is read only when asked
// (--legal): a VAT number of a sole trader is personal data in some places. Nothing is looked up.
type Legal struct {
	// VAT lists numbers written next to a label such as VAT, P.IVA, USt-IdNr or TVA, as written
	// without spaces. The format is not checked against a register.
	VAT []string `json:"vat,omitempty"`
	// Pages are the links the home page has to a privacy policy, a cookie policy, terms or an
	// imprint, recognised by words in the address or the link text.
	Pages []LegalPage `json:"pages,omitempty"`
}

// LegalPage is one such link.
type LegalPage struct {
	Kind string `json:"kind"` // privacy, cookies, terms, imprint
	URL  string `json:"url"`
}

// HostASN is the network that announces an address of the host, from a database file the user
// gave (--asn). The scanner does not ship one.
type HostASN struct {
	IP      string `json:"ip"`
	ASN     int    `json:"asn"`
	Org     string `json:"org,omitempty"`
	Country string `json:"country,omitempty"` // ISO 3166-1 alpha-2, as the database has it
}

// SiteFiles are the files a site publishes at fixed paths, read with --site-files. Each costs
// one request (the sitemap and a feed one each as well); robots.txt is honoured.
type SiteFiles struct {
	Sitemap *SitemapCheck `json:"sitemap,omitempty"`
	AdsTxt  *FileCheck    `json:"ads_txt,omitempty"`
	LLMsTxt *FileCheck    `json:"llms_txt,omitempty"`
	Humans  *FileCheck    `json:"humans_txt,omitempty"`
	// Feed is the first feed the home page links to.
	Feed *FeedCheck `json:"feed,omitempty"`
}

// SitemapCheck summarises the first sitemap: the one robots.txt names, or /sitemap.xml.
type SitemapCheck struct {
	Present bool   `json:"present"`
	URL     string `json:"url,omitempty"`
	// Index is true for a sitemap index; then Sitemaps counts the sitemaps it lists and URLs is zero
	// (the listed files are not read).
	Index    bool `json:"index"`
	Sitemaps int  `json:"sitemaps"`
	URLs     int  `json:"urls"`
	// Truncated is true when the file was larger than what is read; the counts are then lower bounds.
	Truncated bool `json:"truncated,omitempty"`
	// LastmodMin and LastmodMax bound the lastmod dates (YYYY-MM-DD) of the URLs.
	LastmodMin string `json:"lastmod_min,omitempty"`
	LastmodMax string `json:"lastmod_max,omitempty"`
	// Languages are the hreflang values of xhtml:link alternates in it.
	Languages []string `json:"languages,omitempty"`
	Note      string   `json:"note,omitempty"`
}

// FileCheck summarises a small text file at a fixed path.
type FileCheck struct {
	Present bool   `json:"present"`
	URL     string `json:"url,omitempty"`
	Bytes   int    `json:"bytes,omitempty"`
	// Entries is the file's useful lines: ads.txt seller records, links of llms.txt. Sellers is the
	// number of distinct ad systems in ads.txt.
	Entries int    `json:"entries,omitempty"`
	Sellers int    `json:"sellers,omitempty"`
	Note    string `json:"note,omitempty"`
}

// FeedCheck summarises a feed.
type FeedCheck struct {
	URL     string `json:"url"`
	Format  string `json:"format,omitempty"` // rss, atom
	Items   int    `json:"items"`
	Latest  string `json:"latest,omitempty"` // YYYY-MM-DD
	Oldest  string `json:"oldest,omitempty"`
	Present bool   `json:"present"`
	// Truncated is true when the feed was larger than what is read: Items is then a lower bound
	// and Oldest only the oldest entry among those read.
	Truncated bool `json:"truncated,omitempty"`
}

// Delivery is how the site answers on the ways in to it. It costs up to three requests to the
// site's home (--delivery) and a DNS lookup.
type Delivery struct {
	// HTTP is what http:// of the host leads to.
	HTTP *SchemeCheck `json:"http,omitempty"`
	// Alternate is the other form of the host name: www.example.com for example.com and the
	// reverse. Absent for a host that is neither (blog.example.com) or an address.
	Alternate *HostCheck `json:"alternate,omitempty"`
	// Compression is the coding of the first response ("gzip", "br", ...). Better is the coding
	// the server picked when offered br and zstd; empty when it picked none or the request failed.
	Compression string `json:"compression,omitempty"`
	Better      string `json:"better_compression,omitempty"`
	// IPv4 and IPv6 say whether the host has an A and an AAAA record (from the lookup the scan made).
	IPv4 bool `json:"ipv4"`
	IPv6 bool `json:"ipv6"`
	// Cache says which validators and lifetimes the first response sets.
	Cache CacheFacts `json:"cache"`
}

// SchemeCheck is the answer to http://host/.
type SchemeCheck struct {
	Status   int    `json:"status"`
	Final    string `json:"final,omitempty"`
	Hops     int    `json:"hops"`
	ToHTTPS  bool   `json:"to_https"`
	Redirect bool   `json:"redirect"` // the first answer is a redirect
	// Permanent is true when the first hop is 301 or 308.
	Permanent bool   `json:"permanent"`
	Error     string `json:"error,omitempty"`
}

// HostCheck is the answer for the other form of the host name.
type HostCheck struct {
	Host   string `json:"host"`
	Status int    `json:"status"`
	// Redirects is true when it ends on the host that was scanned (or its counterpart): the site
	// has one canonical form. Same is true when it answers 2xx by itself, so both names serve the page.
	Redirects bool   `json:"redirects"`
	Same      bool   `json:"serves_content"`
	Final     string `json:"final,omitempty"`
	Resolves  bool   `json:"resolves"`
	Error     string `json:"error,omitempty"`
}

// CacheFacts are the caching headers of a response.
type CacheFacts struct {
	CacheControl bool `json:"cache_control"`
	// MaxAge is the max-age or s-maxage in seconds when Cache-Control has one; nil otherwise.
	MaxAge       *int `json:"max_age,omitempty"`
	NoStore      bool `json:"no_store"`
	ETag         bool `json:"etag"`
	LastModified bool `json:"last_modified"`
	Expires      bool `json:"expires"`
}
