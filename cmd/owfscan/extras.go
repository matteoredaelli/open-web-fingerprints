// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
	"github.com/matteoredaelli/open-web-fingerprints/scan/client"
)

// extraFlags are the options that add requests or files to a scan: --site-files, --delivery,
// --legal and --asn. scan and batch share them.
type extraFlags struct {
	siteFiles, delivery, legal, jarm bool
	asnFile                          string
}

func (e *extraFlags) add(c *cobra.Command) {
	c.Flags().BoolVar(&e.siteFiles, "site-files", false, "also read the sitemap, ads.txt, llms.txt, humans.txt and the first feed (up to five more GETs per site; robots.txt honoured; only counts and dates are kept)")
	c.Flags().BoolVar(&e.delivery, "delivery", false, "also look at http://, the other form of the host name (www or not) and compression (up to three more GETs to the home page; robots.txt honoured)")
	c.Flags().BoolVar(&e.legal, "legal", false, "also read VAT numbers and the links to privacy, cookie, terms and imprint pages (a VAT number can identify a person: off by default)")
	c.Flags().BoolVar(&e.jarm, "jarm", false, "also take the JARM fingerprint of the server's TLS stack (ten TLS handshakes to the host that are never completed; no HTTP request; the address guard applies)")
	c.Flags().StringVar(&e.asnFile, "asn", "", "database file that maps addresses to networks, in the format of iptoasn.com's ip2asn-combined.tsv (plain or .gz; the project ships none; nothing is fetched)")
}

// applyTo sets the options and loads the database, if one was named.
func (e *extraFlags) applyTo(opt *client.Options) error {
	opt.SiteFiles, opt.Delivery, opt.Legal, opt.JARM = e.siteFiles, e.delivery, e.legal, e.jarm
	if e.asnFile != "" {
		db, err := client.LoadASN(e.asnFile)
		if err != nil {
			return err
		}
		opt.ASN = db
	}
	return nil
}

// printPageExtras shows what the first page's HTML gave without any extra request: how it is
// built, the identifiers it carries, signs of freshness, and, when asked for, legal data and
// networks. Values are the page's own text, restricted to their shape.
func printPageExtras(out io.Writer, r *scan.Result) {
	if len(r.Pages) > 0 {
		if h := r.Pages[0].Hygiene; h != nil {
			fmt.Fprintf(out, "\nPAGE (facts about the first page, not a score)\n")
			fmt.Fprintf(out, "  images %d (%d without alt, %d lazy, %d webp/avif); scripts %d (%d third-party, %d with integrity, %d block the parser)\n",
				h.Images.Total, h.Images.NoAlt, h.Images.Lazy, h.Images.Modern, h.Scripts.Total, h.Scripts.ThirdParty, h.Scripts.ThirdPartySRI, h.Scripts.Blocking)
			fmt.Fprintf(out, "  http resources on this page %d; target=_blank without noopener %d; viewport %t; manifest %t; icons %d\n",
				h.MixedContent, h.BlankNoOpener, h.Viewport, h.Manifest, h.Icons)
			for _, f := range h.Forms {
				to := "this site"
				if f.External {
					to = f.Domain
				}
				var what []string
				if f.Password {
					what = append(what, "password")
				}
				if f.Upload {
					what = append(what, "upload")
				}
				fmt.Fprintf(out, "  form %s to %s, %d fields %s\n", f.Method, to, f.Fields, strings.Join(what, ", "))
			}
		}
	}
	if len(r.Identifiers) > 0 {
		fmt.Fprintf(out, "\nIDENTIFIERS (accounts of analytics, advertising and tag services)\n")
		for _, id := range r.Identifiers {
			fmt.Fprintf(out, "  %-20s %s\n", id.Kind, id.Value)
		}
	}
	if f := r.Freshness; f != nil {
		var parts []string
		if f.CopyrightYear > 0 {
			parts = append(parts, fmt.Sprintf("copyright %d", f.CopyrightYear))
		}
		if f.LastModified != "" {
			parts = append(parts, "last-modified "+f.LastModified)
		}
		if f.FeedLatest != "" {
			parts = append(parts, "newest feed entry "+f.FeedLatest)
		}
		if f.SitemapLastmod != "" {
			parts = append(parts, "newest sitemap lastmod "+f.SitemapLastmod)
		}
		fmt.Fprintf(out, "\nFRESHNESS (each sign is weak on its own): %s\n", strings.Join(parts, "; "))
	}
	if l := r.Legal; l != nil {
		fmt.Fprintf(out, "\nLEGAL (read from the pages; not checked against any register)\n")
		if len(l.VAT) > 0 {
			fmt.Fprintf(out, "  VAT %s\n", strings.Join(l.VAT, ", "))
		}
		for _, p := range l.Pages {
			fmt.Fprintf(out, "  %-8s %s\n", p.Kind, p.URL)
		}
	}
	if r.Host != nil && len(r.Host.ASN) > 0 {
		fmt.Fprintf(out, "\nNETWORK\n")
		for _, a := range r.Host.ASN {
			fmt.Fprintf(out, "  %s  AS%d %s %s\n", a.IP, a.ASN, a.Org, a.Country)
		}
	}
}

// printSiteChecks shows the sitemap, text files and delivery checks.
func printSiteChecks(out io.Writer, c *scan.Checks) {
	if f := c.Files; f != nil {
		fmt.Fprintf(out, "\nSITE FILES\n")
		if s := f.Sitemap; s != nil {
			switch {
			case !s.Present:
				fmt.Fprintf(out, "  sitemap   not found at %s\n", s.URL)
			case s.Index:
				fmt.Fprintf(out, "  sitemap   index of %d sitemaps (%s)\n", s.Sitemaps, s.URL)
			default:
				fmt.Fprintf(out, "  sitemap   %d URLs, lastmod %s to %s, %d languages (%s)\n", s.URLs, s.LastmodMin, s.LastmodMax, len(s.Languages), s.URL)
			}
		}
		for _, x := range []struct {
			n string
			f *scan.FileCheck
		}{{"ads.txt", f.AdsTxt}, {"llms.txt", f.LLMsTxt}, {"humans.txt", f.Humans}} {
			if x.f == nil {
				continue
			}
			if x.f.Present {
				fmt.Fprintf(out, "  %-9s present, %d bytes, %d entries\n", x.n, x.f.Bytes, x.f.Entries)
			} else {
				fmt.Fprintf(out, "  %-9s not found\n", x.n)
			}
		}
		if fd := f.Feed; fd != nil && fd.Present {
			fmt.Fprintf(out, "  feed      %s, %d items, newest %s%s\n", fd.Format, fd.Items, fd.Latest, map[bool]string{true: " (larger than what is read: a lower bound)"}[fd.Truncated])
		}
	}
	if d := c.Delivery; d != nil {
		fmt.Fprintf(out, "\nDELIVERY\n")
		if h := d.HTTP; h != nil {
			switch {
			case h.Error != "":
				fmt.Fprintf(out, "  http://        does not answer: %s\n", h.Error)
			case h.ToHTTPS:
				fmt.Fprintf(out, "  http://        leads to https in %d hop(s)%s\n", h.Hops, map[bool]string{true: ", permanent"}[h.Permanent])
			default:
				fmt.Fprintf(out, "  http://        answers %d and does not lead to https\n", h.Status)
			}
		}
		if a := d.Alternate; a != nil {
			switch {
			case !a.Resolves:
				fmt.Fprintf(out, "  %-14s does not resolve\n", a.Host)
			case a.Error != "":
				fmt.Fprintf(out, "  %-14s error: %s\n", a.Host, a.Error)
			case a.Redirects:
				fmt.Fprintf(out, "  %-14s redirects to the scanned name\n", a.Host)
			case a.Same:
				fmt.Fprintf(out, "  %-14s serves the page too\n", a.Host)
			default:
				fmt.Fprintf(out, "  %-14s answers %d\n", a.Host, a.Status)
			}
		}
		comp := d.Compression
		if comp == "" {
			comp = "none"
		}
		if d.Better != "" {
			comp += ", " + d.Better + " offered"
		}
		fmt.Fprintf(out, "  compression    %s; IPv4 %t, IPv6 %t\n", comp, d.IPv4, d.IPv6)
		age := "none"
		if d.Cache.MaxAge != nil {
			age = fmt.Sprintf("max-age %ds", *d.Cache.MaxAge)
		} else if d.Cache.CacheControl {
			age = "cache-control without max-age"
		}
		fmt.Fprintf(out, "  caching        %s; etag %t, last-modified %t\n", age, d.Cache.ETag, d.Cache.LastModified)
	}
}

// printCrawl shows what a crawl read and left unread, and what the pages showed as a whole.
func printCrawl(out io.Writer, r *scan.Result) {
	c := r.Crawl
	if c == nil {
		return
	}
	fmt.Fprintf(out, "\nCRAWL: %d pages read of %d addresses known (%d not read), limit %d pages, depth %d\n", c.Read, c.Known, c.NotRead, c.MaxPages, c.Depth)
	switch c.Stopped {
	case "page_limit":
		fmt.Fprintln(out, "  stopped at the page limit")
	case "blocked":
		fmt.Fprintln(out, "  stopped: the site refused several requests in a row (403 or 429)")
	}
	if c.Throttled > 0 {
		fmt.Fprintf(out, "  slowed down %d time(s): the site answered 429 or 503\n", c.Throttled)
	}
	if s := c.Sitemap; s != nil {
		if s.Note != "" {
			fmt.Fprintf(out, "  sitemap: %s\n", s.Note)
		} else {
			fmt.Fprintf(out, "  sitemap: %d addresses of this site, %d chosen as a sample (%d requests)\n", s.URLs, s.Sampled, s.Fetches)
		}
	}
	for i, s := range c.Sections {
		if i == 12 {
			fmt.Fprintf(out, "  ... %d more sections\n", len(c.Sections)-12)
			break
		}
		fmt.Fprintf(out, "  %-24s %d read of %d known\n", s.Name, s.Read, s.Known)
	}
	for _, p := range c.Problems {
		extra := ""
		if p.From != "" {
			extra = ", linked from " + p.From
		}
		fmt.Fprintf(out, "  %s %d (%d redirects) %s%s\n", p.Kind, p.Status, p.Hops, p.URL, extra)
	}
	if v := c.Review; v != nil {
		fmt.Fprintf(out, "  of %d HTML pages: no title %d, duplicate title %d, no description %d, no h1 %d, several h1 %d, noindex %d, canonical elsewhere %d\n",
			v.Pages, v.NoTitle, v.DuplicateTitle, v.NoDescription, v.NoH1, v.MultipleH1, v.Noindex, v.CanonicalElsewhere)
		fmt.Fprintf(out, "  images without alt on %d, http resources on %d, target=_blank without noopener on %d, password form on %d\n",
			v.ImagesWithoutAlt, v.MixedContent, v.BlankNoOpener, v.PasswordForms)
		var h []string
		for _, x := range v.Headers {
			h = append(h, fmt.Sprintf("%s %d", x.Name, x.Pages))
		}
		fmt.Fprintf(out, "  pages with each security header: %s\n", strings.Join(h, ", "))
	}
	for _, l := range c.Languages {
		line := fmt.Sprintf("  language %s (%d) %s: %d technologies", l.Lang, l.Status, l.URL, len(l.Technologies))
		if len(l.OnlyHere) > 0 {
			line += "; only here: " + strings.Join(l.OnlyHere, ", ")
		}
		if len(l.Missing) > 0 {
			line += "; not here: " + strings.Join(l.Missing, ", ")
		}
		if l.IdentifiersDiffer {
			line += "; other analytics identifiers"
		}
		fmt.Fprintln(out, line)
	}
}
