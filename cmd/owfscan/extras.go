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
	siteFiles, delivery, legal bool
	asnFile                    string
}

func (e *extraFlags) add(c *cobra.Command) {
	c.Flags().BoolVar(&e.siteFiles, "site-files", false, "also read the sitemap, ads.txt, llms.txt, humans.txt and the first feed (up to five more GETs per site; robots.txt honoured; only counts and dates are kept)")
	c.Flags().BoolVar(&e.delivery, "delivery", false, "also look at http://, the other form of the host name (www or not) and compression (up to three more GETs to the home page; robots.txt honoured)")
	c.Flags().BoolVar(&e.legal, "legal", false, "also read VAT numbers and the links to privacy, cookie, terms and imprint pages (a VAT number can identify a person: off by default)")
	c.Flags().StringVar(&e.asnFile, "asn", "", "database file that maps addresses to networks, in the format of iptoasn.com's ip2asn-combined.tsv (plain or .gz; the project ships none; nothing is fetched)")
}

// applyTo sets the options and loads the database, if one was named.
func (e *extraFlags) applyTo(opt *client.Options) error {
	opt.SiteFiles, opt.Delivery, opt.Legal = e.siteFiles, e.delivery, e.legal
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
