// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package report

import (
	"fmt"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// detailGroup is a titled list of label and text, for facts that need no chart.
type detailGroup struct {
	Title string
	Note  string
	Rows  []glance
}

// details gathers the page facts, identifiers, freshness, legal data, networks, site files and
// delivery checks of a result. Every value is shown as text (the template escapes it); none is
// a score.
func details(r *scan.Result) []detailGroup {
	var out []detailGroup
	add := func(title, note string, rows []glance) {
		if len(rows) > 0 {
			out = append(out, detailGroup{Title: title, Note: note, Rows: rows})
		}
	}
	yn := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	if len(r.Pages) > 0 {
		if h := r.Pages[0].Hygiene; h != nil {
			rows := []glance{
				{"Images", fmt.Sprintf("%d, of which %d without alt, %d lazy-loaded, %d WebP or AVIF", h.Images.Total, h.Images.NoAlt, h.Images.Lazy, h.Images.Modern)},
				{"Scripts", fmt.Sprintf("%d files (%d third-party, %d of those with integrity), %d in the head block the parser, %d inline", h.Scripts.Total, h.Scripts.ThirdParty, h.Scripts.ThirdPartySRI, h.Scripts.Blocking, h.Scripts.Inline)},
				{"http:// resources on this page", fmt.Sprint(h.MixedContent)},
				{"Links with target=_blank and no noopener", fmt.Sprint(h.BlankNoOpener)},
				{"Viewport meta, web app manifest, icons", fmt.Sprintf("%s, %s, %d", yn(h.Viewport), yn(h.Manifest), h.Icons)},
			}
			for _, f := range h.Forms {
				to := "this site"
				if f.External {
					to = f.Domain
				}
				var what []string
				if f.Password {
					what = append(what, "password field")
				}
				if f.Upload {
					what = append(what, "file upload")
				}
				rows = append(rows, glance{"Form", fmt.Sprintf("%s to %s, %d fields %s", f.Method, to, f.Fields, strings.Join(what, ", "))})
			}
			add("How the first page is built", "Counts read from the HTML of the first page. Facts to read, not a score.", rows)
		}
	}
	var ids []glance
	for _, id := range r.Identifiers {
		ids = append(ids, glance{id.Kind, id.Value})
	}
	add("Identifiers", "Accounts of analytics, advertising and tag services found in the pages. Two sites with the same one are usually run by the same party.", ids)
	if f := r.Freshness; f != nil {
		var rows []glance
		if f.CopyrightYear > 0 {
			rows = append(rows, glance{"Copyright year in the page", fmt.Sprint(f.CopyrightYear)})
		}
		for _, x := range []struct{ l, v string }{{"Last-Modified header", f.LastModified}, {"Newest feed entry", f.FeedLatest}, {"Newest sitemap lastmod", f.SitemapLastmod}} {
			if x.v != "" {
				rows = append(rows, glance{x.l, x.v})
			}
		}
		add("Freshness", "Each sign is weak on its own: a footer can be stale on a live site, and Last-Modified is often the time of the answer.", rows)
	}
	if l := r.Legal; l != nil {
		var rows []glance
		if len(l.VAT) > 0 {
			rows = append(rows, glance{"VAT number", strings.Join(l.VAT, ", ")})
		}
		for _, p := range l.Pages {
			rows = append(rows, glance{p.Kind, p.URL})
		}
		add("Legal", "Read from the pages on request; not checked against any register.", rows)
	}
	if r.Host != nil {
		var rows []glance
		for _, a := range r.Host.ASN {
			rows = append(rows, glance{a.IP, strings.TrimSpace(fmt.Sprintf("AS%d %s %s", a.ASN, a.Org, a.Country))})
		}
		add("Network", "From a database file given to the scanner. A CDN or proxy hides where a site is run.", rows)
	}
	if c := r.Checks; c != nil {
		if f := c.Files; f != nil {
			var rows []glance
			if s := f.Sitemap; s != nil {
				switch {
				case !s.Present:
					rows = append(rows, glance{"Sitemap", "not found at " + s.URL})
				case s.Index:
					rows = append(rows, glance{"Sitemap", fmt.Sprintf("an index of %d sitemaps (%s)", s.Sitemaps, s.URL)})
				default:
					rows = append(rows, glance{"Sitemap", fmt.Sprintf("%d URLs, lastmod %s to %s, %d languages (%s)", s.URLs, s.LastmodMin, s.LastmodMax, len(s.Languages), s.URL)})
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
					rows = append(rows, glance{x.n, fmt.Sprintf("present, %d bytes, %d entries", x.f.Bytes, x.f.Entries)})
				} else {
					rows = append(rows, glance{x.n, "not found"})
				}
			}
			if fd := f.Feed; fd != nil && fd.Present {
				rows = append(rows, glance{"Feed", fmt.Sprintf("%s, %d items, newest %s", fd.Format, fd.Items, fd.Latest)})
			}
			add("Site files", "Read at their usual paths with robots.txt honoured; a file elsewhere is not found.", rows)
		}
		if d := c.Delivery; d != nil {
			var rows []glance
			if h := d.HTTP; h != nil {
				switch {
				case h.Error != "":
					rows = append(rows, glance{"http://", "does not answer"})
				case h.ToHTTPS:
					rows = append(rows, glance{"http://", fmt.Sprintf("leads to https in %d hop(s)%s", h.Hops, map[bool]string{true: ", permanent"}[h.Permanent])})
				default:
					rows = append(rows, glance{"http://", fmt.Sprintf("answers %d and does not lead to https", h.Status)})
				}
			}
			if a := d.Alternate; a != nil {
				v := fmt.Sprintf("answers %d", a.Status)
				switch {
				case !a.Resolves:
					v = "does not resolve"
				case a.Error != "":
					v = "does not answer"
				case a.Redirects:
					v = "redirects to the scanned name"
				case a.Same:
					v = "serves the page as well"
				}
				rows = append(rows, glance{a.Host, v})
			}
			comp := d.Compression
			if comp == "" {
				comp = "none"
			}
			if d.Better != "" {
				comp += ", " + d.Better + " offered"
			}
			rows = append(rows, glance{"Compression", comp}, glance{"Addresses", fmt.Sprintf("IPv4 %s, IPv6 %s", yn(d.IPv4), yn(d.IPv6))})
			cache := "no Cache-Control"
			switch {
			case d.Cache.MaxAge != nil:
				cache = fmt.Sprintf("max-age %d s", *d.Cache.MaxAge)
			case d.Cache.CacheControl:
				cache = "Cache-Control without max-age"
			}
			rows = append(rows, glance{"Caching", fmt.Sprintf("%s; ETag %s, Last-Modified %s", cache, yn(d.Cache.ETag), yn(d.Cache.LastModified))})
			add("Delivery", "How the home answers on http://, on the other form of its name, and with compression.", rows)
		}
	}
	return out
}
