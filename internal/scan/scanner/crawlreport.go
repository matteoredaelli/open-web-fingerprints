// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"net/url"
	"sort"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/engine"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/web"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// maxSections bounds the sections listed in a crawl report.
const maxSections = 30

// maxProblems bounds the problems listed.
const maxProblems = 50

// securityHeaderNames are the headers whose coverage over the pages is counted.
var securityHeaderNames = []string{
	"strict-transport-security", "content-security-policy", "x-frame-options",
	"x-content-type-options", "referrer-policy", "permissions-policy",
}

// countPages sets, on each technology, on how many pages a rule of it matched. The IDs of a
// technology shown as one with others of the same name are all looked at.
func countPages(outs []engine.Output, techs []scan.Technology) {
	per := map[string]int{}
	for _, o := range outs {
		for _, t := range o.Technologies {
			per[t.ID]++
		}
	}
	for i := range techs {
		n := per[techs[i].ID]
		for _, id := range techs[i].SameName {
			n = max(n, per[id])
		}
		techs[i].Pages = n
	}
}

// buildCrawlReport sums up a crawl. links are the links of all the pages read, outs the engine
// output of each page in the order of crawl.Pages, pages the result's pages (with their facts).
func buildCrawlReport(opt Options, crawl *Crawled, links []scan.Link, outs []engine.Output, pages []scan.Page, host string) *scan.CrawlReport {
	site := web.RegistrableDomain(host)
	maxPages := opt.MaxPages
	if maxPages <= 0 {
		maxPages = DefaultMaxPages
	}
	rep := &scan.CrawlReport{Depth: opt.Depth, MaxPages: maxPages, Read: len(crawl.Pages), Stopped: crawl.Stopped, Throttled: crawl.Throttled,
		Sitemap: crawl.Sitemap, Sections: []scan.CrawlSection{}}

	// Every address of the site seen anywhere, and every one read.
	known, readKeys := map[string]string{}, map[string]bool{}
	note := func(u *url.URL) {
		if pageLike(u) && web.RegistrableDomain(u.Hostname()) == site {
			known[key(u)] = sectionOf(u)
		}
	}
	for _, l := range links {
		if l.Kind == "a" {
			note(mustParse(l.URL))
		}
	}
	for _, raw := range crawl.SitemapURLs {
		note(mustParse(raw))
	}
	for _, p := range pages {
		u := mustParse(p.FinalURL)
		known[key(u)] = sectionOf(u)
		readKeys[key(u)] = true
	}
	rep.Known = len(known)
	rep.NotRead = len(known) - len(readKeys)
	byName := map[string]*scan.CrawlSection{}
	for k, s := range known {
		x := byName[s]
		if x == nil {
			x = &scan.CrawlSection{Name: s}
			byName[s] = x
		}
		x.Known++
		if readKeys[k] {
			x.Read++
		}
	}
	for _, x := range byName {
		rep.Sections = append(rep.Sections, *x)
	}
	sort.Slice(rep.Sections, func(i, j int) bool {
		if rep.Sections[i].Known != rep.Sections[j].Known {
			return rep.Sections[i].Known > rep.Sections[j].Known
		}
		return rep.Sections[i].Name < rep.Sections[j].Name
	})
	if len(rep.Sections) > maxSections {
		rep.Sections = rep.Sections[:maxSections]
	}

	// Pages that answered an error, and long redirect chains.
	from := map[string]string{}
	for _, l := range links {
		if l.Kind == "a" {
			if k := key(mustParse(l.URL)); from[k] == "" {
				from[k] = l.FoundIn
			}
		}
	}
	for _, p := range pages {
		if len(rep.Problems) >= maxProblems {
			break
		}
		src := from[key(mustParse(p.URL))]
		if src == p.FinalURL {
			src = ""
		}
		switch {
		case p.Status >= 400:
			rep.Problems = append(rep.Problems, scan.CrawlProblem{URL: p.URL, Kind: "error", Status: p.Status, Hops: len(p.Redirects), From: src, Final: finalIfMoved(p)})
		case len(p.Redirects) >= 2:
			rep.Problems = append(rep.Problems, scan.CrawlProblem{URL: p.URL, Kind: "redirect_chain", Status: p.Status, Hops: len(p.Redirects), From: src, Final: p.FinalURL})
		}
	}

	rep.Review = siteReview(pages)
	rep.Languages = languageVersions(crawl, outs)
	return rep
}

func finalIfMoved(p scan.Page) string {
	if p.FinalURL != p.URL {
		return p.FinalURL
	}
	return ""
}

// siteReview counts, over the 2xx pages that have HTML facts, what each declares and contains.
func siteReview(pages []scan.Page) *scan.SiteReview {
	r := &scan.SiteReview{}
	titles, descs := map[string]int{}, map[string]int{}
	var read []scan.Page
	for _, p := range pages {
		if p.Status >= 200 && p.Status < 300 && (p.Facts != nil || p.Hygiene != nil) {
			read = append(read, p)
		}
	}
	if len(read) == 0 {
		return nil
	}
	r.Pages = len(read)
	hdr := map[string]int{}
	for _, p := range read {
		f := p.Facts
		if f == nil {
			f = &scan.PageFacts{}
		}
		if f.Title == "" {
			r.NoTitle++
		} else {
			titles[f.Title]++
		}
		if f.Description == "" {
			r.NoDescription++
		} else {
			descs[f.Description]++
		}
		switch {
		case f.H1Count == 0:
			r.NoH1++
		case f.H1Count > 1:
			r.MultipleH1++
		}
		if strings.Contains(strings.ToLower(f.RobotsMeta), "noindex") {
			r.Noindex++
		}
		if f.Canonical != "" && key(mustParse(f.Canonical)) != key(mustParse(p.FinalURL)) {
			r.CanonicalElsewhere++
		}
		if h := p.Hygiene; h != nil {
			if h.Images.NoAlt > 0 {
				r.ImagesWithoutAlt++
			}
			if h.MixedContent > 0 {
				r.MixedContent++
			}
			if h.BlankNoOpener > 0 {
				r.BlankNoOpener++
			}
			for _, fm := range h.Forms {
				if fm.Password {
					r.PasswordForms++
					break
				}
			}
		}
		for _, n := range securityHeaderNames {
			if _, ok := p.Headers[n]; ok {
				hdr[n]++
			}
		}
	}
	// A title or description shared by several pages counts every page that has it.
	for _, m := range []struct {
		from map[string]int
		dst  *int
	}{{titles, &r.DuplicateTitle}, {descs, &r.DuplicateDescription}} {
		for _, n := range m.from {
			if n > 1 {
				*m.dst += n
			}
		}
	}
	for _, n := range securityHeaderNames {
		r.Headers = append(r.Headers, scan.HeaderCoverage{Name: n, Pages: hdr[n]})
	}
	return r
}

// languageVersions compares the pages read as language versions with the first page.
func languageVersions(crawl *Crawled, outs []engine.Output) []scan.LanguageVersion {
	if len(crawl.Alternates) == 0 || len(outs) == 0 {
		return nil
	}
	names := func(o engine.Output) map[string]bool {
		m := map[string]bool{}
		for _, t := range o.Technologies {
			m[t.Name] = true
		}
		return m
	}
	idset := func(html []byte) string {
		var ids []string
		for _, id := range web.PageIdentifiers(html, "") {
			ids = append(ids, id.Kind+" "+id.Value)
		}
		sort.Strings(ids)
		return strings.Join(ids, "\n")
	}
	home := names(outs[0])
	homeIDs := idset(crawl.Pages[0].HTML)
	var out []scan.LanguageVersion
	for i, p := range crawl.Pages {
		lang, ok := crawl.Alternates[key(mustParse(p.Page.FinalURL))]
		if !ok && i > 0 {
			lang, ok = crawl.Alternates[key(mustParse(p.Page.URL))]
		}
		if !ok || i == 0 || i >= len(outs) {
			continue
		}
		mine := names(outs[i])
		lv := scan.LanguageVersion{Lang: lang, URL: p.Page.FinalURL, Status: p.Page.Status, Technologies: sortedKeys(mine)}
		for n := range mine {
			if !home[n] {
				lv.OnlyHere = append(lv.OnlyHere, n)
			}
		}
		for n := range home {
			if !mine[n] {
				lv.Missing = append(lv.Missing, n)
			}
		}
		sort.Strings(lv.OnlyHere)
		sort.Strings(lv.Missing)
		lv.IdentifiersDiffer = idset(p.HTML) != homeIDs
		out = append(out, lv)
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
