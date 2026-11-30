// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package stats

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// langRE and typeRE restrict what a site wrote to the shape of what is counted: a language code
// and a type name. Anything else is not counted, so a site cannot put its own text in a figure.
var (
	langRE = regexp.MustCompile(`^[a-z]{2,3}$`)
	typeRE = regexp.MustCompile(`^[A-Za-z]{2,40}$`)
)

// pagesAcc adds up what the home pages declare and how they are built. Counts only.
type pagesAcc struct {
	sites                           int
	declares, hygiene, langs, types map[string]int
	ids, fresh                      map[string]int
	bytes, ms, res, scripts, third  []int
}

func newPagesAcc() *pagesAcc {
	m := func() map[string]int { return map[string]int{} }
	return &pagesAcc{declares: m(), hygiene: m(), langs: m(), types: m(), ids: m(), fresh: m()}
}

func (a *pagesAcc) add(r *scan.Result) {
	if len(r.Pages) == 0 {
		return
	}
	p := r.Pages[0]
	f, h := p.Facts, p.Hygiene
	if f == nil && h == nil {
		return
	}
	a.sites++
	a.weigh(r)
	set := func(m map[string]int, name string, on bool) {
		if on {
			m[name]++
		}
	}
	if f != nil {
		set(a.declares, "lang attribute", f.Lang != "")
		set(a.declares, "canonical link", f.Canonical != "")
		set(a.declares, "meta description", f.Description != "")
		set(a.declares, "Open Graph", len(f.OpenGraph) > 0)
		set(a.declares, "JSON-LD", len(f.JSONLDTypes) > 0)
		set(a.declares, "hreflang alternates", len(f.Hreflang) > 0)
		set(a.declares, "feed linked", len(f.Feeds) > 0)
		set(a.declares, "meta robots noindex", strings.Contains(strings.ToLower(f.RobotsMeta), "noindex"))
		set(a.declares, "no h1", f.H1Count == 0)
		set(a.declares, "more than one h1", f.H1Count > 1)
		if l, _, _ := strings.Cut(strings.ToLower(f.Lang), "-"); langRE.MatchString(l) {
			a.langs[l]++
		}
		seen := map[string]bool{}
		for _, t := range f.JSONLDTypes {
			if typeRE.MatchString(t) && !seen[t] {
				seen[t] = true
				a.types[t]++
			}
		}
	}
	if h != nil {
		set(a.declares, "viewport", h.Viewport)
		set(a.declares, "web app manifest", h.Manifest)
		set(a.hygiene, "an image without alt", h.Images.NoAlt > 0)
		set(a.hygiene, "lazy-loaded images", h.Images.Lazy > 0)
		set(a.hygiene, "WebP or AVIF images", h.Images.Modern > 0)
		set(a.hygiene, "mixed content (http resource on an https page)", h.MixedContent > 0)
		set(a.hygiene, "target=_blank without noopener", h.BlankNoOpener > 0)
		set(a.hygiene, "a script that blocks the parser in the head", h.Scripts.Blocking > 0)
		set(a.hygiene, "third-party scripts", h.Scripts.ThirdParty > 0)
		set(a.hygiene, "third-party scripts all with integrity", h.Scripts.ThirdParty > 0 && h.Scripts.ThirdPartySRI == h.Scripts.ThirdParty)
		var pw, pwExt, up, ext bool
		for _, fm := range h.Forms {
			pw = pw || fm.Password
			pwExt = pwExt || (fm.Password && fm.External)
			up = up || fm.Upload
			ext = ext || fm.External
		}
		set(a.hygiene, "a form", len(h.Forms) > 0)
		set(a.hygiene, "a form with a password field", pw)
		set(a.hygiene, "a password form sent to another domain", pwExt)
		set(a.hygiene, "a form with a file upload", up)
		set(a.hygiene, "a form sent to another domain", ext)
	}
	kinds := map[string]bool{}
	for _, id := range r.Identifiers {
		kinds[id.Kind] = true
	}
	for k := range kinds {
		a.ids[k]++
	}
	if fr := r.Freshness; fr != nil {
		if fr.CopyrightYear > 0 {
			switch y := r.ScannedAt.Year(); {
			case fr.CopyrightYear >= y:
				a.fresh["copyright year: this year"]++
			case fr.CopyrightYear == y-1:
				a.fresh["copyright year: last year"]++
			default:
				a.fresh["copyright year: older"]++
			}
		}
		if t, err := time.Parse("2006-01-02", fr.FeedLatest); err == nil {
			if r.ScannedAt.Sub(t) <= 90*24*time.Hour {
				a.fresh["newest feed entry within 90 days"]++
			} else {
				a.fresh["newest feed entry older than 90 days"]++
			}
		}
	}
}

// weigh adds the size, time and resource counts of the first page.
func (a *pagesAcc) weigh(r *scan.Result) {
	p := r.Pages[0]
	if p.Bytes <= 0 {
		return
	}
	a.bytes = append(a.bytes, p.Bytes)
	if !p.Cached && p.DurationMS > 0 {
		a.ms = append(a.ms, p.DurationMS)
	}
	seen := map[string]bool{}
	scripts := map[string]bool{}
	for _, l := range r.Links {
		if l.FoundIn != p.FinalURL || seen[l.URL] {
			continue
		}
		switch {
		case l.Kind == "script", l.Kind == "img", l.Kind == "iframe", l.Kind == "source",
			l.Kind == "link" && strings.Contains(strings.ToLower(l.Rel), "stylesheet"):
			seen[l.URL] = true
			if l.Kind == "script" {
				scripts[l.URL] = true
			}
		}
	}
	a.res = append(a.res, len(seen))
	a.scripts = append(a.scripts, len(scripts))
	n := 0
	for _, tp := range r.ThirdParties {
		n += tp.Resources["script"]
	}
	a.third = append(a.third, n)
}

func spread(v []int) scan.StatSpread {
	if len(v) == 0 {
		return scan.StatSpread{}
	}
	s := append([]int(nil), v...)
	sort.Ints(s)
	return scan.StatSpread{Median: s[len(s)/2], P90: s[min(len(s)-1, len(s)*9/10)]}
}

func (a *pagesAcc) result(opt Options) *scan.StatsPages {
	if a.sites == 0 {
		return nil
	}
	share := func(n int) float64 { return ratio(n, a.sites) }
	l := func(m map[string]int, min int) []scan.StatCount { return topN(list2(m, min, share), opt.Top) }
	var w *scan.StatsWeight
	if len(a.bytes) > 0 {
		w = &scan.StatsWeight{Sites: len(a.bytes), TimedSites: len(a.ms), HTMLBytes: spread(a.bytes), ResponseMS: spread(a.ms),
			Resources: spread(a.res), Scripts: spread(a.scripts), ThirdScript: spread(a.third)}
	}
	return &scan.StatsPages{Weight: w,
		Sites: a.sites, Declares: l(a.declares, 1), Hygiene: l(a.hygiene, 1),
		Languages: l(a.langs, opt.MinSites), JSONLDTypes: l(a.types, opt.MinSites),
		Identifiers: l(a.ids, 1), Freshness: l(a.fresh, 1),
	}
}

// deliveryAcc adds up the files and the delivery checks. Each has its own denominator.
type deliveryAcc struct {
	filesSites, deliverySites int
	files, delivery           map[string]int
}

func newDeliveryAcc() *deliveryAcc {
	return &deliveryAcc{files: map[string]int{}, delivery: map[string]int{}}
}

func (a *deliveryAcc) add(r *scan.Result) {
	c := r.Checks
	if c == nil {
		return
	}
	set := func(m map[string]int, name string, on bool) {
		if on {
			m[name]++
		}
	}
	if f := c.Files; f != nil {
		a.filesSites++
		if s := f.Sitemap; s != nil {
			set(a.files, "sitemap found", s.Present)
			set(a.files, "sitemap is an index", s.Present && s.Index)
			if t, err := time.Parse("2006-01-02", s.LastmodMax); err == nil {
				set(a.files, "sitemap with a lastmod in the last year", r.ScannedAt.Sub(t) <= 365*24*time.Hour)
			}
			set(a.files, "sitemap with hreflang alternates", len(s.Languages) > 0)
		}
		for _, x := range []struct {
			n string
			f *scan.FileCheck
		}{{"ads.txt", f.AdsTxt}, {"llms.txt", f.LLMsTxt}, {"humans.txt", f.Humans}} {
			set(a.files, x.n+" found", x.f != nil && x.f.Present)
		}
		set(a.files, "feed readable", f.Feed != nil && f.Feed.Present)
	}
	if d := c.Delivery; d != nil {
		a.deliverySites++
		if h := d.HTTP; h != nil {
			switch {
			case h.Error != "":
				a.delivery["http:// does not answer"]++
			case h.ToHTTPS:
				a.delivery["http:// leads to https"]++
				set(a.delivery, "http:// leads to https with a permanent redirect", h.Permanent)
			default:
				a.delivery["http:// does not lead to https"]++
			}
		}
		if h := d.Alternate; h != nil {
			set(a.delivery, "www/apex: the other name redirects to the scanned one", h.Redirects)
			set(a.delivery, "www/apex: both names serve the page", h.Same)
			set(a.delivery, "www/apex: the other name does not resolve", !h.Resolves)
		}
		set(a.delivery, "gzip", d.Compression == "gzip")
		set(a.delivery, "brotli or zstd offered", d.Better != "")
		set(a.delivery, "no compression on the home page", d.Compression == "" && d.Better == "")
		set(a.delivery, "IPv4 address", d.IPv4)
		set(a.delivery, "IPv6 address", d.IPv6)
		set(a.delivery, "Cache-Control set", d.Cache.CacheControl)
		set(a.delivery, "Cache-Control: no-store", d.Cache.NoStore)
		set(a.delivery, "ETag", d.Cache.ETag)
		set(a.delivery, "Last-Modified header", d.Cache.LastModified)
		if d.Cache.MaxAge != nil {
			set(a.delivery, "max-age of a day or more", *d.Cache.MaxAge >= 86400)
		}
	}
}

func (a *deliveryAcc) result(opt Options) *scan.StatsDelivery {
	if a.filesSites == 0 && a.deliverySites == 0 {
		return nil
	}
	return &scan.StatsDelivery{
		FilesSites: a.filesSites, Files: topN(list2(a.files, 1, func(n int) float64 { return ratio(n, a.filesSites) }), opt.Top),
		DeliverySites: a.deliverySites, Delivery: topN(list2(a.delivery, 1, func(n int) float64 { return ratio(n, a.deliverySites) }), opt.Top),
	}
}

// hostingAcc adds up the networks and countries. A network is named only when MinSites sites use it.
type hostingAcc struct {
	sites               int
	networks, countries map[string]int
}

func newHostingAcc() *hostingAcc {
	return &hostingAcc{networks: map[string]int{}, countries: map[string]int{}}
}

func (a *hostingAcc) add(r *scan.Result) {
	if r.Host == nil || len(r.Host.ASN) == 0 {
		return
	}
	a.sites++
	nets, ccs := map[string]bool{}, map[string]bool{}
	for _, x := range r.Host.ASN {
		name := "AS" + strconv.Itoa(x.ASN)
		if o := cleanOrg(x.Org); o != "" {
			name += " " + o
		}
		nets[name] = true
		if len(x.Country) == 2 {
			ccs[strings.ToUpper(x.Country)] = true
		}
	}
	for n := range nets {
		a.networks[n]++
	}
	for c := range ccs {
		a.countries[c]++
	}
}

// cleanOrg keeps a network name to printable ASCII-ish text of bounded length.
func cleanOrg(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	var b strings.Builder
	for _, r := range s {
		if r >= ' ' && r != 0x7f {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if r := []rune(out); len(r) > 60 {
		out = string(r[:60])
	}
	return out
}

func (a *hostingAcc) result(opt Options) *scan.StatsHosting {
	if a.sites == 0 {
		return nil
	}
	share := func(n int) float64 { return ratio(n, a.sites) }
	return &scan.StatsHosting{
		Sites:     a.sites,
		Networks:  topN(list2(a.networks, opt.MinSites, share), opt.Top),
		Countries: topN(list2(a.countries, 1, share), opt.Top),
	}
}
