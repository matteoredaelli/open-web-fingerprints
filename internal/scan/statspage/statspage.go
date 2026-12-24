// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package statspage writes the static HTML summary page of a batch's statistics. It
// follows the rules of internal/scan/report: one self-contained file, no script, no
// network, system fonts, every value escaped by html/template, and the page is a
// function of the statistics (it never reads the clock), so the same input gives the
// same bytes. Only aggregates are shown: the input carries no site-level data.
package statspage

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// Options tune the page.
type Options struct {
	// Title replaces the default title.
	Title string
	// Nav is a bar of relative links shown above the page (a site built from many pages).
	Nav []NavLink
	// TopTechnologies, TopCategories and TopPairs bound the lists (defaults 30, 20, 15).
	TopTechnologies, TopCategories, TopPairs int
}

//go:embed statspage.html.tmpl
var source string

var page = template.Must(template.New("stats").Parse(source))

// NavLink is one link of the navigation bar.
type NavLink struct{ Label, Href string }

type bar struct {
	Name, Detail string
	Sites        int
	Pct          string
	Width        template.CSS
}

type family struct {
	Name, Pct string
	Sites     int
	Techs     []bar
}

type view struct {
	Nav                             []NavLink
	Families                        []family
	Title, Generated, Scanner, List string
	Notice, RegistryShort, Sources  string
	Sites                           scan.StatsSites
	ReachedPct                      string
	Technologies, Signals           []bar
	Categories, Headers, Social     []bar
	DaysLeft, Issuers               []bar
	Status, Failures                []bar
	Pairs                           []bar
	Cov                             scan.StatsCoverage
	CovPct                          int
	WithCert                        int
	Hidden, MinSites                int
	MinConf                         string
	Excluded                        string
	Notes                           []string
	Checks                          *checksView
	Lifecycle                       *lifecycleView
	Advisories                      *advisoryView
	Third                           *thirdView
	Pages                           *pagesView
	Delivery                        *deliveryView
	Hosting                         *hostingView
}

// lifecycleView is the "Support status" part of the page.
type lifecycleView struct {
	Source, Revision, Notice string
	Sites                    int
	Statuses, Lines          []bar
	Techs                    []lcRow
}

type lcRow struct {
	Name                          string
	Sites, EOL, SecurityOnly, Sup int
	EOLPct                        string
}

// advisoryView is the "Advisories" part of the page.
type advisoryView struct {
	Sources, Notice            string
	Sites, WithListed, WithKEV int
	ListedPct, KEVPct          string
	CVEs, KEV                  []bar
	Techs                      []advRow
}

type advRow struct {
	Name               string
	Sites, Listed, KEV int
}

// thirdView is the "Third parties" part of the page.
type thirdView struct {
	Sites, With, WithActive, Median int
	Mean, WithPct, ActivePct        string
	Domains, Active, Techs, Listed  []bar
}

// pagesView is the "Home pages" part of the page.
type pagesView struct {
	Sites                                                int
	Declares, Hygiene, Languages, Identifiers, Freshness []bar
	Weight                                               []weightRow
}

type weightRow struct{ Name, Median, P90 string }

// deliveryView is the "Files and delivery" part of the page.
type deliveryView struct {
	FilesSites, DeliverySites int
	Files, Delivery           []bar
}

// hostingView is the "Hosting" part of the page.
type hostingView struct {
	Sites               int
	Networks, Countries []bar
}

// checksView is the "Checks" part of the page.
type checksView struct {
	Sites, MailSites, MailReviewed                int
	Headers                                       []hdrRow
	Connection, Policies, AIBots                  []bar
	Cookies                                       []bar
	SPF, DMARC, Mail                              []bar
	MailProviders, SendingProviders, DNSProviders []bar
}

type hdrRow struct {
	Name                    string
	OK, Weak, Missing, Info string
	OKW, WeakW, MissingW    template.CSS
}

func kb(n int) string { return fmt.Sprintf("%.0f KB", float64(n)/1000) }

func pct(f float64) string { return fmt.Sprintf("%.1f%%", f*100) }

func width(f float64) template.CSS {
	p := int(f*100 + 0.5)
	if p < 0 {
		p = 0
	}
	if p > 100 {
		p = 100
	}
	return template.CSS(fmt.Sprintf("width:%d%%", p)) //nolint:gosec // an integer
}

// counts turns counts into bars scaled to the largest share in the list, so a list of
// small shares is still readable. The printed percentage is the real share.
func counts(l []scan.StatCount, n int) []bar {
	var out []bar
	max := 0.0
	for _, c := range l {
		if c.Share > max {
			max = c.Share
		}
	}
	for i, c := range l {
		if n > 0 && i == n {
			break
		}
		w := 0.0
		if max > 0 {
			w = c.Share / max
		}
		out = append(out, bar{Name: c.Name, Sites: c.Sites, Pct: pct(c.Share), Width: width(w)})
	}
	return out
}

func techs(l []scan.StatTech, n int) []bar {
	var out []bar
	max := 0.0
	for _, t := range l {
		if t.Share > max {
			max = t.Share
		}
	}
	for i, t := range l {
		if n > 0 && i == n {
			break
		}
		w := 0.0
		if max > 0 {
			w = t.Share / max
		}
		out = append(out, bar{Name: t.Name, Detail: strings.Join(t.Categories, ", "), Sites: t.Sites, Pct: pct(t.Share), Width: width(w)})
	}
	return out
}

func build(s *scan.Stats, opt Options) view {
	if opt.TopTechnologies <= 0 {
		opt.TopTechnologies = 30
	}
	if opt.TopCategories <= 0 {
		opt.TopCategories = 20
	}
	if opt.TopPairs <= 0 {
		opt.TopPairs = 15
	}
	v := view{
		Title: opt.Title, Generated: s.GeneratedAt.UTC().Format("2 Jan 2006, 15:04 UTC"),
		Scanner: s.Scanner, List: s.List, Notice: s.Registry.Notice, Sources: strings.Join(s.Registry.Sources, ", "),
		RegistryShort: s.Registry.ContentSHA256, Sites: s.Sites, Cov: s.Coverage, CovPct: int(s.Coverage.MeanPercent + 0.5),
		WithCert: s.TLS.WithCertificate, Hidden: s.Other.TechnologiesHidden, MinSites: s.Filters.MinSites,
		MinConf: fmt.Sprintf("%.2f", s.Filters.MinConfidence), Excluded: strings.Join(s.Filters.ExcludedTech, ", "),
		Notes: s.Notes,
	}
	v.Nav = opt.Nav
	if v.Title == "" {
		v.Title = "Web technology statistics"
	}
	if len(v.RegistryShort) > 19 {
		v.RegistryShort = v.RegistryShort[:19]
	}
	if s.Sites.Scanned > 0 {
		v.ReachedPct = pct(float64(s.Sites.Reached) / float64(s.Sites.Scanned))
	}
	v.Technologies = techs(s.Technologies, opt.TopTechnologies)
	v.Signals = techs(s.DomainSignals, opt.TopTechnologies)
	for _, f := range s.Families {
		v.Families = append(v.Families, family{Name: f.Name, Sites: f.Sites, Pct: pct(f.Share), Techs: techs(f.Technologies, 8)})
	}
	v.Categories = counts(s.Categories, opt.TopCategories)
	v.Headers = counts(s.Headers, 0)
	v.Social = counts(s.Social, 0)
	v.DaysLeft = counts(s.TLS.DaysLeft, 0)
	v.Issuers = counts(s.TLS.Issuers, 10)
	v.Status = counts(s.Sites.Status, 0)
	v.Failures = counts(s.Sites.Errors, 0)
	for i, p := range s.Pairs {
		if i == opt.TopPairs {
			break
		}
		v.Pairs = append(v.Pairs, bar{Name: p.A + " + " + p.B, Sites: p.Sites, Pct: pct(p.Share), Width: width(p.Share)})
	}
	if c := s.Checks; c != nil {
		cv := &checksView{Sites: c.Sites, MailSites: c.MailSites, MailReviewed: c.MailReviewed,
			Connection: counts(c.Connection, 0), Policies: counts(c.Policies, 0), AIBots: counts(c.AIBots, 0),
			SPF: counts(c.SPF, 0), DMARC: counts(c.DMARC, 0), Mail: counts(c.Mail, 0),
			MailProviders: counts(c.MailProviders, 10), SendingProviders: counts(c.SendingProviders, 10), DNSProviders: counts(c.DNSProviders, 10)}
		if c.Cookies.Sites > 0 {
			f := func(name string, n int) bar {
				sh := float64(n) / float64(c.Cookies.Sites)
				return bar{Name: name, Sites: n, Pct: pct(sh), Width: width(sh)}
			}
			cv.Cookies = []bar{f("without Secure (https)", c.Cookies.NoSecure), f("without HttpOnly", c.Cookies.NoHTTPOnly), f("without SameSite", c.Cookies.NoSameSite)}
		}
		for _, h := range c.Headers {
			n := float64(h.OK + h.Weak + h.Missing + h.Info)
			if n == 0 {
				continue
			}
			cv.Headers = append(cv.Headers, hdrRow{Name: h.Name,
				OK: pct(float64(h.OK) / n), Weak: pct(float64(h.Weak) / n), Missing: pct(float64(h.Missing) / n), Info: pct(float64(h.Info) / n),
				OKW: width(float64(h.OK) / n), WeakW: width(float64(h.Weak) / n), MissingW: width(float64(h.Missing) / n)})
		}
		v.Checks = cv
	}
	if l := s.Lifecycle; l != nil {
		lv := &lifecycleView{Source: l.Source, Revision: l.Revision, Notice: l.Notice, Sites: l.Sites,
			Statuses: counts(l.Statuses, 0), Lines: counts(l.Lines, 15)}
		if len(lv.Revision) > 12 {
			lv.Revision = lv.Revision[:12]
		}
		for i, t := range l.Technologies {
			if i == 15 {
				break
			}
			lv.Techs = append(lv.Techs, lcRow{Name: t.Name, Sites: t.Sites, EOL: t.EOL, SecurityOnly: t.SecurityOnly, Sup: t.Supported, EOLPct: pct(t.ShareEOL)})
		}
		v.Lifecycle = lv
	}
	if a := s.Advisories; a != nil {
		av := &advisoryView{Notice: a.Notice, Sites: a.Sites, WithListed: a.WithListed, WithKEV: a.WithKEV,
			ListedPct: pct(a.ShareListed), KEVPct: pct(a.ShareKEV), CVEs: counts(a.CVEs, 15), KEV: counts(a.KnownExploited, 15)}
		var names []string
		for _, x := range a.Sources {
			rev := x.Revision
			if len(rev) > 12 {
				rev = rev[:12]
			}
			names = append(names, x.Source+" @ "+rev)
		}
		av.Sources = strings.Join(names, ", ")
		for i, t := range a.Technologies {
			if i == 15 {
				break
			}
			av.Techs = append(av.Techs, advRow{Name: t.Name, Sites: t.Sites, Listed: t.WithListed, KEV: t.WithKEV})
		}
		v.Advisories = av
	}
	if t := s.ThirdParties; t != nil {
		den := float64(t.Sites)
		tv := &thirdView{Sites: t.Sites, With: t.WithThirdParties, WithActive: t.WithActive, Median: t.MedianDomains,
			Mean: fmt.Sprintf("%.1f", t.MeanDomains), Domains: counts(t.Domains, 15), Active: counts(t.ActiveDomains, 15),
			Techs: counts(t.Technologies, 15), Listed: counts(t.Listed, 0)}
		if den > 0 {
			tv.WithPct, tv.ActivePct = pct(float64(t.WithThirdParties)/den), pct(float64(t.WithActive)/den)
		}
		v.Third = tv
	}
	if p := s.Pages; p != nil {
		v.Pages = &pagesView{Sites: p.Sites, Declares: counts(p.Declares, 0), Hygiene: counts(p.Hygiene, 0),
			Languages: counts(p.Languages, 10), Identifiers: counts(p.Identifiers, 0), Freshness: counts(p.Freshness, 0)}
		if w := p.Weight; w != nil {
			v.Pages.Weight = []weightRow{
				{"HTML size", kb(w.HTMLBytes.Median), kb(w.HTMLBytes.P90)},
				{"First response", fmt.Sprintf("%d ms", w.ResponseMS.Median), fmt.Sprintf("%d ms", w.ResponseMS.P90)},
				{"Scripts, style sheets, images, frames", fmt.Sprint(w.Resources.Median), fmt.Sprint(w.Resources.P90)},
				{"Scripts", fmt.Sprint(w.Scripts.Median), fmt.Sprint(w.Scripts.P90)},
				{"Third-party scripts", fmt.Sprint(w.ThirdScript.Median), fmt.Sprint(w.ThirdScript.P90)},
			}
		}
	}
	if d := s.Delivery; d != nil {
		v.Delivery = &deliveryView{FilesSites: d.FilesSites, DeliverySites: d.DeliverySites, Files: counts(d.Files, 0), Delivery: counts(d.Delivery, 0)}
	}
	if h := s.Hosting; h != nil {
		v.Hosting = &hostingView{Sites: h.Sites, Networks: counts(h.Networks, 15), Countries: counts(h.Countries, 15)}
	}
	return v
}

// Render writes the summary page for the statistics.
func Render(w io.Writer, s *scan.Stats, opt Options) error {
	if s == nil {
		return fmt.Errorf("statspage: no statistics")
	}
	return page.Execute(w, build(s, opt))
}
