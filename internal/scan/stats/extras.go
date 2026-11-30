// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package stats

import (
	"sort"

	"github.com/matteoredaelli/open-web-fingerprints/internal/lifecycle"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/thirdparty"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// lifecycleRank orders the statuses: the worst of a site's technologies is the site's.
var lifecycleRank = map[string]int{lifecycle.StatusSupported: 1, lifecycle.StatusSecurityOnly: 2, lifecycle.StatusEOL: 3}

// lifecycleAcc adds up the support status of the versions found. Counts only.
type lifecycleAcc struct {
	doc      *lifecycle.Document
	ref      *scan.LifecycleRef
	sites    int
	worst    map[string]int // status -> sites
	byTech   map[string]*scan.StatLifecycleTech
	lines    map[string]int
	assessed bool
}

func newLifecycleAcc(doc *lifecycle.Document) *lifecycleAcc {
	a := &lifecycleAcc{doc: doc, worst: map[string]int{}, byTech: map[string]*scan.StatLifecycleTech{}, lines: map[string]int{}}
	if doc != nil {
		a.ref = &scan.LifecycleRef{
			Source: doc.Source.Slug, URL: doc.Source.URL, Revision: doc.Source.Revision, License: doc.Source.License,
			Redistributable: doc.Source.Redistributable, Notice: doc.Notice,
		}
	}
	return a
}

// add reads one reached site. keep says whether a technology counts (confidence, exclusions,
// generic marks); the same rule as for the technology figures.
func (a *lifecycleAcc) add(r *scan.Result, keep func(scan.Technology) bool) {
	if a.ref == nil && r.LifecycleSource != nil {
		ref := *r.LifecycleSource
		a.ref = &ref
	}
	worst := 0
	seen := map[string]bool{}
	for _, t := range r.Technologies {
		if t.Version == "" || !keep(t) || seen[t.Name] {
			continue
		}
		l := t.Lifecycle
		if l == nil && a.doc != nil {
			if as, ok := a.doc.Assess(t.ID, t.Version, r.ScannedAt); ok {
				l = &scan.Lifecycle{Product: as.Product, Cycle: as.Cycle, Status: as.Status, Latest: as.Latest}
				if b, ok := lifecycle.Behind(t.Version, as.Latest); ok {
					l.BehindLatest = &b
				}
			}
		}
		if l == nil || lifecycleRank[l.Status] == 0 {
			continue
		}
		seen[t.Name] = true
		a.assessed = true
		s := a.byTech[t.Name]
		if s == nil {
			s = &scan.StatLifecycleTech{Name: t.Name}
			a.byTech[t.Name] = s
		}
		s.Sites++
		if l.BehindLatest != nil {
			s.Compared++
			if *l.BehindLatest {
				s.Behind++
			}
		}
		switch l.Status {
		case lifecycle.StatusEOL:
			s.EOL++
			a.lines[t.Name+" "+l.Cycle+" (eol)"]++
		case lifecycle.StatusSecurityOnly:
			s.SecurityOnly++
			a.lines[t.Name+" "+l.Cycle+" (security fixes only)"]++
		default:
			s.Supported++
		}
		if lifecycleRank[l.Status] > worst {
			worst = lifecycleRank[l.Status]
		}
	}
	if worst > 0 {
		a.sites++
		for st, rk := range lifecycleRank {
			if rk == worst {
				a.worst[st]++
			}
		}
	}
}

func (a *lifecycleAcc) result(opt Options) *scan.StatsLifecycle {
	if !a.assessed || a.ref == nil {
		return nil
	}
	share := func(n int) float64 { return ratio(n, a.sites) }
	out := &scan.StatsLifecycle{
		Source: a.ref.Source, Revision: a.ref.Revision, License: a.ref.License, Redistributable: a.ref.Redistributable,
		Notice: a.ref.Notice, Sites: a.sites,
		Statuses: []scan.StatCount{}, Technologies: []scan.StatLifecycleTech{},
	}
	for _, st := range []string{lifecycle.StatusEOL, lifecycle.StatusSecurityOnly, lifecycle.StatusSupported} {
		out.Statuses = append(out.Statuses, scan.StatCount{Name: st, Sites: a.worst[st], Share: share(a.worst[st])})
	}
	for _, t := range a.byTech {
		if t.Sites < opt.MinSites {
			continue
		}
		t.ShareEOL = ratio(t.EOL, t.Sites)
		out.Technologies = append(out.Technologies, *t)
	}
	sort.Slice(out.Technologies, func(i, j int) bool {
		x, y := out.Technologies[i], out.Technologies[j]
		if x.EOL+x.SecurityOnly != y.EOL+y.SecurityOnly {
			return x.EOL+x.SecurityOnly > y.EOL+y.SecurityOnly
		}
		return x.Name < y.Name
	})
	if len(out.Technologies) > opt.Top {
		out.Technologies = out.Technologies[:opt.Top]
	}
	out.Lines = list2(a.lines, opt.MinSites, share)
	if len(out.Lines) > opt.Top {
		out.Lines = out.Lines[:opt.Top]
	}
	if out.Lines == nil {
		out.Lines = []scan.StatCount{}
	}
	return out
}

// advisoryAcc adds up the advisories stored in the results. Counts only: a CVE or a technology is
// named in the result only when enough sites have it.
type advisoryAcc struct {
	ref                *scan.AdvisoryRef
	sites, listed, kev int
	byTech             map[string]*scan.StatAdvisoryTech
	cves, kevCVEs      map[string]int
}

func newAdvisoryAcc() *advisoryAcc {
	return &advisoryAcc{byTech: map[string]*scan.StatAdvisoryTech{}, cves: map[string]int{}, kevCVEs: map[string]int{}}
}

func (a *advisoryAcc) add(r *scan.Result, keep func(scan.Technology) bool) {
	if r.AdvisorySource == nil {
		return
	}
	if a.ref == nil {
		ref := *r.AdvisorySource
		a.ref = &ref
	}
	covered, listed, kev := false, false, false
	seenTech, seenCVE := map[string]bool{}, map[string]bool{}
	for _, t := range r.Technologies {
		if t.Advisories == nil || t.Version == "" || !keep(t) {
			continue
		}
		covered = true
		ts := a.byTech[t.Name]
		if ts == nil {
			ts = &scan.StatAdvisoryTech{Name: t.Name}
			a.byTech[t.Name] = ts
		}
		first := !seenTech[t.Name]
		seenTech[t.Name] = true
		if first {
			ts.Sites++
		}
		techListed, techKEV := len(t.Advisories.Listed) > 0, false
		for _, x := range t.Advisories.Listed {
			if !seenCVE[x.ID] {
				seenCVE[x.ID] = true
				a.cves[x.ID]++
				if x.KnownExploited {
					a.kevCVEs[x.ID]++
				}
			}
			techKEV = techKEV || x.KnownExploited
		}
		// A technology counted twice on one site (same name, two records) counts once.
		if first {
			if techListed {
				ts.WithListed++
			}
			if techKEV {
				ts.WithKEV++
			}
		}
		listed, kev = listed || techListed, kev || techKEV
	}
	if covered {
		a.sites++
		if listed {
			a.listed++
		}
		if kev {
			a.kev++
		}
	}
}

func (a *advisoryAcc) result(opt Options) *scan.StatsAdvisories {
	if a.ref == nil || a.sites == 0 {
		return nil
	}
	share := func(n int) float64 { return ratio(n, a.sites) }
	out := &scan.StatsAdvisories{
		Notice: a.ref.Notice, Sites: a.sites, WithListed: a.listed, WithKEV: a.kev,
		ShareListed: share(a.listed), ShareKEV: share(a.kev),
		Sources: a.ref.Sources, Technologies: []scan.StatAdvisoryTech{},
	}
	for _, t := range a.byTech {
		if t.Sites >= opt.MinSites {
			out.Technologies = append(out.Technologies, *t)
		}
	}
	sort.Slice(out.Technologies, func(i, j int) bool {
		x, y := out.Technologies[i], out.Technologies[j]
		if x.WithKEV != y.WithKEV {
			return x.WithKEV > y.WithKEV
		}
		if x.WithListed != y.WithListed {
			return x.WithListed > y.WithListed
		}
		return x.Name < y.Name
	})
	if len(out.Technologies) > opt.Top {
		out.Technologies = out.Technologies[:opt.Top]
	}
	out.CVEs = capped(list2(a.cves, opt.MinSites, share), opt.Top)
	out.KnownExploited = capped(list2(a.kevCVEs, opt.MinSites, share), opt.Top)
	return out
}

func capped(l []scan.StatCount, n int) []scan.StatCount {
	if len(l) > n {
		l = l[:n]
	}
	if l == nil {
		return []scan.StatCount{}
	}
	return l
}

// thirdAcc adds up the third-party domains of the reached sites. Counts only: a domain is
// named in the result only when enough sites load from it.
type thirdAcc struct {
	sites, with, withActive int
	perSite                 []int
	domains, active, techs  map[string]int
	listed                  map[string]int
	usedLists               bool
}

func newThirdAcc() *thirdAcc {
	return &thirdAcc{domains: map[string]int{}, active: map[string]int{}, techs: map[string]int{}, listed: map[string]int{}}
}

func (a *thirdAcc) add(r *scan.Result) {
	a.sites++
	tps := r.ThirdParties
	if tps == nil {
		// A result made before third parties were recorded still has its links.
		tps = thirdparty.Summarize(r, nil)
	}
	a.perSite = append(a.perSite, len(tps))
	if len(tps) == 0 {
		return
	}
	a.with++
	isActive := false
	techs, cats := map[string]bool{}, map[string]bool{}
	for _, tp := range tps {
		a.domains[tp.Domain]++
		if tp.Active {
			a.active[tp.Domain]++
			isActive = true
		}
		for _, n := range tp.Technologies {
			techs[n] = true
		}
		if tp.Listed != nil {
			a.usedLists = true
			cats[tp.Listed.Category] = true
		}
	}
	if isActive {
		a.withActive++
	}
	for n := range techs {
		a.techs[n]++
	}
	for c := range cats {
		a.listed[c]++
	}
}

func (a *thirdAcc) result(opt Options) *scan.StatsThirdParties {
	if a.with == 0 {
		return nil
	}
	share := func(n int) float64 { return ratio(n, a.sites) }
	sort.Ints(a.perSite)
	sum := 0
	for _, n := range a.perSite {
		sum += n
	}
	out := &scan.StatsThirdParties{
		Sites: a.sites, WithThirdParties: a.with, WithActive: a.withActive,
		MedianDomains: a.perSite[len(a.perSite)/2], MeanDomains: float64(int(float64(sum)/float64(a.sites)*10+0.5)) / 10,
		Domains: topN(list2(a.domains, opt.MinSites, share), opt.Top), ActiveDomains: topN(list2(a.active, opt.MinSites, share), opt.Top),
		Technologies: topN(list2(a.techs, opt.MinSites, share), opt.Top),
	}
	if a.usedLists {
		out.Listed = list2(a.listed, 1, share)
	}
	return out
}

func topN(l []scan.StatCount, n int) []scan.StatCount {
	if len(l) > n {
		l = l[:n]
	}
	if l == nil {
		return []scan.StatCount{}
	}
	return l
}
