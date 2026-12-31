// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package sitegen builds a static web site from the results of a crawl (or a batch): an
// overview, the statistics page, a directory of technologies and categories, sites grouped by
// first letter and by top-level domain, and, only when asked for, one report per site.
//
// It follows the rules of internal/scan/report: plain HTML files, no script, nothing loaded
// from the network, every value escaped by html/template, and the output is a function of the
// input (it never reads the clock), so the same crawl gives the same bytes. Site-level data
// (the per-site pages and the lists of sites under each technology, letter and TLD) is what
// the sites published about themselves and was collected without being asked: it is opt-in and
// the registry's redistribution notice is repeated on every page.
package sitegen

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/providers"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/report"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/stats"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/statspage"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// marker is the file that says a directory was made by this package, so that a later build may
// replace its content. A directory without it is never touched.
const marker = ".owf-site"

// Options tune the site.
type Options struct {
	// Title is the name of the site (default "Web observatory").
	Title string
	// Sites also writes one report page per scanned site, and links to it from the lists.
	// Without it the site has aggregates and lists of domains only.
	Sites bool
	// PageSize is the number of rows of a list page (default 200).
	PageSize int
	// MinSites is the number of sites a technology needs to get a page (default 1).
	MinSites int
	// Stats are the statistics of the same source (stats.ComputeFrom); required.
	Stats *scan.Stats
}

// Summary says what was written.
type Summary struct {
	Files        int // all files written
	Sites        int // sites in the lists
	SitePages    int // per-site reports
	Technologies int // technology pages
	Categories   int
	Providers    int // platforms (see internal/scan/providers) seen on at least one site
	TLDs         int
	Unreadable   int // results that could not be read and are not in the site
	NotListed    int // technologies seen on fewer than MinSites sites
}

//go:embed site.html.tmpl
var source string

var tmpl = template.Must(template.New("site").Parse(source))

type cell struct {
	Text, Href string
	Num        bool
}

type fact struct{ Label, Value string }

type section struct {
	Title, Note string
	Chips       []cell
	Heads       []string
	Rows        [][]cell
}

type pager struct {
	Prev, Next string
	N, Of      int
}

type page struct {
	Base, Title, Eyebrow, Lead string
	SiteTitle                  string
	Nav                        []cell
	Facts                      []fact
	Paras                      []string
	Sections                   []section
	Pager                      *pager
	Foot, Notice               string
}

type site struct {
	domain, file, lang, tld string
	status, ntech           int
	techs                   []int
	letter                  string
}

type tech struct {
	slug, dir, name, vendor string
	cats                    []string
	sites                   []int
	// signal are the sites where the technology is evidence for its provider (see
	// providers.Counts): a subset of sites, used only by the providers page.
	signal   []int
	versions map[string]int
}

// roleCategories groups the registry's detailed categories into a small set of
// browsing views. It is an editorial navigation aid; the registry categories
// remain the source of truth and are still shown on every technology page.
var roleCategories = map[string][]string{
	"Application platforms": {"CMS", "Ecommerce", "Ecommerce app", "Page builders", "Platform", "BAAS", "PAAS", "IAAS", "Hosting", "Static site generator", "Wikis", "Blogs", "Forums", "Message boards", "LMS", "Documentation"},
	"Frontend":              {"JavaScript frameworks", "JavaScript libraries", "JavaScript graphics", "UI frameworks", "Web frameworks", "Mobile frameworks", "Editors", "Rich text editors", "Font scripts"},
	"Infrastructure":        {"CDN", "Caching", "Hosting panels", "Load balancers", "Operating systems", "Reverse proxies", "Runtime", "Web servers", "Web server extensions", "Performance"},
	"Data and measurement":  {"Analytics", "APM", "Customer data platform", "Error tracking", "RUM", "Tag managers", "Segmentation", "Feature management"},
	"Commerce and business": {"Advertising", "Affiliate programs", "Buy now pay later", "Cart abandonment", "CRM", "Email", "Marketing automation", "Payment processors", "Reservations", "Shipping carriers", "Subscription"},
	"Content and media":     {"Digital asset management", "Media", "Photo galleries", "Video players", "Livestreaming", "Search engines", "SEO", "Translation"},
	"Security and trust":    {"Authentication", "Security", "SSL/TLS certificate authorities", "Cookie compliance", "Browser fingerprinting"},
}

type builder struct {
	dir      string
	opt      Options
	reached  int
	sites    []site
	techs    []*tech
	techBy   map[string]int
	catSites map[string]int
	catTechs map[string][]int
	catDirs  map[string]string
	byCat    map[string][]*tech
	sum      Summary
}

// Build reads every scanned site of src and writes the site into dir. dir must be empty, not
// exist, or have been made by an earlier build.
func Build(ctx context.Context, src stats.Source, dir string, opt Options) (Summary, error) {
	if opt.Stats == nil {
		return Summary{}, fmt.Errorf("sitegen: the statistics are required")
	}
	if opt.PageSize <= 0 {
		opt.PageSize = 200
	}
	if opt.MinSites <= 0 {
		opt.MinSites = 1
	}
	if opt.Title == "" {
		opt.Title = "Web observatory"
	}
	if err := prepare(dir); err != nil {
		return Summary{}, err
	}
	b := &builder{dir: dir, opt: opt, techBy: map[string]int{}, catSites: map[string]int{}, catTechs: map[string][]int{}, reached: opt.Stats.Sites.Reached}
	if err := b.collect(ctx, src); err != nil {
		return b.sum, err
	}
	if b.reached <= 0 {
		for _, s := range b.sites {
			if s.status >= 200 && s.status < 300 {
				b.reached++
			}
		}
	}
	if err := b.writeAll(); err != nil {
		return b.sum, err
	}
	return b.sum, b.write(marker, []byte("made by owfscan site build; a later build may replace this directory\n"))
}

// prepare checks the directory and, when an earlier build made it, clears what that build wrote.
func prepare(dir string) error {
	ents, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return os.MkdirAll(dir, 0o750)
	}
	if err != nil {
		return err
	}
	if len(ents) == 0 {
		return nil
	}
	if _, err := os.Stat(filepath.Join(dir, marker)); err != nil {
		return fmt.Errorf("sitegen: %s is not empty and was not made by `owfscan site build` (no %s file): use an empty directory", dir, marker)
	}
	for _, name := range []string{"sites", "technologies", "categories", "roles", "providers", "tld", "index.html", "stats.html", "method.html"} {
		if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

// collect reads every result once, writes the per-site reports as it goes and keeps the small
// index the list pages need.
func (b *builder) collect(ctx context.Context, src stats.Source) error {
	used := map[string]bool{}
	return src.EachDone(ctx, func(domain string, status int, raw []byte) error {
		var r scan.Result
		if err := json.Unmarshal(raw, &r); err != nil {
			b.sum.Unreadable++
			return nil
		}
		s := site{domain: domain, status: status, tld: tldOf(domain), letter: letterOf(domain)}
		if len(r.Pages) > 0 {
			if f := r.Pages[0].Facts; f != nil {
				s.lang = f.Lang
			}
			if s.status == 0 {
				s.status = r.Pages[0].Status
			}
		}
		seenCat := map[string]bool{}
		signalHere := map[int]bool{}
		for _, t := range r.Technologies {
			if t.Generic {
				continue
			}
			key := t.Slug
			if key == "" {
				key = strings.ToLower(t.Name)
			}
			i, ok := b.techBy[key]
			if !ok {
				i = len(b.techs)
				b.techBy[key] = i
				b.techs = append(b.techs, &tech{slug: key, name: t.Name, vendor: t.Vendor, cats: dedupe(t.Categories), versions: map[string]int{}})
			}
			tc := b.techs[i]
			if !signalHere[i] && providers.Counts(t.Categories, t.Evidence) {
				signalHere[i] = true
				tc.signal = append(tc.signal, len(b.sites))
			}
			if contains(s.techs, i) {
				continue
			}
			s.techs = append(s.techs, i)
			tc.sites = append(tc.sites, len(b.sites))
			if t.Version != "" {
				tc.versions[t.Version]++
			}
			for _, c := range t.Categories {
				if !seenCat[c] {
					seenCat[c] = true
					b.catSites[c]++
				}
			}
		}
		s.ntech = len(s.techs)
		if b.opt.Sites {
			name := uniq(used, "sites/"+s.letter+"/"+safeName(domain)) + ".html"
			s.file = name
			var buf bytes.Buffer
			nav := []report.NavLink{}
			for _, n := range b.navLinks("../../") {
				nav = append(nav, report.NavLink{Label: n.Text, Href: n.Href})
			}
			if err := report.Render(&buf, &r, report.Options{Nav: nav}); err != nil {
				b.sum.Unreadable++
				s.file = ""
			} else {
				if err := b.write(s.file, buf.Bytes()); err != nil {
					return err
				}
				b.sum.SitePages++
			}
		}
		b.sites = append(b.sites, s)
		return nil
	})
}

// dedupe drops repeated names and keeps the order.
func dedupe(l []string) []string {
	var out []string
	for _, x := range l {
		if !contains2(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func contains2(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func contains(l []int, v int) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// uniq returns name, or name-2, name-3... when name was already given out (names compare
// without case: the site may be served from a case-insensitive disk).
func uniq(used map[string]bool, name string) string {
	n := name
	for i := 2; used[strings.ToLower(n)]; i++ {
		n = fmt.Sprintf("%s-%d", name, i)
	}
	used[strings.ToLower(n)] = true
	return n
}

// safeName makes a file name part from a value that came from a site or a rule: letters,
// digits, dot and hyphen only, never a path.
func safeName(s string) string {
	s = strings.ToLower(s)
	out := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return '-'
	}, s)
	out = strings.Trim(out, ".-")
	if out == "" {
		return "x"
	}
	return out
}

// letterOf is the directory of the first letter of s: a to z, 0-9, or other.
func letterOf(s string) string {
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z':
			return string(r)
		case r >= '0' && r <= '9':
			return "0-9"
		}
	}
	return "other"
}

func letterLabel(l string) string {
	if l == "other" {
		return "#"
	}
	return strings.ToUpper(l)
}

// tldOf is the last label of the domain.
func tldOf(domain string) string {
	if i := strings.LastIndexByte(domain, '.'); i >= 0 && i < len(domain)-1 {
		return strings.ToLower(domain[i+1:])
	}
	return "other"
}

func (b *builder) write(rel string, data []byte) error {
	p := filepath.Join(b.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	b.sum.Files++
	return os.WriteFile(p, data, 0o644) //nolint:gosec // a site is meant to be published
}

func (b *builder) navLinks(base string) []cell {
	return []cell{
		{Text: "Home", Href: base + "index.html"},
		{Text: "Sites", Href: base + "sites/index.html"},
		{Text: "Technologies", Href: base + "technologies/index.html"},
		{Text: "Categories", Href: base + "categories/index.html"},
		{Text: "Technology roles", Href: base + "roles/index.html"},
		{Text: "Providers", Href: base + "providers/index.html"},
		{Text: "Domains (TLD)", Href: base + "tld/index.html"},
		{Text: "Statistics", Href: base + "stats.html"},
		{Text: "Method", Href: base + "method.html"},
	}
}

// newPage makes a page for the file rel, with the parts every page shares.
func (b *builder) newPage(rel, title, eyebrow string) *page {
	base := strings.Repeat("../", strings.Count(rel, "/"))
	st := b.opt.Stats
	return &page{
		Base: base, Title: title, Eyebrow: eyebrow, SiteTitle: b.opt.Title, Nav: b.navLinks(base),
		Foot:   fmt.Sprintf("Generated %s from %d sites reached. Technologies are detected on the home page: they are observations, not a verdict on a site.", st.GeneratedAt.UTC().Format("2 Jan 2006"), b.reached),
		Notice: st.Registry.Notice,
	}
}

func (b *builder) emit(rel string, p *page) error {
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "page", p); err != nil {
		return fmt.Errorf("sitegen: %s: %w", rel, err)
	}
	return b.write(rel, buf.Bytes())
}

func share(n, of int) string {
	if of <= 0 {
		return ""
	}
	return fmt.Sprintf("%.1f%%", 100*float64(n)/float64(of))
}

func num(n int) cell { return cell{Text: fmt.Sprint(n), Num: true} }

func (b *builder) writeAll() error {
	// Technologies worth a page, ranked.
	var listed []*tech
	for _, t := range b.techs {
		if len(t.sites) >= b.opt.MinSites {
			listed = append(listed, t)
		} else {
			b.sum.NotListed++
		}
	}
	sort.SliceStable(listed, func(i, j int) bool {
		if len(listed[i].sites) != len(listed[j].sites) {
			return len(listed[i].sites) > len(listed[j].sites)
		}
		return strings.ToLower(listed[i].name) < strings.ToLower(listed[j].name)
	})
	used := map[string]bool{}
	for _, t := range listed {
		t.dir = "technologies/" + uniq(used, safeName(t.slug))
	}
	b.sum.Sites, b.sum.Technologies = len(b.sites), len(listed)

	// Categories get their directory names before any page links to them. Two categories can
	// have the same safe name: the first in alphabetical order keeps it.
	b.byCat = map[string][]*tech{}
	for _, t := range listed {
		for _, c := range t.cats {
			b.byCat[c] = append(b.byCat[c], t)
		}
	}
	cn := make([]string, 0, len(b.byCat))
	for c := range b.byCat {
		cn = append(cn, c)
	}
	sort.Strings(cn)
	b.catDirs = map[string]string{}
	cu := map[string]bool{}
	for _, c := range cn {
		b.catDirs[c] = uniq(cu, safeName(c))
	}

	steps := []func(listed []*tech) error{b.writeTechnologies, b.writeCategories, b.writeRoles, b.writeProviders, b.writeSites, b.writeTLDs, b.writeStats, b.writeMethod, b.writeIndex}
	for _, f := range steps {
		if err := f(listed); err != nil {
			return err
		}
	}
	return nil
}

// writeRoles adds a compact, explicitly mapped view over the registry's
// categories. A technology can appear in more than one role, just as it can
// appear in more than one category. Unmapped categories are kept under Other.
func (b *builder) writeRoles(_ []*tech) error {
	categoriesByRole := map[string]map[string]bool{}
	for role, categories := range roleCategories {
		categoriesByRole[role] = map[string]bool{}
		for _, category := range categories {
			categoriesByRole[role][strings.ToLower(category)] = true
		}
	}
	byRole := map[string][]*tech{}
	siteSets := map[string]map[int]bool{}
	for _, t := range b.techs {
		if t.dir == "" {
			continue
		}
		matched := map[string]bool{}
		for _, category := range t.cats {
			for role, categories := range categoriesByRole {
				if categories[strings.ToLower(category)] {
					matched[role] = true
				}
			}
		}
		if len(matched) == 0 {
			matched["Other"] = true
		}
		for role := range matched {
			byRole[role] = append(byRole[role], t)
			if siteSets[role] == nil {
				siteSets[role] = map[int]bool{}
			}
			for _, site := range t.sites {
				siteSets[role][site] = true
			}
		}
	}
	roles := make([]string, 0, len(byRole))
	for role := range byRole {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	p := b.newPage("roles/index.html", "Technology roles", "Directory")
	p.Lead = "A compact browsing view built from the registry categories. Technologies may appear in more than one role; counts are distinct within each role."
	sec := section{Title: "Roles", Heads: []string{"Role", "Categories represented", "Technologies", "Sites"}}
	for _, role := range roles {
		cats := map[string]bool{}
		for _, t := range byRole[role] {
			for _, c := range t.cats {
				if role == "Other" || categoriesByRole[role][strings.ToLower(c)] {
					cats[c] = true
				}
			}
		}
		catNames := make([]string, 0, len(cats))
		for c := range cats {
			catNames = append(catNames, c)
		}
		sort.Strings(catNames)
		sec.Rows = append(sec.Rows, []cell{{Text: role}, {Text: strings.Join(catNames, ", ")}, num(len(byRole[role])), num(len(siteSets[role]))})
	}
	p.Sections = append(p.Sections, sec)
	return b.emit("roles/index.html", p)
}

// siteRows are the rows of a list of sites.
func (b *builder) siteRows(base string, idx []int) [][]cell {
	rows := make([][]cell, 0, len(idx))
	for _, i := range idx {
		s := b.sites[i]
		d := cell{Text: s.domain}
		if s.file != "" {
			d.Href = base + s.file
		}
		var names []string
		for k, ti := range s.techs {
			if k == 5 {
				names = append(names, fmt.Sprintf("+%d", len(s.techs)-5))
				break
			}
			names = append(names, b.techs[ti].name)
		}
		rows = append(rows, []cell{d, {Text: fmt.Sprint(s.status), Num: true}, {Text: s.lang}, {Text: strings.Join(names, ", ")}})
	}
	return rows
}

var siteHeads = []string{"Domain", "HTTP", "Language", "Technologies"}

// paged writes a list as one page or as index.html, page-2.html... in dir. fill adds the
// parts that belong to the first page only.
func (b *builder) paged(dir, title, eyebrow, lead string, idx []int, first func(p *page)) error {
	n := (len(idx) + b.opt.PageSize - 1) / b.opt.PageSize
	if n == 0 {
		n = 1
	}
	for k := 1; k <= n; k++ {
		rel := dir + "/index.html"
		if k > 1 {
			rel = fmt.Sprintf("%s/page-%d.html", dir, k)
		}
		p := b.newPage(rel, title, eyebrow)
		p.Lead = lead
		if k == 1 && first != nil {
			first(p)
		}
		lo, hi := (k-1)*b.opt.PageSize, k*b.opt.PageSize
		if hi > len(idx) {
			hi = len(idx)
		}
		sec := section{Title: fmt.Sprintf("Sites (%d)", len(idx)), Heads: siteHeads, Rows: b.siteRows(p.Base, idx[lo:hi])}
		p.Sections = append(p.Sections, sec)
		if n > 1 {
			pg := &pager{N: k, Of: n}
			if k > 1 {
				pg.Prev = "index.html"
				if k > 2 {
					pg.Prev = fmt.Sprintf("page-%d.html", k-1)
				}
			}
			if k < n {
				pg.Next = fmt.Sprintf("page-%d.html", k+1)
			}
			p.Pager = pg
		}
		if err := b.emit(rel, p); err != nil {
			return err
		}
	}
	return nil
}

func (b *builder) writeTechnologies(listed []*tech) error {
	byLetter := map[string][]*tech{}
	for _, t := range listed {
		l := letterOf(t.name)
		byLetter[l] = append(byLetter[l], t)
	}
	techRow := func(base string, t *tech) []cell {
		return []cell{{Text: t.name, Href: base + t.dir + "/index.html"}, {Text: t.vendor}, {Text: strings.Join(t.cats, ", ")}, num(len(t.sites)), {Text: share(len(t.sites), b.reached), Num: true}}
	}
	heads := []string{"Technology", "Vendor", "Categories", "Sites", "Share"}

	letters := sortedLetters(byLetter)
	var chips []cell
	for _, l := range letters {
		chips = append(chips, cell{Text: fmt.Sprintf("%s (%d)", letterLabel(l), len(byLetter[l])), Href: "az/" + l + "/index.html"})
	}
	p := b.newPage("technologies/index.html", "Technologies", "Directory")
	p.Lead = fmt.Sprintf("%d technologies, ranked by the number of sites that show them. Browse by letter or open one to see who uses it.", len(listed))
	p.Sections = append(p.Sections, section{Title: "By letter", Chips: chips})
	top := listed
	if len(top) > 100 {
		top = top[:100]
	}
	sec := section{Title: fmt.Sprintf("Most used (%d of %d)", len(top), len(listed)), Heads: heads}
	for _, t := range top {
		sec.Rows = append(sec.Rows, techRow(p.Base, t))
	}
	p.Sections = append(p.Sections, sec)
	if err := b.emit("technologies/index.html", p); err != nil {
		return err
	}

	for _, l := range letters {
		rel := "technologies/az/" + l + "/index.html"
		lp := b.newPage(rel, "Technologies: "+letterLabel(l), "Directory")
		lp.Sections = append(lp.Sections, section{Title: "By letter", Chips: prefixChips(chips, "../../../technologies/")})
		ts := append([]*tech(nil), byLetter[l]...)
		sort.SliceStable(ts, func(i, j int) bool { return strings.ToLower(ts[i].name) < strings.ToLower(ts[j].name) })
		sec := section{Title: fmt.Sprintf("%d technologies", len(ts)), Heads: heads}
		for _, t := range ts {
			sec.Rows = append(sec.Rows, techRow(lp.Base, t))
		}
		lp.Sections = append(lp.Sections, sec)
		if err := b.emit(rel, lp); err != nil {
			return err
		}
	}
	// chips of the index page point into az/, the others are written with their own base
	for _, t := range listed {
		if err := b.writeTech(t); err != nil {
			return err
		}
	}
	return nil
}

func prefixChips(c []cell, prefix string) []cell {
	out := make([]cell, len(c))
	for i, x := range c {
		x.Href = prefix + x.Href
		out[i] = x
	}
	return out
}

func (b *builder) writeTech(t *tech) error {
	first := func(p *page) {
		p.Facts = append(p.Facts, fact{"Sites", fmt.Sprintf("%d (%s of the sites reached)", len(t.sites), share(len(t.sites), b.reached))})
		if t.vendor != "" {
			p.Facts = append(p.Facts, fact{"Vendor", t.vendor})
		}
		if len(t.cats) > 0 {
			var chips []cell
			for _, c := range t.cats {
				chips = append(chips, cell{Text: c, Href: p.Base + "categories/" + b.catDirs[c] + "/index.html"})
			}
			p.Sections = append(p.Sections, section{Title: "Categories", Chips: chips})
		}
		if len(t.versions) > 0 {
			type vc struct {
				v string
				n int
			}
			var vs []vc
			for v, n := range t.versions {
				vs = append(vs, vc{v, n})
			}
			sort.Slice(vs, func(i, j int) bool {
				if vs[i].n != vs[j].n {
					return vs[i].n > vs[j].n
				}
				return vs[i].v < vs[j].v
			})
			note := ""
			if len(vs) > 10 {
				note = fmt.Sprintf("The 10 most common of %d versions seen.", len(vs))
				vs = vs[:10]
			}
			sec := section{Title: "Versions seen", Note: note, Heads: []string{"Version", "Sites"}}
			for _, v := range vs {
				sec.Rows = append(sec.Rows, []cell{{Text: v.v}, num(v.n)})
			}
			p.Sections = append(p.Sections, sec)
		}
	}
	return b.paged(t.dir, t.name, "Technology", "", t.sites, first)
}

// writeProviders writes the page that counts sites under the platform their technologies belong
// to. A site counts once per platform. It is built from every technology seen, not only the ones
// with a page, and it holds counts only: no site is named on it.
func (b *builder) writeProviders(_ []*tech) error {
	type row struct {
		name  string
		techs []string
		sites map[int]bool
	}
	byName := map[string]*row{}
	all := map[int]bool{}
	for _, t := range b.techs {
		name, ok := providers.Of(t.slug)
		if !ok || len(t.signal) == 0 {
			continue
		}
		r := byName[name]
		if r == nil {
			r = &row{name: name, sites: map[int]bool{}}
			byName[name] = r
		}
		r.techs = append(r.techs, t.name)
		for _, i := range t.signal {
			r.sites[i] = true
			all[i] = true
		}
	}
	rows := make([]*row, 0, len(byName))
	for _, r := range byName {
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if len(rows[i].sites) != len(rows[j].sites) {
			return len(rows[i].sites) > len(rows[j].sites)
		}
		return rows[i].name < rows[j].name
	})

	p := b.newPage("providers/index.html", "Providers", "Directory")
	p.Lead = fmt.Sprintf("%d platforms seen on %d sites (%s of the sites reached). A site counts once per platform. "+
		"These are signals: a header, a cookie, a domain name or a file path. They do not say where the application runs, "+
		"because a site can sit behind a proxy or be served from another platform. DNS records, Content-Security-Policy "+
		"entries and cache or CDN headers do not count as a signal.", len(rows), len(all), share(len(all), b.reached))
	sec := section{Title: "Platforms", Heads: []string{"Provider", "Technologies", "Sites", "Share"}}
	for _, r := range rows {
		sort.Strings(r.techs)
		sec.Rows = append(sec.Rows, []cell{{Text: r.name}, {Text: strings.Join(dedupe(r.techs), ", ")}, num(len(r.sites)), {Text: share(len(r.sites), b.reached), Num: true}})
	}
	if len(rows) == 0 {
		p.Lead = "No platform of the catalogue was seen on the sites of this build."
	}
	p.Sections = append(p.Sections, sec)
	b.sum.Providers = len(rows)
	return b.emit("providers/index.html", p)
}

func (b *builder) writeCategories(listed []*tech) error {
	byCat := b.byCat
	names := make([]string, 0, len(byCat))
	for c := range byCat {
		names = append(names, c)
	}
	sort.Slice(names, func(i, j int) bool {
		if b.catSites[names[i]] != b.catSites[names[j]] {
			return b.catSites[names[i]] > b.catSites[names[j]]
		}
		return names[i] < names[j]
	})
	dirs := b.catDirs
	p := b.newPage("categories/index.html", "Categories", "Directory")
	p.Lead = fmt.Sprintf("%d categories. A site is counted once per category, however many of its technologies belong to it.", len(names))
	sec := section{Title: "Categories", Heads: []string{"Category", "Technologies", "Sites"}}
	for _, c := range names {
		sec.Rows = append(sec.Rows, []cell{{Text: c, Href: p.Base + "categories/" + dirs[c] + "/index.html"}, num(len(byCat[c])), num(b.catSites[c])})
	}
	p.Sections = append(p.Sections, sec)
	if err := b.emit("categories/index.html", p); err != nil {
		return err
	}
	b.sum.Categories = len(names)
	for _, c := range names {
		rel := "categories/" + dirs[c] + "/index.html"
		cp := b.newPage(rel, c, "Category")
		cp.Facts = []fact{{"Sites", fmt.Sprintf("%d (%s of the sites reached)", b.catSites[c], share(b.catSites[c], b.reached))}}
		ts := byCat[c]
		sort.SliceStable(ts, func(i, j int) bool {
			if len(ts[i].sites) != len(ts[j].sites) {
				return len(ts[i].sites) > len(ts[j].sites)
			}
			return strings.ToLower(ts[i].name) < strings.ToLower(ts[j].name)
		})
		s := section{Title: fmt.Sprintf("Technologies (%d)", len(ts)), Heads: []string{"Technology", "Vendor", "Sites", "Share"}}
		for _, t := range ts {
			s.Rows = append(s.Rows, []cell{{Text: t.name, Href: cp.Base + t.dir + "/index.html"}, {Text: t.vendor}, num(len(t.sites)), {Text: share(len(t.sites), b.reached), Num: true}})
		}
		cp.Sections = append(cp.Sections, s)
		if err := b.emit(rel, cp); err != nil {
			return err
		}
	}
	return nil
}

func (b *builder) writeSites(_ []*tech) error {
	byLetter := map[string][]int{}
	for i, s := range b.sites {
		byLetter[s.letter] = append(byLetter[s.letter], i)
	}
	letters := sortedLettersInt(byLetter)
	var chips []cell
	for _, l := range letters {
		chips = append(chips, cell{Text: fmt.Sprintf("%s (%d)", letterLabel(l), len(byLetter[l])), Href: "sites/" + l + "/index.html"})
	}
	p := b.newPage("sites/index.html", "Sites", "Directory")
	p.Lead = fmt.Sprintf("%d sites, grouped by the first letter of the domain.", len(b.sites))
	p.Sections = append(p.Sections, section{Title: "By letter", Chips: prefixChips(chips, p.Base)})
	if err := b.emit("sites/index.html", p); err != nil {
		return err
	}
	for _, l := range letters {
		l := l
		err := b.paged("sites/"+l, "Sites: "+letterLabel(l), "Directory", "", byLetter[l], func(p *page) {
			p.Sections = append(p.Sections, section{Title: "By letter", Chips: prefixChips(chips, p.Base)})
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (b *builder) writeTLDs(_ []*tech) error {
	by := map[string][]int{}
	for i, s := range b.sites {
		by[s.tld] = append(by[s.tld], i)
	}
	names := make([]string, 0, len(by))
	for t := range by {
		names = append(names, t)
	}
	sort.Slice(names, func(i, j int) bool {
		if len(by[names[i]]) != len(by[names[j]]) {
			return len(by[names[i]]) > len(by[names[j]])
		}
		return names[i] < names[j]
	})
	dirs := map[string]string{}
	used := map[string]bool{}
	for _, t := range names {
		dirs[t] = uniq(used, safeName(t))
	}
	b.sum.TLDs = len(names)
	p := b.newPage("tld/index.html", "Top-level domains", "Directory")
	p.Lead = "Sites grouped by the last label of the domain."
	sec := section{Title: fmt.Sprintf("%d top-level domains", len(names)), Heads: []string{"TLD", "Sites"}}
	for _, t := range names {
		sec.Rows = append(sec.Rows, []cell{{Text: "." + t, Href: p.Base + "tld/" + dirs[t] + "/index.html"}, num(len(by[t]))})
	}
	p.Sections = append(p.Sections, sec)
	if err := b.emit("tld/index.html", p); err != nil {
		return err
	}
	for _, t := range names {
		if err := b.paged("tld/"+dirs[t], "Sites under ."+t, "Top-level domain", "", by[t], nil); err != nil {
			return err
		}
	}
	return nil
}

func (b *builder) writeStats(_ []*tech) error {
	var nav []statspage.NavLink
	for _, n := range b.navLinks("") {
		nav = append(nav, statspage.NavLink{Label: n.Text, Href: n.Href})
	}
	var buf bytes.Buffer
	if err := statspage.Render(&buf, b.opt.Stats, statspage.Options{Title: b.opt.Title + ": statistics", Nav: nav}); err != nil {
		return err
	}
	return b.write("stats.html", buf.Bytes())
}

func (b *builder) writeMethod(_ []*tech) error {
	st := b.opt.Stats
	p := b.newPage("method.html", "Method", "About the data")
	p.Paras = []string{
		"The sites come from a crawler (owfscan bot). It reads the home page of each domain only, makes GET requests only, honours robots.txt, spaces its requests and skips domains on the block lists its operator chose.",
		"A technology is listed when a rule of the registry matched something the home page or its response showed. It means detected on the home page, never used by the site. Several rules that agree do not raise the confidence of a detection: the value shown is the lowest explicit one of the rules.",
		"The sample is the domains the crawler was given and the domains it found by following links, not the web. Percentages describe the sample and are shares of the sites that answered with a 2xx status.",
		"Nothing here is a verdict on a site: no grade, no secure or insecure, no single score. Lists and counts are observations.",
	}
	if !b.opt.Sites {
		p.Paras = append(p.Paras, "This build has no page for single sites: it shows aggregates and lists of domains only.")
	}
	p.Facts = []fact{
		{"Sites listed", fmt.Sprint(st.Sites.Listed)}, {"Scanned", fmt.Sprint(st.Sites.Scanned)}, {"Reached (2xx)", fmt.Sprint(st.Sites.Reached)},
		{"Failed", fmt.Sprint(st.Sites.Failed)}, {"Pending", fmt.Sprint(st.Sites.Pending)},
	}
	if st.List != "" {
		p.Facts = append(p.Facts, fact{"List", st.List})
	}
	if st.Scanner != "" {
		p.Facts = append(p.Facts, fact{"Scanner", st.Scanner})
	}
	if len(st.Registry.Sources) > 0 {
		p.Facts = append(p.Facts, fact{"Rule sources", strings.Join(st.Registry.Sources, ", ")})
	}
	if st.Registry.ContentSHA256 != "" {
		p.Facts = append(p.Facts, fact{"Registry SHA-256", st.Registry.ContentSHA256})
	}
	if b.sum.Unreadable > 0 {
		p.Facts = append(p.Facts, fact{"Results not readable", fmt.Sprint(b.sum.Unreadable)})
	}
	if b.sum.NotListed > 0 {
		p.Facts = append(p.Facts, fact{"Technologies without a page", fmt.Sprintf("%d (seen on fewer than %d sites)", b.sum.NotListed, b.opt.MinSites)})
	}
	return b.emit("method.html", p)
}

func (b *builder) writeIndex(listed []*tech) error {
	st := b.opt.Stats
	p := b.newPage("index.html", b.opt.Title, "Home")
	p.Lead = "What the home pages of a set of sites show about the technologies behind them."
	p.Facts = []fact{
		{"Sites scanned", fmt.Sprint(st.Sites.Scanned)}, {"Reached (2xx)", fmt.Sprint(st.Sites.Reached)},
		{"Technologies", fmt.Sprint(len(listed))}, {"Categories", fmt.Sprint(b.sum.Categories)},
		{"Top-level domains", fmt.Sprint(b.sum.TLDs)},
	}
	top := listed
	if len(top) > 20 {
		top = top[:20]
	}
	sec := section{Title: "Most used technologies", Heads: []string{"Technology", "Sites", "Share"}}
	for _, t := range top {
		sec.Rows = append(sec.Rows, []cell{{Text: t.name, Href: t.dir + "/index.html"}, num(len(t.sites)), {Text: share(len(t.sites), b.reached), Num: true}})
	}
	p.Sections = append(p.Sections, section{Title: "Browse", Chips: b.navLinks("")[1:]}, sec)
	return b.emit("index.html", p)
}

func sortedLetters(m map[string][]*tech) []string {
	var l []string
	for k := range m {
		l = append(l, k)
	}
	return orderLetters(l)
}

func sortedLettersInt(m map[string][]int) []string {
	var l []string
	for k := range m {
		l = append(l, k)
	}
	return orderLetters(l)
}

// orderLetters puts 0-9 first, the letters in order, then other.
func orderLetters(l []string) []string {
	rank := func(s string) string {
		switch s {
		case "0-9":
			return "0"
		case "other":
			return "~"
		}
		return s
	}
	sort.Slice(l, func(i, j int) bool { return rank(l[i]) < rank(l[j]) })
	return l
}
