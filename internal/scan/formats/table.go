// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package formats

import (
	"encoding/csv"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// Row is one detected technology of one site.
type Row struct {
	Domain string
	Status int
	Tech   scan.Technology
}

// fieldFuncs are the columns a CSV may have, by name. The first twelve are the default columns,
// in this order (CSVHeader); the others are asked for with --fields.
var fieldFuncs = map[string]func(Row) string{
	"domain":      func(r Row) string { return r.Domain },
	"http_status": func(r Row) string { return strconv.Itoa(r.Status) },
	"technology":  func(r Row) string { return r.Tech.Name },
	"slug":        func(r Row) string { return r.Tech.Slug },
	"vendor":      func(r Row) string { return r.Tech.Vendor },
	"version":     func(r Row) string { return r.Tech.Version },
	"cpe": func(r Row) string {
		if len(r.Tech.CPE) > 0 {
			return r.Tech.CPE[0]
		}
		return ""
	},
	"categories": func(r Row) string { return strings.Join(r.Tech.Categories, ";") },
	"confidence": func(r Row) string { return strconv.FormatFloat(r.Tech.Confidence, 'f', -1, 64) },
	"sources":    func(r Row) string { return strings.Join(r.Tech.Sources, ";") },
	"lifecycle_status": func(r Row) string {
		if r.Tech.Lifecycle != nil {
			return r.Tech.Lifecycle.Status
		}
		return ""
	},
	"behind_latest": func(r Row) string {
		if r.Tech.Lifecycle != nil && r.Tech.Lifecycle.BehindLatest != nil {
			return strconv.FormatBool(*r.Tech.Lifecycle.BehindLatest)
		}
		return ""
	},
	// The advisory columns are empty when no vulnerabilities file was used or the file did not
	// cover the technology; "0" means it was consulted and no advisory names the version.
	"advisories": func(r Row) string {
		if a := r.Tech.Advisories; a != nil {
			return strconv.Itoa(len(a.Listed))
		}
		return ""
	},
	"advisories_unclear": func(r Row) string {
		if a := r.Tech.Advisories; a != nil {
			return strconv.Itoa(a.Unclear)
		}
		return ""
	},
	"known_exploited": func(r Row) string {
		if a := r.Tech.Advisories; a != nil {
			return strconv.Itoa(kevCount(a))
		}
		return ""
	},
	// max_cvss is the highest base score among the assessments the feeds carry, whichever CVSS
	// version or source gave it. It is the feed's number, not a judgement of the site.
	"max_cvss": func(r Row) string {
		if m, ok := maxCVSS(r.Tech.Advisories); ok {
			return strconv.FormatFloat(m, 'f', -1, 64)
		}
		return ""
	},
	"advisory_ids": func(r Row) string {
		var ids []string
		if a := r.Tech.Advisories; a != nil {
			for _, x := range a.Listed {
				ids = append(ids, x.ID)
			}
		}
		return strings.Join(ids, ";")
	},
	"pages": func(r Row) string {
		if r.Tech.Pages > 0 {
			return strconv.Itoa(r.Tech.Pages)
		}
		return ""
	},
}

// FieldNames lists the column names, default ones first.
func FieldNames() []string {
	out := append([]string(nil), CSVHeader...)
	var more []string
	for n := range fieldFuncs {
		if !contains(CSVHeader, n) {
			more = append(more, n)
		}
	}
	sort.Strings(more)
	return append(out, more...)
}

// ParseFields turns "domain,technology,version" into column names; an empty string is the
// default columns.
func ParseFields(s string) ([]string, error) {
	if strings.TrimSpace(s) == "" {
		return append([]string(nil), CSVHeader...), nil
	}
	var out []string
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if _, ok := fieldFuncs[f]; !ok {
			return nil, fmt.Errorf("unknown field %q (known: %s)", f, strings.Join(FieldNames(), ", "))
		}
		out = append(out, f)
	}
	return out, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func kevCount(a *scan.Advisories) int {
	n := 0
	for _, x := range a.Listed {
		if x.KnownExploited {
			n++
		}
	}
	return n
}

func maxCVSS(a *scan.Advisories) (float64, bool) {
	if a == nil {
		return 0, false
	}
	best, ok := 0.0, false
	for _, x := range a.Listed {
		for _, s := range x.Severity {
			if !ok || s.BaseScore > best {
				best, ok = s.BaseScore, true
			}
		}
	}
	return best, ok
}

// Sort keys of a table. They are orderings of rows by values that are in the columns; none is
// a measure of how secure a site is.
const (
	SortDomain     = "domain"
	SortTechnology = "technology"
	SortCVSS       = "cvss" // highest feed CVSS first
	SortKEV        = "kev"  // most CVEs in CISA KEV first, then highest feed CVSS
)

// Table writes technology rows as CSV with chosen columns, a filter and an order.
type Table struct {
	w       *csv.Writer
	fields  []string
	filter  Filter
	sortBy  string
	generic bool
	rows    []Row
	header  bool
}

// NewTable makes a table. fields come from ParseFields. With sortBy "domain" (or empty) rows
// are written as they come (a batch is read in domain order); other orders keep all rows
// until Close.
func NewTable(w *csv.Writer, fields []string, f Filter, sortBy string, includeGeneric bool) (*Table, error) {
	switch sortBy {
	case "", SortDomain, SortTechnology, SortCVSS, SortKEV:
	default:
		return nil, fmt.Errorf("--sort must be domain, technology, cvss or kev")
	}
	if sortBy == "" {
		sortBy = SortDomain
	}
	return &Table{w: w, fields: fields, filter: f, sortBy: sortBy, generic: includeGeneric}, nil
}

// Add takes the technologies of a result that pass the filter.
func (t *Table) Add(domain string, status int, res *scan.Result) error {
	for _, tech := range res.Technologies {
		if tech.Generic && !t.generic {
			continue
		}
		if !t.filter.Technology(tech) {
			continue
		}
		r := Row{Domain: domain, Status: status, Tech: tech}
		if t.sortBy == SortDomain {
			if err := t.write(r); err != nil {
				return err
			}
			continue
		}
		t.rows = append(t.rows, r)
	}
	return nil
}

// Close writes the rows that were kept for sorting, and the header if nothing was written.
func (t *Table) Close() error {
	if t.sortBy != SortDomain {
		sort.SliceStable(t.rows, func(i, j int) bool { return less(t.sortBy, t.rows[i], t.rows[j]) })
		for _, r := range t.rows {
			if err := t.write(r); err != nil {
				return err
			}
		}
	}
	if err := t.writeHeader(); err != nil {
		return err
	}
	t.w.Flush()
	return t.w.Error()
}

func (t *Table) writeHeader() error {
	if t.header {
		return nil
	}
	t.header = true
	return t.w.Write(t.fields)
}

func (t *Table) write(r Row) error {
	if err := t.writeHeader(); err != nil {
		return err
	}
	row := make([]string, len(t.fields))
	for i, f := range t.fields {
		row[i] = safeCell(fieldFuncs[f](r))
	}
	return t.w.Write(row)
}

func less(by string, a, b Row) bool {
	switch by {
	case SortCVSS, SortKEV:
		if by == SortKEV {
			ka, kb := kevOf(a), kevOf(b)
			if ka != kb {
				return ka > kb
			}
		}
		ma, oka := maxCVSS(a.Tech.Advisories)
		mb, okb := maxCVSS(b.Tech.Advisories)
		if oka != okb {
			return oka
		}
		if ma != mb {
			return ma > mb
		}
	case SortTechnology:
		if x, y := strings.ToLower(a.Tech.Name), strings.ToLower(b.Tech.Name); x != y {
			return x < y
		}
	}
	if a.Domain != b.Domain {
		return a.Domain < b.Domain
	}
	return strings.ToLower(a.Tech.Name) < strings.ToLower(b.Tech.Name)
}

func kevOf(r Row) int {
	if r.Tech.Advisories == nil {
		return 0
	}
	return kevCount(r.Tech.Advisories)
}
