// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// worthItem is one observation of the "Worth a look" box. Class is bad, soon or empty (a note).
type worthItem struct{ Class, Text string }

// tpRow is one third-party domain of the "Third parties" section.
type tpRow struct {
	Domain, Resources, Technologies, List string
	Active                                bool
}

// lifecycleBadge says, for a technology card, where the version stands in its maintainers'
// calendar. All empty when there is no lifecycle.
func lifecycleBadge(l *scan.Lifecycle) (class, text, title string) {
	if l == nil {
		return "", "", ""
	}
	switch l.Status {
	case "eol":
		text, class = "end of life", "bad"
	case "security_only":
		text, class = "security fixes only", "soon"
	default:
		text, class = "supported", "ok"
	}
	title = "Release line " + l.Cycle
	if l.EOAS != "" {
		title += ", active support until " + l.EOAS
	}
	if l.EOL != "" {
		title += ", end of life " + l.EOL
	}
	if l.BehindLatest != nil && *l.BehindLatest && l.Latest != "" {
		title += ". The line has reached " + l.Latest + ", so this is not its latest release"
	}
	title += ". The maintainers' calendar, not a verdict on this site."
	return class, text, title
}

// observations lists what in a result is worth a look: facts that a calendar, a standard or the
// user's own lists mark. It is not a score and not a verdict: a missing header or an old line
// says what was seen, and the scan reads one page.
func observations(r *scan.Result) []worthItem {
	var bad, soon, note []worthItem
	for _, t := range r.Technologies {
		l := t.Lifecycle
		if l == nil {
			continue
		}
		name := strings.TrimSpace(t.Name + " " + t.Version)
		if l.BehindLatest != nil && *l.BehindLatest && l.Status != "eol" {
			note = append(note, worthItem{"", fmt.Sprintf("%s: the release line %s has reached %s.", name, l.Cycle, l.Latest)})
		}
		switch l.Status {
		case "eol":
			s := fmt.Sprintf("%s: release line %s has reached end of life", name, l.Cycle)
			if l.EOL != "" {
				s += " (" + l.EOL + ")"
			}
			bad = append(bad, worthItem{"bad", s + "."})
		case "security_only":
			s := fmt.Sprintf("%s: release line %s gets security fixes only", name, l.Cycle)
			if l.EOAS != "" {
				s += " (active support ended " + l.EOAS + ")"
			}
			soon = append(soon, worthItem{"soon", s + "."})
		}
	}
	if h := r.Host; h != nil && h.TLS != nil && !h.TLS.NotAfter.IsZero() {
		days := int(h.TLS.NotAfter.Sub(r.ScannedAt).Hours() / 24)
		switch {
		case days < 0:
			bad = append(bad, worthItem{"bad", fmt.Sprintf("The certificate expired %d days before the scan.", -days)})
		case days < 30:
			soon = append(soon, worthItem{"soon", fmt.Sprintf("The certificate has %d days left.", days)})
		}
	}
	active, listed := 0, map[string][]string{}
	for _, tp := range r.ThirdParties {
		if tp.Active {
			active++
		}
		if tp.Listed != nil {
			listed[tp.Listed.Category] = append(listed[tp.Listed.Category], tp.Domain)
		}
	}
	cats := make([]string, 0, len(listed))
	for c := range listed {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	for _, c := range cats {
		ds := listed[c]
		sort.Strings(ds)
		if len(ds) > 5 {
			ds = append(ds[:5:5], fmt.Sprintf("and %d more", len(listed[c])-5))
		}
		soon = append(soon, worthItem{"soon", fmt.Sprintf("%d third-party domains are on your %s lists: %s.", len(listed[c]), c, strings.Join(ds, ", "))})
	}
	if active > 0 {
		note = append(note, worthItem{"", fmt.Sprintf("%d third-party domains can run code in the page (a script or a frame): see Third parties.", active)})
	}
	if c := r.Checks; c != nil {
		if h := c.Headers; h != nil {
			for _, x := range h.Headers {
				if x.Status != scan.CheckMissing {
					continue
				}
				switch x.Name {
				case "strict-transport-security":
					if h.HTTPS {
						note = append(note, worthItem{"", "The first response has no Strict-Transport-Security header."})
					}
				case "content-security-policy":
					note = append(note, worthItem{"", "The first response has no Content-Security-Policy header."})
				}
			}
		}
		if m := c.Mail; m != nil && len(m.MX) > 0 && m.DMARC != nil && m.DMARC.Status == scan.CheckMissing {
			note = append(note, worthItem{"", "The domain receives mail and publishes no DMARC record."})
		}
	}
	return append(append(bad, soon...), note...)
}

// thirdPartyRows turns the third parties of a result into rows: those that can run code first.
func thirdPartyRows(r *scan.Result) []tpRow {
	tps := append([]scan.ThirdParty(nil), r.ThirdParties...)
	sort.SliceStable(tps, func(i, j int) bool { return tps[i].Active && !tps[j].Active })
	rows := make([]tpRow, 0, len(tps))
	for _, t := range tps {
		kinds := make([]string, 0, len(t.Resources))
		for k, n := range t.Resources {
			kinds = append(kinds, fmt.Sprintf("%s %d", k, n))
		}
		sort.Strings(kinds)
		row := tpRow{Domain: t.Domain, Resources: strings.Join(kinds, ", "), Technologies: strings.Join(t.Technologies, ", "), Active: t.Active}
		if t.Listed != nil {
			row.List = t.Listed.Category + ": " + t.Listed.List
		}
		rows = append(rows, row)
	}
	return rows
}

// extractView is the values one selector found on one page.
type extractView struct {
	Selector, Page string
	Values         []string
	More           int
}

// pageSays lists what the first page says about itself, as label and text. All of it is the
// site's text: the template escapes it like any other value.
func pageSays(r *scan.Result) []glance {
	if len(r.Pages) == 0 || r.Pages[0].Facts == nil {
		return nil
	}
	f := r.Pages[0].Facts
	var out []glance
	add := func(label, value string) {
		if value != "" {
			out = append(out, glance{Label: label, Value: value})
		}
	}
	add("Title", f.Title)
	add("Description", f.Description)
	add("Heading (h1)", strings.Join(f.H1, " | "))
	add("Language", f.Lang)
	if len(f.Hreflang) > 0 {
		add("Alternate languages", strings.Join(f.Hreflang, ", "))
	}
	add("Canonical", f.Canonical)
	add("Robots meta", f.RobotsMeta)
	add("Structured data", strings.Join(f.JSONLDTypes, ", "))
	if len(f.Feeds) > 0 {
		add("Feeds", strings.Join(f.Feeds, ", "))
	}
	return out
}

func extractViews(r *scan.Result) []extractView {
	var out []extractView
	for _, e := range r.Extracts {
		more := e.Total - len(e.Values)
		if more < 0 {
			more = 0
		}
		out = append(out, extractView{Selector: e.Selector, Page: e.Page, Values: e.Values, More: more})
	}
	return out
}
