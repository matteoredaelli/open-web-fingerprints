// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package diff compares two scan results of the same target: what appeared, what went away and
// what changed. It reads results only; nothing is fetched. A difference is a fact about two
// observations, not a judgement: a changed version can be an upgrade, a downgrade or a different
// server answering.
package diff

import (
	"fmt"
	"sort"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// Change kinds.
const (
	Added   = "added"
	Removed = "removed"
	Changed = "changed"
)

// Change is one difference.
type Change struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// Section groups the changes of one part of the result.
type Section struct {
	Title   string   `json:"title"`
	Changes []Change `json:"changes"`
}

// Side says which result a side of the comparison is.
type Side struct {
	URL       string `json:"url"`
	ScannedAt string `json:"scanned_at"`
	Registry  string `json:"registry,omitempty"`
}

// Diff is the comparison.
type Diff struct {
	Before   Side      `json:"before"`
	After    Side      `json:"after"`
	Sections []Section `json:"sections"`
	// Total counts all changes.
	Total int `json:"total"`
	// Notes say what makes the comparison less direct (another registry, another target).
	Notes []string `json:"notes,omitempty"`
}

// Compare compares two results. The registry of each may differ: then technologies that one
// registry knows and the other does not show up as added or removed, and a note says so.
func Compare(a, b *scan.Result) *Diff {
	d := &Diff{
		Before: Side{URL: a.Target.URL, ScannedAt: a.ScannedAt.Format("2006-01-02 15:04:05Z"), Registry: a.Registry.ContentSHA256},
		After:  Side{URL: b.Target.URL, ScannedAt: b.ScannedAt.Format("2006-01-02 15:04:05Z"), Registry: b.Registry.ContentSHA256},
	}
	if a.Target.RegistrableDomain != b.Target.RegistrableDomain {
		d.Notes = append(d.Notes, fmt.Sprintf("the two results are of different domains (%s and %s)", a.Target.RegistrableDomain, b.Target.RegistrableDomain))
	}
	if a.Registry.ContentSHA256 != b.Registry.ContentSHA256 {
		d.Notes = append(d.Notes, "the results were made with different registries: a technology may appear or go away because of the rules, not the site")
	}
	add := func(title string, c []Change) {
		if len(c) > 0 {
			d.Sections = append(d.Sections, Section{Title: title, Changes: c})
			d.Total += len(c)
		}
	}
	add("Technologies", techChanges(a, b))
	add("Domain signals", signalChanges(a, b))
	add("Identifiers", setChanges(identifiers(a), identifiers(b)))
	add("Third parties", setChanges(thirdParties(a), thirdParties(b)))
	add("Linked domains", setChanges(domains(a), domains(b)))
	add("Page", valueChanges(pageValues(a), pageValues(b)))
	add("Host", valueChanges(hostValues(a), hostValues(b)))
	add("Checks", valueChanges(checkValues(a), checkValues(b)))
	return d
}

func techKey(t scan.Technology) string {
	if t.ID != "" {
		return t.ID
	}
	return t.Name
}

func techChanges(a, b *scan.Result) []Change {
	am, bm := map[string]scan.Technology{}, map[string]scan.Technology{}
	for _, t := range a.Technologies {
		am[techKey(t)] = t
	}
	for _, t := range b.Technologies {
		bm[techKey(t)] = t
	}
	var out []Change
	for k, t := range am {
		u, ok := bm[k]
		switch {
		case !ok:
			out = append(out, Change{Kind: Removed, Name: t.Name, Before: t.Version})
		case t.Version != u.Version:
			out = append(out, Change{Kind: Changed, Name: t.Name, Before: orNone(t.Version), After: orNone(u.Version)})
		case status(t) != status(u):
			out = append(out, Change{Kind: Changed, Name: t.Name + " (support status)", Before: status(t), After: status(u)})
		}
	}
	for k, u := range bm {
		if _, ok := am[k]; !ok {
			out = append(out, Change{Kind: Added, Name: u.Name, After: u.Version})
		}
	}
	return sorted(out)
}

func status(t scan.Technology) string {
	if t.Lifecycle == nil {
		return ""
	}
	return t.Lifecycle.Status
}

func signalChanges(a, b *scan.Result) []Change {
	set := func(r *scan.Result) map[string]string {
		m := map[string]string{}
		for _, t := range r.DomainSignals {
			m[t.Name] = t.Version
		}
		return m
	}
	return setChanges(set(a), set(b))
}

func identifiers(r *scan.Result) map[string]string {
	m := map[string]string{}
	for _, id := range r.Identifiers {
		m[id.Kind+" "+id.Value] = ""
	}
	return m
}

func thirdParties(r *scan.Result) map[string]string {
	m := map[string]string{}
	for _, t := range r.ThirdParties {
		v := "image or style only"
		if t.Active {
			v = "runs code"
		}
		m[t.Domain] = v
	}
	return m
}

func domains(r *scan.Result) map[string]string {
	m := map[string]string{}
	for _, d := range r.Domains {
		if !d.Internal {
			m[d.Domain] = ""
		}
	}
	return m
}

// setChanges reports names present on one side only; a value that differs is a change.
func setChanges(a, b map[string]string) []Change {
	var out []Change
	for k, v := range a {
		w, ok := b[k]
		switch {
		case !ok:
			out = append(out, Change{Kind: Removed, Name: k, Before: v})
		case v != w:
			out = append(out, Change{Kind: Changed, Name: k, Before: v, After: w})
		}
	}
	for k, w := range b {
		if _, ok := a[k]; !ok {
			out = append(out, Change{Kind: Added, Name: k, After: w})
		}
	}
	return sorted(out)
}

// valueChanges compares named single values; a value absent on one side is added or removed.
func valueChanges(a, b map[string]string) []Change { return setChanges(a, b) }

func pageValues(r *scan.Result) map[string]string {
	m := map[string]string{}
	if len(r.Pages) == 0 {
		return m
	}
	p := r.Pages[0]
	m["status"] = fmt.Sprint(p.Status)
	m["final URL"] = p.FinalURL
	m["protocol"] = p.Proto
	m["content coding"] = p.Encoding
	if f := p.Facts; f != nil {
		m["title"], m["description"], m["language"], m["canonical"] = f.Title, f.Description, f.Lang, f.Canonical
		m["h1"] = strings.Join(f.H1, " | ")
		m["structured data"] = strings.Join(f.JSONLDTypes, ", ")
		m["feeds"] = strings.Join(f.Feeds, ", ")
		m["alternate languages"] = strings.Join(f.Hreflang, ", ")
	}
	if h := p.Hygiene; h != nil {
		m["images without alt"] = fmt.Sprint(h.Images.NoAlt)
		m["scripts"] = fmt.Sprint(h.Scripts.Total)
		m["third-party scripts"] = fmt.Sprint(h.Scripts.ThirdParty)
		m["third-party scripts with integrity"] = fmt.Sprint(h.Scripts.ThirdPartySRI)
		m["http resources on https page"] = fmt.Sprint(h.MixedContent)
		m["forms"] = fmt.Sprint(len(h.Forms))
	}
	for k, v := range m {
		if v == "" {
			delete(m, k)
		}
	}
	return m
}

func hostValues(r *scan.Result) map[string]string {
	m := map[string]string{}
	if r.Host == nil {
		return m
	}
	h := r.Host
	ips := append([]string(nil), h.IPs...)
	sort.Strings(ips)
	m["addresses"] = strings.Join(ips, ", ")
	for _, a := range h.ASN {
		m["network "+a.IP] = fmt.Sprintf("AS%d %s", a.ASN, a.Org)
	}
	for k, v := range h.DNS {
		vs := append([]string(nil), v...)
		sort.Strings(vs)
		m["dns "+k] = strings.Join(vs, ", ")
	}
	if t := h.TLS; t != nil {
		m["tls version"], m["certificate issuer"], m["certificate subject"] = t.Version, t.Issuer, t.Subject
		if !t.NotAfter.IsZero() {
			m["certificate expires"] = t.NotAfter.Format("2006-01-02")
		}
	}
	for k, v := range m {
		if v == "" {
			delete(m, k)
		}
	}
	return m
}

func checkValues(r *scan.Result) map[string]string {
	m := map[string]string{}
	c := r.Checks
	if c == nil {
		return m
	}
	if h := c.Headers; h != nil {
		for _, x := range h.Headers {
			m["header "+x.Name] = x.Status
		}
	}
	if p := c.Policies; p != nil {
		if p.SecurityTxt != nil {
			m["security.txt"] = p.SecurityTxt.Status
		}
		if p.Robots != nil {
			m["robots.txt blocks AI crawlers"] = fmt.Sprint(p.Robots.AIBlocked)
		}
	}
	if mail := c.Mail; mail != nil {
		if mail.SPF != nil {
			m["SPF"] = mail.SPF.All
		}
		if mail.DMARC != nil {
			m["DMARC policy"] = mail.DMARC.Policy
		}
	}
	if f := c.Files; f != nil {
		if s := f.Sitemap; s != nil && s.Present {
			m["sitemap URLs"] = fmt.Sprint(s.URLs)
		}
		for n, x := range map[string]*scan.FileCheck{"ads.txt": f.AdsTxt, "llms.txt": f.LLMsTxt, "humans.txt": f.Humans} {
			if x != nil {
				m[n] = fmt.Sprint(x.Present)
			}
		}
	}
	if d := c.Delivery; d != nil {
		if d.HTTP != nil {
			m["http:// leads to https"] = fmt.Sprint(d.HTTP.ToHTTPS)
		}
		m["compression"], m["better compression"] = d.Compression, d.Better
		m["IPv6"] = fmt.Sprint(d.IPv6)
	}
	for k, v := range m {
		if v == "" {
			delete(m, k)
		}
	}
	return m
}

func orNone(s string) string {
	if s == "" {
		return "(no version)"
	}
	return s
}

func sorted(c []Change) []Change {
	order := map[string]int{Added: 0, Removed: 1, Changed: 2}
	sort.Slice(c, func(i, j int) bool {
		if order[c[i].Kind] != order[c[j].Kind] {
			return order[c[i].Kind] < order[c[j].Kind]
		}
		return c[i].Name < c[j].Name
	})
	return c
}
