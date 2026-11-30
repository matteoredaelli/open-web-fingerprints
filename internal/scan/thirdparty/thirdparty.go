// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package thirdparty summarises the other domains a scanned site loads resources from.
//
// It is a function of a scan result: the links the pages already carry (script, frame,
// style sheet, image, form) are grouped by registrable domain. No request is made. What a
// script loads later, or what the browser requested, is not in the links and so not here.
//
// A domain is attributed to the detected technologies whose evidence names it (a rule that
// matched a script at that domain), which needs no data beyond the registry. A domain can
// also be marked with the lists the user supplies; the project ships none, because the
// well-known category lists carry licences (non-commercial, share-alike) that this project's
// GPL-3.0-or-later cannot pass on, and choosing a list is a decision of whoever runs the scan.
package thirdparty

import (
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/bot/blocklist"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// Kinds of resource, as written in ThirdParty.Resources.
const (
	KindScript     = "script"
	KindFrame      = "frame"
	KindStylesheet = "stylesheet"
	KindImage      = "image"
	KindPreload    = "preload"
	KindPreconnect = "preconnect"
	KindForm       = "form"
)

// minNameLen is the shortest domain that is searched for in the evidence of a technology:
// a shorter one would match by accident.
const minNameLen = 4

// Lists are the user's lists of domains. The zero value, and nil, know no domain.
type Lists struct{ f *blocklist.Filter }

// NewLists returns an empty set of lists.
func NewLists() *Lists {
	// Every category is "excluded" so that the filter reports a hit for any of them: here a
	// list only labels a domain, nothing is refused.
	f, _ := blocklist.New(blocklist.Categories)
	return &Lists{f: f}
}

// Add reads a list in one of the formats of package blocklist (hosts, domains, adblock) and
// returns what the parser saw. The name must be unique and the category one of
// blocklist.Categories.
func (l *Lists) Add(name, category, format string, r io.Reader) (blocklist.Stats, error) {
	rules, st, err := blocklist.Parse(format, r)
	if err != nil {
		return st, err
	}
	return st, l.f.Add(name, category, rules)
}

// Len is the number of lists.
func (l *Lists) Len() int {
	if l == nil || l.f == nil {
		return 0
	}
	return l.f.Len()
}

func (l *Lists) check(host string) *scan.ListHit {
	if l.Len() == 0 {
		return nil
	}
	v := l.f.Check(host)
	if !v.Blocked {
		return nil
	}
	return &scan.ListHit{List: v.List, Category: v.Category}
}

// Summarize groups the resources of a result by third-party domain: most resources first,
// then by name. It returns nil when there are none.
func Summarize(r *scan.Result, lists *Lists) []scan.ThirdParty {
	type seenKey struct{ kind, url string }
	byDomain := map[string]*scan.ThirdParty{}
	hosts := map[string]map[string]bool{}
	seen := map[seenKey]bool{}
	for _, l := range r.Links {
		if l.Internal || l.Domain == "" {
			continue
		}
		kind := resourceKind(l)
		if kind == "" || seen[seenKey{kind, l.URL}] {
			continue
		}
		seen[seenKey{kind, l.URL}] = true
		tp := byDomain[l.Domain]
		if tp == nil {
			tp = &scan.ThirdParty{Domain: l.Domain, Resources: map[string]int{}}
			byDomain[l.Domain] = tp
			hosts[l.Domain] = map[string]bool{}
		}
		tp.Resources[kind]++
		tp.Count++
		if kind == KindScript || kind == KindFrame {
			tp.Active = true
		}
		if u, err := url.Parse(l.URL); err == nil && u.Hostname() != "" {
			hosts[l.Domain][strings.ToLower(u.Hostname())] = true
		}
	}
	if len(byDomain) == 0 {
		return nil
	}
	out := make([]scan.ThirdParty, 0, len(byDomain))
	for d, tp := range byDomain {
		for h := range hosts[d] {
			tp.Hosts = append(tp.Hosts, h)
		}
		sort.Strings(tp.Hosts)
		tp.Technologies = attributed(r, d, tp.Hosts)
		tp.Listed = lists.check(d)
		for _, h := range tp.Hosts {
			if tp.Listed != nil {
				break
			}
			tp.Listed = lists.check(h)
		}
		out = append(out, *tp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Domain < out[j].Domain
	})
	return out
}

// resourceKind says what a link is for the page, or "" when it is only a link to follow
// (an anchor, or a link element such as canonical or alternate).
func resourceKind(l scan.Link) string {
	switch l.Kind {
	case "script":
		return KindScript
	case "iframe":
		return KindFrame
	case "img", "source":
		return KindImage
	case "form":
		return KindForm
	case "link":
		rels := strings.Fields(strings.ToLower(l.Rel))
		for _, want := range []struct{ rel, kind string }{
			{"stylesheet", KindStylesheet}, {"modulepreload", KindPreload}, {"preload", KindPreload},
			{"preconnect", KindPreconnect}, {"dns-prefetch", KindPreconnect}, {"prefetch", KindPreconnect},
			{"icon", KindImage}, {"apple-touch-icon", KindImage},
		} {
			for _, rel := range rels {
				if rel == want.rel {
					return want.kind
				}
			}
		}
	}
	return ""
}

// attributed returns the names of the detected technologies whose evidence mentions the
// domain or one of its hosts, sorted.
func attributed(r *scan.Result, domain string, hosts []string) []string {
	names := append([]string{domain}, hosts...)
	var out []string
	for _, t := range r.Technologies {
		if mentions(t, names) {
			out = append(out, t.Name)
		}
	}
	sort.Strings(out)
	return out
}

func mentions(t scan.Technology, names []string) bool {
	for _, e := range t.Evidence {
		m := strings.ToLower(e.Matched)
		if m == "" {
			continue
		}
		for _, n := range names {
			if len(n) >= minNameLen && strings.Contains(m, n) {
				return true
			}
		}
	}
	return false
}

// ParseSpec reads "category=format:path", the form of the --list flag, for example
// "tracking=adblock:easyprivacy.txt". The name of the list is the file's base name.
func ParseSpec(spec string) (category, format, path string, err error) {
	cat, rest, ok := strings.Cut(spec, "=")
	if !ok {
		return "", "", "", fmt.Errorf("list %q: expected category=format:path", spec)
	}
	format, path, ok = strings.Cut(rest, ":")
	if !ok || path == "" {
		return "", "", "", fmt.Errorf("list %q: expected category=format:path", spec)
	}
	return strings.TrimSpace(cat), strings.TrimSpace(format), path, nil
}
