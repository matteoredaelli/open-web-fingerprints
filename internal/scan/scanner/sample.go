// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/web"
)

// sectionOf names the part of a site an address is in: the first segment of its path, or "/" for
// the root and for a file at the root.
func sectionOf(u *url.URL) string {
	segs := strings.FieldsFunc(u.EscapedPath(), func(r rune) bool { return r == '/' })
	if len(segs) <= 1 && (len(segs) == 0 || path.Ext(segs[0]) != "") {
		return "/"
	}
	s := strings.ToLower(segs[0])
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

// pageLike reports whether an address of the site could be a page to read: http or https, no
// query, not a file.
func pageLike(u *url.URL) bool {
	return (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.RawQuery == "" &&
		!skipExt[strings.ToLower(path.Ext(u.Path))]
}

// sampleDiverse picks up to n addresses from a sitemap so that every section of the site is
// represented: sections are visited in turn, largest first, and inside a section the addresses are
// spread evenly (not the first ones, which are often the oldest or the same template). The choice
// is deterministic. Addresses of other sites, files, the root and those already visited are skipped.
func sampleDiverse(urls []string, site string, n int, visited map[string]bool) []string {
	bySection := map[string][]string{}
	seen := map[string]bool{}
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || !pageLike(u) || web.RegistrableDomain(u.Hostname()) != site {
			continue
		}
		k := key(u)
		if visited[k] || seen[k] || strings.Trim(u.EscapedPath(), "/") == "" {
			continue
		}
		seen[k] = true
		s := sectionOf(u)
		bySection[s] = append(bySection[s], raw)
	}
	names := make([]string, 0, len(bySection))
	for s, l := range bySection {
		sort.Strings(l)
		names = append(names, s)
	}
	sort.Slice(names, func(i, j int) bool {
		if len(bySection[names[i]]) != len(bySection[names[j]]) {
			return len(bySection[names[i]]) > len(bySection[names[j]])
		}
		return names[i] < names[j]
	})
	// Per section, the order in which its addresses are taken: the middle first, then spread out.
	order := map[string][]string{}
	for _, s := range names {
		order[s] = spread(bySection[s])
	}
	var out []string
	for round := 0; len(out) < n; round++ {
		took := false
		for _, s := range names {
			if round < len(order[s]) && len(out) < n {
				out = append(out, order[s][round])
				took = true
			}
		}
		if !took {
			break
		}
	}
	return out
}

// spread orders a sorted list so that any prefix of it is spread over the list: the middle, then
// the quarters, and so on.
func spread(l []string) []string {
	out := make([]string, 0, len(l))
	taken := make([]bool, len(l))
	// Breadth first over the halves, so that early picks are far apart.
	type seg struct{ lo, hi int }
	queue := []seg{{0, len(l)}}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		if s.lo >= s.hi {
			continue
		}
		mid := (s.lo + s.hi) / 2
		if !taken[mid] {
			taken[mid] = true
			out = append(out, l[mid])
		}
		queue = append(queue, seg{s.lo, mid}, seg{mid + 1, s.hi})
	}
	return out
}

// interleave merges two lists, one from each in turn, without repeating an address.
func interleave(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if k := key(mustParse(s)); !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		if i < len(a) {
			add(a[i])
		}
		if i < len(b) {
			add(b[i])
		}
	}
	return out
}
