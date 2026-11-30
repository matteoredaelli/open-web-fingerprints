// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package cluster groups the sites of a batch that share something only their owner would
// normally share: an analytics, advertising or tag account, or the organization named in the
// certificate. Two sites in a group are linked by evidence, not proved to have the same owner.
// The output names sites, so it is site-level data: it is never part of the statistics.
package cluster

import (
	"sort"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/web"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// DefaultMaxKeySites is the most sites a key may be on before it is ignored as too common to say
// anything (a shared certificate organization of a hosting company, for example).
const DefaultMaxKeySites = 25

// KeysOf returns the keys of one result.
func KeysOf(r *scan.Result) []string {
	seen := map[string]bool{}
	var keys []string
	add := func(k string) {
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	for _, id := range r.Identifiers {
		add(id.Kind + " " + id.Value)
	}
	if r.Host != nil && r.Host.TLS != nil {
		if o := web.CertOrganization(r.Host.TLS.Subject); o != "" {
			add("certificate organization " + o)
		}
	}
	return keys
}

// Site is a site and its keys.
type Site struct {
	Domain string
	Keys   []string
}

// Shared is a key and how many sites of the cluster have it.
type Shared struct {
	Key   string `json:"key"`
	Sites int    `json:"sites"`
}

// Cluster is a group of sites linked, directly or through others, by shared keys.
type Cluster struct {
	Sites  []string `json:"sites"`
	Shared []Shared `json:"shared"`
}

// Result is the grouping.
type Result struct {
	Sites    int       `json:"sites"`
	Linked   int       `json:"linked_sites"`
	Ignored  []Shared  `json:"ignored_keys"`
	Clusters []Cluster `json:"clusters"`
}

// Build groups the sites. A key on one site links nothing; a key on more than maxKeySites sites
// is ignored and listed. Clusters smaller than minSize are left out. Largest first.
func Build(sites []Site, maxKeySites, minSize int) *Result {
	if maxKeySites <= 0 {
		maxKeySites = DefaultMaxKeySites
	}
	if minSize < 2 {
		minSize = 2
	}
	byKey := map[string][]int{}
	for i, s := range sites {
		for _, k := range s.Keys {
			byKey[k] = append(byKey[k], i)
		}
	}
	parent := make([]int, len(sites))
	for i := range parent {
		parent[i] = i
	}
	find := func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	out := &Result{Sites: len(sites), Ignored: []Shared{}, Clusters: []Cluster{}}
	used := map[string]bool{}
	for k, idx := range byKey {
		switch {
		case len(idx) < 2:
		case len(idx) > maxKeySites:
			out.Ignored = append(out.Ignored, Shared{Key: k, Sites: len(idx)})
		default:
			used[k] = true
			for _, i := range idx[1:] {
				parent[find(i)] = find(idx[0])
			}
		}
	}
	groups := map[int][]int{}
	for i := range sites {
		groups[find(i)] = append(groups[find(i)], i)
	}
	for _, g := range groups {
		if len(g) < minSize {
			continue
		}
		c := Cluster{}
		count := map[string]int{}
		for _, i := range g {
			c.Sites = append(c.Sites, sites[i].Domain)
			for _, k := range sites[i].Keys {
				if used[k] {
					count[k]++
				}
			}
		}
		sort.Strings(c.Sites)
		for k, n := range count {
			if n >= 2 {
				c.Shared = append(c.Shared, Shared{Key: k, Sites: n})
			}
		}
		sort.Slice(c.Shared, func(i, j int) bool {
			if c.Shared[i].Sites != c.Shared[j].Sites {
				return c.Shared[i].Sites > c.Shared[j].Sites
			}
			return c.Shared[i].Key < c.Shared[j].Key
		})
		out.Linked += len(c.Sites)
		out.Clusters = append(out.Clusters, c)
	}
	sort.Slice(out.Clusters, func(i, j int) bool {
		if len(out.Clusters[i].Sites) != len(out.Clusters[j].Sites) {
			return len(out.Clusters[i].Sites) > len(out.Clusters[j].Sites)
		}
		return out.Clusters[i].Sites[0] < out.Clusters[j].Sites[0]
	})
	sort.Slice(out.Ignored, func(i, j int) bool { return out.Ignored[i].Key < out.Ignored[j].Key })
	return out
}
