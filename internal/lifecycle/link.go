// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package lifecycle

import (
	"fmt"
	"sort"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/internal/domain"
)

// Decisions are a reviewer's choices, kept apart from the data so that a refresh
// does not lose them. The key is the product (the file name upstream). The
// value is the slug of the technology it belongs to, or "" to say that it
// belongs to none (an operating system that the registry names like a web
// product, say) and must never be linked.
type Decisions map[string]string

// Result is the outcome of linking.
type Result struct {
	// Products are the linked products, sorted by product.
	Products []DocProduct
	// Unmatched are the products that no technology has a CPE or a name for.
	Unmatched []string
	// Ambiguous are the products with several candidates (or a technology that another
	// product already took), with the reason. They are not linked.
	Ambiguous []string
	// Ignored are the products a reviewer decided not to link.
	Ignored []string
}

// Link joins the products to the technologies of a registry. A reviewer's decision
// wins. Otherwise a product is linked by CPE (vendor and product) and then by name,
// and only when exactly one technology fits; it never picks among several. Two
// products never share a technology: the second is reported as ambiguous.
func Link(ds *Dataset, techs []domain.Technology, dec Decisions) (*Result, error) {
	bySlug := map[string]*domain.Technology{}
	byCPE := map[string][]*domain.Technology{}
	byName := map[string][]*domain.Technology{}
	for i := range techs {
		t := &techs[i]
		bySlug[t.Slug] = t
		for _, c := range t.CPE {
			if k, ok := techCPEKey(c); ok {
				byCPE[k] = appendOnce(byCPE[k], t)
			}
		}
		for _, n := range append([]string{t.Name, t.Slug}, t.Aliases...) {
			if k := nameKey(n); k != "" {
				byName[k] = appendOnce(byName[k], t)
			}
		}
	}
	for p, slug := range dec {
		if slug != "" && bySlug[slug] == nil {
			return nil, fmt.Errorf("lifecycle: decision for %q names the technology %q, which is not in the registry", p, slug)
		}
	}

	res := &Result{}
	taken := map[string]string{} // technology ID -> product
	for _, p := range ds.Products {
		var t *domain.Technology
		how := ""
		if slug, ok := dec[p.Slug]; ok {
			if slug == "" {
				res.Ignored = append(res.Ignored, p.Slug)
				continue
			}
			t, how = bySlug[slug], MatchMap
		} else {
			var cands []*domain.Technology
			cands, how = candidates(p, byCPE, byName)
			switch {
			case len(cands) == 0:
				res.Unmatched = append(res.Unmatched, p.Slug)
				continue
			case len(cands) > 1:
				res.Ambiguous = append(res.Ambiguous, fmt.Sprintf("%s: %d technologies fit (%s)", p.Slug, len(cands), slugs(cands)))
				continue
			}
			t = cands[0]
		}
		if other, dup := taken[string(t.ID)]; dup {
			res.Ambiguous = append(res.Ambiguous, fmt.Sprintf("%s: technology %s is already linked to %s", p.Slug, t.Slug, other))
			continue
		}
		taken[string(t.ID)] = p.Slug
		res.Products = append(res.Products, docProduct(p, t, how))
	}
	sort.Slice(res.Products, func(i, j int) bool { return res.Products[i].Product < res.Products[j].Product })
	sort.Strings(res.Unmatched)
	sort.Strings(res.Ambiguous)
	sort.Strings(res.Ignored)
	return res, nil
}

// candidates tries the CPE first, then the name; a step that gives exactly one
// technology ends the search. A CPE that fits several is narrowed by the name.
func candidates(p Product, byCPE, byName map[string][]*domain.Technology) ([]*domain.Technology, string) {
	var byC []*domain.Technology
	for _, k := range p.CPE {
		for _, t := range byCPE[k] {
			byC = appendOnce(byC, t)
		}
	}
	if len(byC) == 1 {
		return byC, MatchCPE
	}
	byN := append(append([]*domain.Technology(nil), byName[nameKey(p.Name)]...), byName[nameKey(p.Slug)]...)
	var uniq []*domain.Technology
	for _, t := range byN {
		uniq = appendOnce(uniq, t)
	}
	if len(byC) > 1 {
		var both []*domain.Technology
		for _, t := range uniq {
			for _, c := range byC {
				if t == c {
					both = appendOnce(both, t)
				}
			}
		}
		if len(both) == 1 {
			return both, MatchCPE
		}
		return byC, MatchCPE
	}
	return uniq, MatchName
}

func docProduct(p Product, t *domain.Technology, how string) DocProduct {
	d := DocProduct{
		Product: p.Slug, Name: p.Name, Category: p.Category,
		TechnologyID: string(t.ID), TechnologySlug: t.Slug, Match: how,
	}
	for _, c := range p.Cycles {
		d.Cycles = append(d.Cycles, DocCycle{
			Cycle: c.Cycle, ReleaseDate: c.ReleaseDate, EOAS: c.EOAS, EOL: c.EOL, EOES: c.EOES,
			LTS: c.LTS, Discontinued: c.Discontinued, Latest: c.Latest,
			LatestReleaseDate: c.LatestReleaseDate, Link: c.Link,
		})
	}
	return d
}

func slugs(ts []*domain.Technology) string {
	var s []string
	for _, t := range ts {
		s = append(s, t.Slug)
	}
	sort.Strings(s)
	return strings.Join(s, ", ")
}

func appendOnce(l []*domain.Technology, t *domain.Technology) []*domain.Technology {
	for _, x := range l {
		if x == t {
			return l
		}
	}
	return append(l, t)
}

// techCPEKey is "vendor:product" of a registry CPE (2.3), or false when the CPE is
// for a plugin of another product (a target software other than "any").
func techCPEKey(cpe string) (string, bool) {
	f := strings.Split(cpe, ":")
	if len(f) < 5 || f[0] != "cpe" || f[1] != "2.3" {
		return "", false
	}
	if len(f) > 10 && f[10] != "*" && f[10] != "-" && f[10] != "" {
		return "", false
	}
	if f[3] == "" || f[4] == "" || f[3] == "*" || f[4] == "*" {
		return "", false
	}
	return strings.ToLower(f[3]) + ":" + strings.ToLower(f[4]), true
}

// nameKey makes names comparable: case, spaces and punctuation do not count,
// and "Foo.js" equals "Foojs" equals "Foo js".
func nameKey(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r > 127 {
			b.WriteRune(r)
		}
	}
	return b.String()
}
