// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package nuclei

import (
	"context"
	"testing"
	"testing/fstest"

	"github.com/matteoredaelli/open-web-fingerprints/internal/extractor"
)

const kanTemplate = `id: kan
info:
  name: kan
  metadata:
    fofa-query:
    - title="kan" && body="_next"
    product: kan
    vendor: kanbn
http:
- method: GET
  path:
  - '{{BaseURL}}/'
  matchers:
  - type: word
    words:
    - _next
    case-insensitive: true
  - type: regex
    regex:
    - (?mi)<title[^>]*>kan.*?</title>
`

const springTemplate = `id: spring_cloud_config
info:
  name: spring_cloud_config
  metadata:
    fofa-query:
    - body="propertysources" && body="profiles" && body="label"
    product: spring_cloud_config
    vendor: vmware
http:
- method: GET
  path:
  - '{{BaseURL}}/'
  matchers:
  - type: word
    words:
    - label
    - profiles
    - propertysources
    case-insensitive: true
`

func extractFofa(t *testing.T, body string, fofa bool) *extractor.ExtractionResult {
	t.Helper()
	x := NewFor("fingerprinthub", "test", "web-fingerprint")
	if fofa {
		x.WithFofaIntent()
	}
	src := extractor.Source{ID: "n", FS: fstest.MapFS{"web-fingerprint/v/t.yaml": {Data: []byte(body)}}}
	res, err := x.Extract(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func groups(res *extractor.ExtractionResult) map[string]int {
	g := map[string]int{}
	for _, f := range res.Fingerprints {
		g[f.GroupKey]++
	}
	return g
}

func TestFofaQueryJoinsTermsMeantTogether(t *testing.T) {
	for name, tc := range map[string]struct {
		body  string
		rules int
	}{"kan": {kanTemplate, 2}, "spring": {springTemplate, 3}} {
		t.Run(name, func(t *testing.T) {
			// Read as written: independent rules, no group.
			plain := extractFofa(t, tc.body, false)
			if g := groups(plain); g[""] != tc.rules {
				t.Fatalf("plain reading: %v", g)
			}
			// With the query: one group holding every term.
			res := extractFofa(t, tc.body, true)
			g := groups(res)
			if len(g) != 1 || g[""] != 0 {
				t.Fatalf("groups = %v, want one group", g)
			}
			for id, n := range g {
				if n != tc.rules || id == "" {
					t.Fatalf("group %q has %d rules, want %d", id, n, tc.rules)
				}
			}
			if res.Metadata["formula_from_fofa_query"] != 1 {
				t.Fatalf("metadata = %v", res.Metadata["formula_from_fofa_query"])
			}
			if string(res.Fingerprints[0].Raw) == "" {
				t.Fatal("raw empty")
			}
		})
	}
}

func TestFofaQueryIsIgnoredWhenNotUnambiguous(t *testing.T) {
	cases := map[string]string{
		// an OR in the query
		"or": `fofa-query:
    - title="kan" || body="_next"`,
		// a term the template does not have
		"missing": `fofa-query:
    - title="kan" && body="_next" && body="other"`,
		// a query we do not read
		"icon": `fofa-query:
    - icon_hash="123" && body="_next"`,
	}
	for name, q := range cases {
		t.Run(name, func(t *testing.T) {
			body := kanTemplate
			body = replaceBetween(body, "fofa-query:", "product:", q+"\n    ")
			res := extractFofa(t, body, true)
			if g := groups(res); g[""] != 2 || len(g) != 1 {
				t.Fatalf("formula changed: %v", g)
			}
			if res.Metadata["formula_from_fofa_query"] != 0 {
				t.Fatal("counted as changed")
			}
		})
	}
}

func TestFofaQueryAcrossTwoQueriesKeepsAlternatives(t *testing.T) {
	body := replaceBetween(kanTemplate, "fofa-query:", "product:",
		"fofa-query:\n    - title=\"kan\" && body=\"_next\"\n    - title=\"kan\"\n    ")
	res := extractFofa(t, body, true)
	// two alternatives: {title, body} and {title}: three rules, one group of two.
	if len(res.Fingerprints) != 3 {
		t.Fatalf("rules = %d", len(res.Fingerprints))
	}
}

func replaceBetween(s, from, to, with string) string {
	i := indexOf(s, from)
	j := indexOf(s, to)
	return s[:i] + with + s[j:]
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
