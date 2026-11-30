// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/andybalholm/cascadia"
	"golang.org/x/net/html"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// Limits on what is kept from a page. The text comes from a site we do not control: it is cut
// so that a page cannot make a result large.
const (
	maxTitle       = 300 // runes
	maxDescription = 500
	maxHeading     = 200
	maxShort       = 120 // lang, og values, types
	maxH1Kept      = 5
	maxListKept    = 30 // hreflang, feeds, JSON-LD types
	maxValueRunes  = 300
	maxValues      = 50 // values kept per selector and page
	MaxSelectors   = 10 // selectors one scan may carry
	maxJSONLDDepth = 6  // nesting followed in a JSON-LD block
	maxJSONLDBytes = 256 << 10
)

// cut shortens s to n runes at a rune boundary, adding "…" when it was cut, collapses white
// space and removes control characters (and the right-to-left override, used to fake text).
func cut(s string, n int) string {
	// Control characters (an ANSI escape in a title would rewrite a terminal) become spaces.
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || r == '\u202e' {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

// PageFacts reads the facts of one HTML page. pageURL resolves the relative addresses (canonical,
// feeds). It returns nil when the body is empty or does not parse as HTML.
func PageFacts(body []byte, pageURL string) *scan.PageFacts {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil
	}
	base, _ := url.Parse(pageURL)
	f := &scan.PageFacts{}
	feeds, hreflang, types := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "html":
				if f.Lang == "" {
					f.Lang = cut(attr(n, "lang"), maxShort)
				}
			case "title":
				if f.Title == "" && n.Namespace == "" { // not the title of an inline SVG
					f.Title = cut(nodeText(n), maxTitle)
				}
			case "meta":
				metaFact(f, n)
			case "link":
				linkFact(f, n, base, feeds, hreflang)
			case "script":
				if strings.EqualFold(strings.TrimSpace(attr(n, "type")), "application/ld+json") {
					jsonLDTypes(nodeText(n), types)
				}
			case "h1":
				f.H1Count++
				if len(f.H1) < maxH1Kept {
					if t := cut(nodeText(n), maxHeading); t != "" {
						f.H1 = append(f.H1, t)
					}
				}
			case "h2":
				f.H2Count++
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	f.Feeds, f.Hreflang, f.JSONLDTypes = sortedList(feeds), sortedList(hreflang), sortedList(types)
	if f.Title == "" && f.Description == "" && f.Lang == "" && f.Canonical == "" && f.RobotsMeta == "" &&
		len(f.OpenGraph) == 0 && len(f.JSONLDTypes) == 0 && len(f.Hreflang) == 0 && len(f.Feeds) == 0 &&
		f.H1Count == 0 && f.H2Count == 0 {
		return nil
	}
	return f
}

// nodeText returns the text of a node. The title element's text is raw text in HTML and a
// script's is data: both are children text nodes, which is what is wanted here.
func nodeText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
			b.WriteByte(' ')
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}

func sortedList(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > maxListKept {
		out = out[:maxListKept]
	}
	return out
}

// metaFact reads the meta elements that say something about the page.
func metaFact(f *scan.PageFacts, n *html.Node) {
	name := strings.ToLower(strings.TrimSpace(attr(n, "name")))
	prop := strings.ToLower(strings.TrimSpace(attr(n, "property")))
	content := attr(n, "content")
	switch {
	case name == "description" && f.Description == "":
		f.Description = cut(content, maxDescription)
	case name == "robots" && f.RobotsMeta == "":
		f.RobotsMeta = cut(strings.ToLower(content), maxShort)
	case prop == "og:title" || prop == "og:type" || prop == "og:site_name":
		key := strings.TrimPrefix(prop, "og:")
		if _, ok := f.OpenGraph[key]; ok {
			return
		}
		if v := cut(content, maxTitle); v != "" {
			if f.OpenGraph == nil {
				f.OpenGraph = map[string]string{}
			}
			f.OpenGraph[key] = v
		}
	}
}

func linkFact(f *scan.PageFacts, n *html.Node, base *url.URL, feeds, hreflang map[string]bool) {
	rel := strings.ToLower(attr(n, "rel"))
	href := strings.TrimSpace(attr(n, "href"))
	switch {
	case hasRel(rel, "canonical") && f.Canonical == "":
		if u, ok := NormalizeURL(base, href); ok {
			f.Canonical = cut(u.String(), 500)
		}
	case hasRel(rel, "alternate"):
		if hl := strings.TrimSpace(attr(n, "hreflang")); hl != "" && len(hreflang) < maxListKept {
			hreflang[cut(strings.ToLower(hl), maxShort)] = true
		}
		typ := strings.ToLower(attr(n, "type"))
		if (strings.Contains(typ, "rss") || strings.Contains(typ, "atom")) && len(feeds) < maxListKept {
			if u, ok := NormalizeURL(base, href); ok {
				feeds[cut(u.String(), 500)] = true
			}
		}
	}
}

// jsonLDTypes adds the @type values of a JSON-LD block to types. A block that is not JSON, or
// too large, is ignored: it is a site's text, not ours to be strict about.
func jsonLDTypes(raw string, types map[string]bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxJSONLDBytes {
		return
	}
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return
	}
	var walk func(any, int)
	walk = func(v any, depth int) {
		if depth > maxJSONLDDepth || len(types) >= maxListKept {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			switch t := x["@type"].(type) {
			case string:
				types[cut(t, maxShort)] = true
			case []any:
				for _, e := range t {
					if s, ok := e.(string); ok {
						types[cut(s, maxShort)] = true
					}
				}
			}
			for k, e := range x {
				if k != "@type" {
					walk(e, depth+1)
				}
			}
		case []any:
			for _, e := range x {
				walk(e, depth+1)
			}
		}
	}
	walk(v, 0)
}

// Selector is a CSS selector with the optional suffix of the dom rules of the registry:
//
//	sel               the text of the matching elements
//	sel::text         the same
//	sel::attr(name)   the value of an attribute of the matching elements
//
// There is no suffix that runs anything: a selector only reads the page.
type Selector struct {
	Spec  string // as given
	group cascadia.SelectorGroup
	attr  string
}

var selectorRE = regexp.MustCompile(`(?s)^(.*?)(?:::(text)|::attr\(([A-Za-z_:][-A-Za-z0-9_:.]*)\))?$`)

// ParseSelector checks and compiles a selector. An empty or invalid one is an error.
func ParseSelector(spec string) (Selector, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return Selector{}, fmt.Errorf("an empty selector")
	}
	if len(spec) > 200 {
		return Selector{}, fmt.Errorf("selector %q is longer than 200 characters", cut(spec, 40))
	}
	if strings.Contains(spec, "::prop(") {
		return Selector{}, fmt.Errorf("selector %q: ::prop needs a browser and is not supported", spec)
	}
	m := selectorRE.FindStringSubmatch(spec)
	sel := strings.TrimSpace(m[1])
	if sel == "" {
		return Selector{}, fmt.Errorf("selector %q has no element part", spec)
	}
	g, err := cascadia.ParseGroup(sel)
	if err != nil {
		return Selector{}, fmt.Errorf("selector %q does not parse: %w", spec, err)
	}
	return Selector{Spec: spec, group: g, attr: m[3]}, nil
}

// ParseSelectors compiles the selectors of a scan; at most MaxSelectors, without repeats.
func ParseSelectors(specs []string) ([]Selector, error) {
	if len(specs) > MaxSelectors {
		return nil, fmt.Errorf("at most %d --extract selectors", MaxSelectors)
	}
	seen := map[string]bool{}
	var out []Selector
	for _, s := range specs {
		sel, err := ParseSelector(s)
		if err != nil {
			return nil, err
		}
		if seen[sel.Spec] {
			continue
		}
		seen[sel.Spec] = true
		out = append(out, sel)
	}
	return out, nil
}

// Select runs the selectors on a page and returns one Extract for each that matched something
// (a selector that matched nothing says nothing: the absence is not reported as a value).
func Select(body []byte, pageURL string, sels []Selector) []scan.Extract {
	if len(sels) == 0 || len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil
	}
	var out []scan.Extract
	for _, s := range sels {
		nodes := cascadia.QueryAll(doc, s.group)
		var vals []string
		for _, n := range nodes {
			var v string
			if s.attr != "" {
				v = attrValue(n, s.attr)
			} else {
				v = nodeText(n)
			}
			if v = cut(v, maxValueRunes); v != "" && len(vals) < maxValues {
				vals = append(vals, v)
			}
		}
		if len(nodes) > 0 {
			out = append(out, scan.Extract{Selector: s.Spec, Page: pageURL, Values: nonNil(vals), Total: len(nodes)})
		}
	}
	return out
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func attrValue(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}
