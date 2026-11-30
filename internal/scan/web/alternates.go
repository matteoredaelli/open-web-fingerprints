// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"strings"

	"golang.org/x/net/html"
)

// Alternate is a language version a page declares: <link rel="alternate" hreflang=...>.
type Alternate struct {
	Lang string // as written, lower-cased (it, en-gb, x-default)
	URL  string // absolute
}

// maxAlternates bounds how many are read from one page.
const maxAlternates = 100

// Alternates lists the language versions a page declares, in document order, one per address.
func Alternates(body []byte, pageURL string) []Alternate {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil
	}
	base, _ := NormalizeURL(nil, pageURL)
	var out []Alternate
	seen := map[string]bool{}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if len(out) >= maxAlternates {
			return
		}
		if n.Type == html.ElementNode && n.Data == "link" && hasRel(attr(n, "rel"), "alternate") && attr(n, "hreflang") != "" {
			if u, ok := NormalizeURL(base, attr(n, "href")); ok && !seen[u.String()] {
				seen[u.String()] = true
				lang := strings.ToLower(strings.TrimSpace(attr(n, "hreflang")))
				if len(lang) <= 20 {
					out = append(out, Alternate{Lang: lang, URL: u.String()})
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out
}
