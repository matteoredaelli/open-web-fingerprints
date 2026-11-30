// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package nuclei

import (
	"regexp"
	"strings"
)

// FingerprintHub templates carry the query their author wrote for FOFA, for example
// `title="kan" && body="_next"`. The matchers of the same template often list those
// terms with nuclei's default OR (a word matcher without `condition: and`, matchers
// without `matchers-condition: and`), so read as written the template matches on any
// one term: every Next.js site is "kan". The query says the terms were meant to hold
// together. This file reads that intent, and only when it is unambiguous.
//
// The rule, deliberately narrow:
//   - every query is a plain && of body="..", title=".." or header=".." terms;
//   - every query term finds exactly one term of the template to stand for it
//     (title: a term that reads <title; body: another body term; header: a header term);
//   - the template's own formula is only single-term clauses, and every one of them is
//     used by some query.
//
// Anything else keeps the formula as the template wrote it. The upstream formula is
// kept in the rule's raw data and the number of changed templates is counted.

var fofaTerm = regexp.MustCompile(`^(body|title|header)="(.+)"$`)

type fofaPart struct{ kind, value string }

// parseFofa reads one query; ok is false for anything but a plain && of known terms.
func parseFofa(q string) ([]fofaPart, bool) {
	var out []fofaPart
	for _, p := range strings.Split(q, "&&") {
		m := fofaTerm.FindStringSubmatch(strings.TrimSpace(p))
		if m == nil || strings.Contains(m[2], `"`) {
			return nil, false
		}
		out = append(out, fofaPart{m[1], strings.ToLower(m[2])})
	}
	return out, len(out) > 0
}

func fofaQueries(meta map[string]any) []string {
	switch v := meta["fofa-query"].(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return nil
			}
			out = append(out, s)
		}
		return out
	}
	return nil
}

// stands reports whether a template term can stand for a query term.
func stands(tm term, p fofaPart) bool {
	pat := strings.ToLower(tm.pattern)
	has := func() bool {
		return strings.Contains(pat, p.value) || strings.Contains(pat, strings.ToLower(regexp.QuoteMeta(p.value)))
	}
	isTitle := strings.Contains(pat, "<title")
	switch p.kind {
	case "title":
		return tm.part == "body" && isTitle && has()
	case "body":
		return tm.part == "body" && !isTitle && has()
	case "header":
		return (tm.part == "headers" || tm.part == "server") && has()
	}
	return false
}

// intended returns the formula the author meant, and the query it comes from. The
// second result is empty when the formula is kept as written.
func intended(meta map[string]any, cls []clause) ([]clause, string) {
	qs := fofaQueries(meta)
	if len(qs) == 0 || len(cls) < 2 {
		return cls, ""
	}
	for _, c := range cls {
		if len(c) != 1 {
			return cls, ""
		}
	}
	used := make([]bool, len(cls))
	var out []clause
	for _, q := range qs {
		parts, ok := parseFofa(q)
		if !ok {
			return cls, ""
		}
		var cl clause
		taken := map[int]bool{}
		for _, p := range parts {
			at := -1
			for i, c := range cls {
				if stands(c[0], p) {
					if at >= 0 {
						return cls, "" // ambiguous
					}
					at = i
				}
			}
			if at < 0 || taken[at] {
				return cls, ""
			}
			taken[at] = true
			used[at] = true
			cl = append(cl, cls[at][0])
		}
		out = append(out, cl)
	}
	for _, u := range used {
		if !u {
			return cls, ""
		}
	}
	return dedupe(out), strings.Join(qs, " | ")
}
