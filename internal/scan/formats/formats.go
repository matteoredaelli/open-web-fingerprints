// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package formats writes scan results in formats that other tools read: CSV (one row per
// detected technology) and SARIF 2.1.0 (the review findings of the checks and the end-of-life
// release lines). They are views of what the scanner observed. A SARIF result is an
// observation with a usual recommendation, not a vulnerability; no severity is computed.
package formats

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// CSVHeader is the first row of the technologies file.
var CSVHeader = []string{"domain", "http_status", "technology", "slug", "vendor", "version", "cpe", "categories",
	"confidence", "sources", "lifecycle_status", "behind_latest"}

// WriteCSVHeader writes the header row.
func WriteCSVHeader(w *csv.Writer) error { return w.Write(CSVHeader) }

// WriteCSVRows writes one row per technology of the result. Generic signals (page features) are
// left out unless includeGeneric. domain is what identifies the site in the file; it is the
// caller's (a batch row key), not read from the result. Values that start with a character a
// spreadsheet reads as a formula are prefixed with an apostrophe, because the site wrote them.
func WriteCSVRows(w *csv.Writer, domain string, status int, res *scan.Result, includeGeneric bool) error {
	for _, t := range res.Technologies {
		if t.Generic && !includeGeneric {
			continue
		}
		cpe := ""
		if len(t.CPE) > 0 {
			cpe = t.CPE[0]
		}
		var life, behind string
		if t.Lifecycle != nil {
			life = t.Lifecycle.Status
			if t.Lifecycle.BehindLatest != nil {
				behind = strconv.FormatBool(*t.Lifecycle.BehindLatest)
			}
		}
		row := []string{domain, strconv.Itoa(status), t.Name, t.Slug, t.Vendor, t.Version, cpe,
			strings.Join(t.Categories, ";"), strconv.FormatFloat(t.Confidence, 'f', -1, 64), strings.Join(t.Sources, ";"), life, behind}
		for i := range row {
			row[i] = safeCell(row[i])
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	return nil
}

// safeCell stops a spreadsheet from running text a site wrote as a formula.
func safeCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// SARIF collects findings from several results and writes one SARIF 2.1.0 log.
type SARIF struct {
	version string
	rules   map[string]sarifRule
	results []sarifResult
}

// NewSARIF starts a log; version names the scanner.
func NewSARIF(version string) *SARIF { return &SARIF{version: version, rules: map[string]sarifRule{}} }

type sarifRule struct {
	ID               string  `json:"id"`
	ShortDescription sarifTx `json:"shortDescription"`
	HelpURI          string  `json:"helpUri,omitempty"`
}

type sarifTx struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifTx         `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
}

func (s *SARIF) add(rule, desc, level, uri, msg string) {
	if _, ok := s.rules[rule]; !ok {
		s.rules[rule] = sarifRule{ID: rule, ShortDescription: sarifTx{desc}}
	}
	r := sarifResult{RuleID: rule, Level: level, Message: sarifTx{msg}}
	var l sarifLocation
	l.PhysicalLocation.ArtifactLocation.URI = uri
	r.Locations = []sarifLocation{l}
	s.results = append(s.results, r)
}

// Add reads the findings of one result: header checks that are weak (level warning) or missing
// (note), cookies with issues (note), http:// that does not lead to https (warning), and detected
// versions whose release line is past its end of life (warning) or security-only (note).
func (s *SARIF) Add(res *scan.Result) {
	uri := res.Target.URL
	if uri == "" {
		uri = "https://" + res.Target.Host + "/"
	}
	if c := res.Checks; c != nil {
		if h := c.Headers; h != nil {
			for _, x := range h.Headers {
				var level string
				switch x.Status {
				case scan.CheckWeak:
					level = "warning"
				case scan.CheckMissing:
					level = "note"
				default:
					continue
				}
				msg := x.Name + " is " + x.Status
				if x.Note != "" {
					msg += ": " + x.Note
				}
				s.add("owf/header/"+x.Name, "Response header "+x.Name+" reviewed against the usual recommendation", level, uri, msg)
			}
			for _, ck := range h.Cookies {
				if len(ck.Issues) > 0 {
					s.add("owf/cookie", "Cookie attributes reviewed against the usual recommendation", "note", uri,
						fmt.Sprintf("cookie %s: %s", ck.Name, strings.Join(ck.Issues, ", ")))
				}
			}
		}
		if d := c.Delivery; d != nil && d.HTTP != nil && d.HTTP.Error == "" && !d.HTTP.ToHTTPS {
			s.add("owf/delivery/http-without-https-redirect", "http:// of the host does not lead to https://", "warning", uri,
				fmt.Sprintf("http:// answered %d and did not lead to https", d.HTTP.Status))
		}
	}
	for _, t := range res.Technologies {
		if t.Lifecycle == nil {
			continue
		}
		v := t.Name
		if t.Version != "" {
			v += " " + t.Version
		}
		switch t.Lifecycle.Status {
		case "eol":
			s.add("owf/lifecycle/eol", "Detected release line is past its end of life (support calendar of its maintainers)", "warning", uri,
				fmt.Sprintf("%s: line %s ended %s", v, t.Lifecycle.Cycle, t.Lifecycle.EOL))
		case "security_only":
			s.add("owf/lifecycle/security-only", "Detected release line only receives security fixes", "note", uri,
				fmt.Sprintf("%s: line %s is in security-only support", v, t.Lifecycle.Cycle))
		}
	}
}

// Write writes the log. The order is stable: results keep the order they were added in.
func (s *SARIF) Write(w io.Writer) error {
	rules := make([]sarifRule, 0, len(s.rules))
	for _, r := range s.rules {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	results := s.results
	if results == nil {
		results = []sarifResult{}
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "owfscan", "version": s.version, "informationUri": "https://github.com/matteoredaelli/open-web-fingerprints",
				"rules": rules,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
