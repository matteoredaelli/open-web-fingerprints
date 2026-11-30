// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package sbom writes the technologies of a scan result as a CycloneDX 1.5 bill of materials.
// It is a view of what the scanner observed from outside: a component is a technology some rule
// matched, with its version when one was read. It is not a complete inventory; the properties
// keep the confidence and the sources so that a consumer can judge the evidence. When the scan
// used a vulnerabilities file (--vulns), the advisories that name a version as affected are
// written as CycloneDX vulnerabilities, with the feed's own ratings and their sources. They are
// published advisories for a version a rule read, not a verdict on the site: the notice of the
// result travels in the metadata.
package sbom

import (
	"encoding/json"
	"io"
	"sort"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// Options select what goes into the document.
type Options struct {
	// IncludeGeneric adds the technologies the registry marks as generic (page features).
	IncludeGeneric bool
}

type document struct {
	BOMFormat   string      `json:"bomFormat"`
	SpecVersion string      `json:"specVersion"`
	Version     int         `json:"version"`
	Metadata    metadata    `json:"metadata"`
	Components  []component `json:"components"`
	// Vulnerabilities is only present when the result carries advisories.
	Vulnerabilities []vulnerability `json:"vulnerabilities,omitempty"`
}

type metadata struct {
	Timestamp  string     `json:"timestamp,omitempty"`
	Tools      tools      `json:"tools"`
	Component  *component `json:"component,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type tools struct {
	Components []component `json:"components"`
}

type component struct {
	Type       string     `json:"type"`
	BOMRef     string     `json:"bom-ref,omitempty"`
	Supplier   *supplier  `json:"supplier,omitempty"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	CPE        string     `json:"cpe,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type vulnerability struct {
	ID         string     `json:"id"`
	Source     *source    `json:"source,omitempty"`
	Ratings    []rating   `json:"ratings,omitempty"`
	Properties []property `json:"properties,omitempty"`
	Affects    []affects  `json:"affects"`
}

type source struct {
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

// rating is one assessment as the feed gave it, with who gave it. Nothing is computed here.
type rating struct {
	Source   *source  `json:"source,omitempty"`
	Score    *float64 `json:"score,omitempty"`
	Severity string   `json:"severity,omitempty"`
	Method   string   `json:"method,omitempty"`
	Vector   string   `json:"vector,omitempty"`
}

type affects struct {
	Ref      string          `json:"ref"`
	Versions []affectVersion `json:"versions,omitempty"`
}

type affectVersion struct {
	Version string `json:"version"`
	Status  string `json:"status"`
}

type supplier struct {
	Name string `json:"name"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Write writes the CycloneDX document of a result as JSON.
func Write(w io.Writer, res *scan.Result, o Options) error {
	doc := document{BOMFormat: "CycloneDX", SpecVersion: "1.5", Version: 1, Components: []component{}}
	doc.Metadata.Tools.Components = []component{{Type: "application", Name: "owfscan", Version: res.Scanner}}
	if !res.ScannedAt.IsZero() {
		doc.Metadata.Timestamp = res.ScannedAt.UTC().Format("2006-01-02T15:04:05Z")
	}
	if host := res.Target.Host; host != "" {
		doc.Metadata.Component = &component{Type: "application", BOMRef: "site:" + host, Name: host}
	}
	vulns := &vulnSet{byID: map[string]*vulnerability{}}
	for _, t := range res.Technologies {
		if t.Generic && !o.IncludeGeneric {
			continue
		}
		ref := t.ID
		if ref == "" {
			ref = "tech:" + t.Slug
		}
		c := component{Type: "application", BOMRef: ref, Name: t.Name, Version: t.Version}
		if t.Vendor != "" {
			c.Supplier = &supplier{Name: t.Vendor}
		}
		if len(t.CPE) > 0 {
			c.CPE = t.CPE[0]
		}
		c.Properties = []property{{"owf:slug", t.Slug}, {"owf:confidence", trimFloat(t.Confidence)}}
		for _, s := range t.Sources {
			c.Properties = append(c.Properties, property{"owf:source", s})
		}
		doc.Components = append(doc.Components, c)
		addAdvisories(vulns, t, ref)
	}
	if res.AdvisorySource != nil {
		doc.Metadata.Properties = []property{{"owf:advisory_notice", res.AdvisorySource.Notice}}
		for _, s := range res.AdvisorySource.Sources {
			doc.Metadata.Properties = append(doc.Metadata.Properties, property{"owf:advisory_source", s.Source + " " + s.Revision})
		}
	}
	doc.Vulnerabilities = vulns.list()
	sort.SliceStable(doc.Components, func(i, j int) bool { return doc.Components[i].Name < doc.Components[j].Name })
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func trimFloat(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

// vulnSet gathers one CycloneDX vulnerability per CVE, with every component it affects.
type vulnSet struct{ byID map[string]*vulnerability }

func (v *vulnSet) list() []vulnerability {
	if len(v.byID) == 0 {
		return nil
	}
	out := make([]vulnerability, 0, len(v.byID))
	for _, x := range v.byID {
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func addAdvisories(v *vulnSet, t scan.Technology, ref string) {
	if t.Advisories == nil {
		return
	}
	for _, a := range t.Advisories.Listed {
		x := v.byID[a.ID]
		if x == nil {
			x = &vulnerability{ID: a.ID, Source: &source{Name: "NVD", URL: "https://nvd.nist.gov/vuln/detail/" + a.ID}}
			for _, s := range a.Severity {
				r := rating{Source: &source{Name: s.Source}, Severity: cdxSeverity(s.Rating), Method: cdxMethod(s.Version), Vector: s.Vector}
				score := s.BaseScore
				r.Score = &score
				x.Ratings = append(x.Ratings, r)
			}
			if a.KnownExploited {
				x.Properties = append(x.Properties, property{"owf:known_exploited", "true"})
			}
			if a.FixedIn != "" {
				x.Properties = append(x.Properties, property{"owf:fixed_in", a.FixedIn})
			}
			if a.Conditional {
				x.Properties = append(x.Properties, property{"owf:conditional", "true"})
			}
			v.byID[a.ID] = x
		}
		af := affects{Ref: ref}
		if t.Version != "" {
			af.Versions = []affectVersion{{Version: t.Version, Status: "affected"}}
		}
		x.Affects = append(x.Affects, af)
	}
}

// cdxMethod names the CVSS version the way CycloneDX 1.5 does.
func cdxMethod(version string) string {
	switch version {
	case "2.0":
		return "CVSSv2"
	case "3.0":
		return "CVSSv3"
	case "3.1":
		return "CVSSv31"
	}
	return "other" // CVSS 4.0 has no method name in CycloneDX 1.5; the vector says which it is
}

// cdxSeverity is the feed's own label in CycloneDX spelling; empty when the feed gave none (no
// label is derived from the score).
func cdxSeverity(label string) string {
	switch strings.ToLower(label) {
	case "critical", "high", "medium", "low", "none":
		return strings.ToLower(label)
	}
	return ""
}
