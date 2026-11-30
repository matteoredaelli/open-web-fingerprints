// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package sbom

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

func TestWrite(t *testing.T) {
	res := &scan.Result{
		Scanner: "owfscan test", ScannedAt: time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC),
		Target: scan.Target{Host: "example.org"},
		Technologies: []scan.Technology{
			{ID: "tech_2", Slug: "nginx", Name: "nginx", Vendor: "F5", Version: "1.25.3", Confidence: 0.9,
				CPE: []string{"cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*"}, Sources: []string{"a"}},
			{ID: "tech_1", Slug: "html5", Name: "HTML5", Generic: true},
			{ID: "tech_0", Slug: "php", Name: "PHP"},
		},
	}
	var b bytes.Buffer
	if err := Write(&b, res, Options{}); err != nil {
		t.Fatal(err)
	}
	var d struct {
		BOMFormat, SpecVersion string
		Metadata               struct{ Timestamp string }
		Components             []struct {
			Name, Version, CPE string
			Supplier           *struct{ Name string }
		}
	}
	if err := json.Unmarshal(b.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.BOMFormat != "CycloneDX" || d.SpecVersion != "1.5" || d.Metadata.Timestamp != "2026-12-01T08:00:00Z" {
		t.Errorf("%+v", d)
	}
	if len(d.Components) != 2 || d.Components[0].Name != "PHP" || d.Components[1].CPE != "cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*" || d.Components[1].Supplier.Name != "F5" {
		t.Errorf("components: %+v", d.Components)
	}
	b.Reset()
	if err := Write(&b, res, Options{IncludeGeneric: true}); err != nil {
		t.Fatal(err)
	}
	if bytes.Count(b.Bytes(), []byte(`"owf:slug"`)) != 3 {
		t.Errorf("generic included: %s", b.String())
	}
}

func TestWriteVulnerabilities(t *testing.T) {
	adv := func(id string, kev bool) scan.Advisory {
		return scan.Advisory{ID: id, KnownExploited: kev, FixedIn: "1.20.1", Severity: []scan.Severity{
			{Source: "nvd@nist.gov", Type: "Primary", Version: "3.1", Vector: "CVSS:3.1/AV:N", BaseScore: 7.7, Rating: "HIGH"},
			{Source: "nvd@nist.gov", Type: "Primary", Version: "2.0", Vector: "AV:N", BaseScore: 6.8}}}
	}
	res := &scan.Result{
		Target: scan.Target{Host: "example.org"},
		Technologies: []scan.Technology{
			{ID: "tech_1", Slug: "nginx", Name: "nginx", Version: "1.18.0", Advisories: &scan.Advisories{Listed: []scan.Advisory{adv("CVE-2021-23017", true)}}},
			{ID: "tech_2", Slug: "openresty", Name: "OpenResty", Version: "1.19.0", Advisories: &scan.Advisories{Listed: []scan.Advisory{adv("CVE-2021-23017", false)}}},
			{ID: "tech_3", Slug: "hugo", Name: "Hugo", Version: "0.1", Advisories: &scan.Advisories{Listed: []scan.Advisory{}}},
		},
		AdvisorySource: &scan.AdvisoryRef{Notice: "not a verdict", Sources: []scan.AdvisorySource{{Source: "nist-nvd", Revision: "abc"}}},
	}
	var b bytes.Buffer
	if err := Write(&b, res, Options{}); err != nil {
		t.Fatal(err)
	}
	var d struct {
		Metadata struct {
			Properties []struct{ Name, Value string }
		}
		Vulns []struct {
			ID      string
			Ratings []struct {
				Source   struct{ Name string }
				Score    float64
				Severity string
				Method   string
			}
			Properties []struct{ Name, Value string }
			Affects    []struct {
				Ref      string
				Versions []struct{ Version, Status string }
			}
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Vulns) != 1 || d.Vulns[0].ID != "CVE-2021-23017" || len(d.Vulns[0].Affects) != 2 {
		t.Fatalf("one entry per CVE with every affected component: %+v", d.Vulns)
	}
	v := d.Vulns[0]
	if len(v.Ratings) != 2 || v.Ratings[0].Method != "CVSSv31" || v.Ratings[0].Severity != "high" || v.Ratings[0].Score != 7.7 || v.Ratings[0].Source.Name != "nvd@nist.gov" {
		t.Errorf("ratings are the feed's: %+v", v.Ratings)
	}
	if v.Ratings[1].Method != "CVSSv2" || v.Ratings[1].Severity != "" {
		t.Errorf("a rating the feed did not label stays unlabelled: %+v", v.Ratings[1])
	}
	if v.Affects[0].Ref != "tech_1" || v.Affects[0].Versions[0].Version != "1.18.0" || v.Affects[0].Versions[0].Status != "affected" {
		t.Errorf("affects: %+v", v.Affects)
	}
	got := map[string]string{}
	for _, p := range v.Properties {
		got[p.Name] = p.Value
	}
	if got["owf:known_exploited"] != "true" || got["owf:fixed_in"] != "1.20.1" {
		t.Errorf("properties: %v", got)
	}
	if len(d.Metadata.Properties) != 2 || d.Metadata.Properties[0].Value != "not a verdict" {
		t.Errorf("the notice travels with the document: %+v", d.Metadata.Properties)
	}

	// Without advisories there is no vulnerabilities key at all.
	b.Reset()
	if err := Write(&b, &scan.Result{Technologies: []scan.Technology{{ID: "t", Name: "x"}}}, Options{}); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b.Bytes(), []byte("vulnerabilities")) {
		t.Errorf("unexpected key: %s", b.String())
	}
}
