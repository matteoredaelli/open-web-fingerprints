// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"testing"

	"github.com/matteoredaelli/open-web-fingerprints/internal/vuln"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

func TestApplyAdvisories(t *testing.T) {
	doc, err := vuln.Parse([]byte(`{
	  "schema_version":"0.1.0","notice":"n","registry":{"content_sha256":"old"},
	  "sources":[{"slug":"nist-nvd","name":"NVD","url":"https://nvd.nist.gov","license":"x","revision":"r","redistributable":"unreviewed"}],
	  "products":[{"product":"f5:nginx","advisories":[
	    {"id":"CVE-2021-0001","ranges":[{"start":"1.0.0","end":"1.18.1","end_excluded":true}],"known_exploited":true,
	     "severity":[{"source":"nvd@nist.gov","type":"Primary","version":"3.1","vector":"v","base_score":9.8,"rating":"CRITICAL"}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	cpe := []string{"cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"}
	techs := []scan.Technology{
		{Name: "nginx", Version: "1.18.0", CPE: cpe},
		{Name: "nginx", Version: "1.20.0", CPE: cpe},
		{Name: "nginx", CPE: cpe}, // no version: nothing is said
		{Name: "other", Version: "1.0", CPE: []string{"cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*"}},
	}
	ref, warns := applyAdvisories(doc, techs, "new", nil)
	if ref == nil || len(ref.Sources) != 1 || ref.Notice != "n" {
		t.Fatalf("ref %+v", ref)
	}
	if len(warns) != 1 || warns[0].Code != "vulns_other_registry" {
		t.Errorf("warnings %+v", warns)
	}
	a := techs[0].Advisories
	if a == nil || len(a.Listed) != 1 || a.Listed[0].ID != "CVE-2021-0001" || a.Listed[0].FixedIn != "1.18.1" ||
		!a.Listed[0].KnownExploited || a.Listed[0].Severity[0].BaseScore != 9.8 {
		t.Errorf("affected version: %+v", a)
	}
	if b := techs[1].Advisories; b == nil || b.Listed == nil || len(b.Listed) != 0 {
		t.Errorf("a fixed version must say that none is listed, not that it was not looked up: %+v", b)
	}
	if techs[2].Advisories != nil {
		t.Error("a technology without a version got advisories")
	}
	if techs[3].Advisories != nil {
		t.Error("a product the file does not know got advisories")
	}
}
