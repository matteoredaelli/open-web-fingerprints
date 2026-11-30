// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package vuln

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/schemas"
)

func TestCompare(t *testing.T) {
	cases := []struct {
		v, b string
		cmp  int
		ok   bool
	}{
		{"1.18.0", "1.18.1", -1, true},
		{"1.18.1", "1.18.1", 0, true},
		{"1.19", "1.18.1", 1, true},
		{"8.2.7", "8.2", 1, true},
		{"8.2.0", "8.2", 0, true},
		{"8.2", "8.2.0", 0, true},
		{"8.2", "8.2.5", 0, false}, // cut short: cannot tell
		{"8.1", "8.2.5", -1, true},
		{"1.0.2k", "1.0.2", 0, false},
		{"v2.4.51", "2.4.52", -1, true},
		{"20240115001", "1.0", 0, false},
	}
	for _, c := range cases {
		got, ok := compare(c.v, c.b)
		if got != c.cmp || ok != c.ok {
			t.Errorf("compare(%q, %q) = %d, %v; want %d, %v", c.v, c.b, got, ok, c.cmp, c.ok)
		}
	}
}

func sample(t *testing.T) *Document {
	t.Helper()
	ds, err := ReadNVD(context.Background(), os.DirFS("testdata/nvd"), map[string]bool{"f5:nginx": true, "acme:widget": true})
	if err != nil {
		t.Fatal(err)
	}
	kb, err := os.ReadFile("testdata/kev-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	ids, date, err := ReadKEV(kb)
	if err != nil {
		t.Fatal(err)
	}
	d := Build(ds, &KEVInput{IDs: ids, Date: date, SHA256: "x"}, "reg", "unreviewed", time.Unix(0, 0))
	return &d
}

func TestReadNVD(t *testing.T) {
	ds, err := ReadNVD(context.Background(), os.DirFS("testdata/nvd"), map[string]bool{"f5:nginx": true, "acme:widget": true})
	if err != nil {
		t.Fatal(err)
	}
	if ds.CVEs != 4 || ds.Rejected != 1 || ds.Kept != 3 {
		t.Fatalf("cves %d rejected %d kept %d", ds.CVEs, ds.Rejected, ds.Kept)
	}
	if len(ds.Products["f5:nginx"]) != 2 || len(ds.Products["acme:widget"]) != 1 {
		t.Fatalf("products %v", ds.Products)
	}
	w := ds.Products["acme:widget"][0]
	if !w.Conditional {
		t.Error("a product listed only with an AND of other components must be conditional")
	}
	only, err := ReadNVD(context.Background(), os.DirFS("testdata/nvd"), map[string]bool{"f5:nginx": true})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := only.Products["acme:widget"]; ok {
		t.Error("an unwanted product was kept")
	}
}

func TestMatches(t *testing.T) {
	d := sample(t)
	keys := ProductKeys([]string{"cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"})
	if len(keys) != 1 || keys[0] != "f5:nginx" {
		t.Fatalf("keys %v", keys)
	}
	r := d.Matches(keys, "1.18.0")
	if len(r.Affected) != 2 || r.Unclear != 0 || !r.Known || !r.Comparable {
		t.Fatalf("%+v", r)
	}
	// Newest ID first; CVE-2022-0002 lists the exact version, CVE-2021-0001 fixed in 1.18.1.
	if r.Affected[0].ID != "CVE-2022-0002" || r.Affected[1].ID != "CVE-2021-0001" {
		t.Errorf("order %v %v", r.Affected[0].ID, r.Affected[1].ID)
	}
	if got := r.Affected[1]; got.FixedIn != "1.18.1" || !got.KnownExploited || len(got.Severity) != 1 || got.Severity[0].BaseScore != 9.8 {
		t.Errorf("%+v", got)
	}
	if r := d.Matches(keys, "1.18.1"); len(r.Affected) != 0 {
		t.Errorf("fixed version matched: %+v", r.Affected)
	}
	if r := d.Matches(keys, "1.18"); len(r.Affected) != 1 || r.Unclear != 1 {
		// 1.18 is below 1.18.1 only if it is 1.18.0; the exact CVE lists 1.18.0 and 1.20.0
		t.Errorf("short version: %+v", r)
	}
	if r := d.Matches(keys, ""); len(r.Affected) != 0 || !r.Known {
		t.Errorf("no version must judge nothing: %+v", r)
	}
	if r := d.Matches(keys, "1.0.2k"); r.Comparable || len(r.Affected) != 0 {
		t.Errorf("not comparable: %+v", r)
	}
	if r := d.Matches([]string{"nobody:nothing"}, "1.0"); r.Known {
		t.Errorf("unknown product: %+v", r)
	}
}

func TestDocumentRoundTrip(t *testing.T) {
	d := sample(t)
	b, err := d.JSON()
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if r := p.Matches([]string{"f5:nginx"}, "1.18.0"); len(r.Affected) != 2 {
		t.Errorf("%+v", r)
	}
}

func TestDocumentSatisfiesSchema(t *testing.T) {
	b, err := sample(t).JSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.ValidateVulnerabilities(b); err != nil {
		t.Fatal(err)
	}
	if err := schemas.ValidateVulnerabilities([]byte(`{"schema_version":"0.1.0"}`)); err == nil {
		t.Error("an incomplete document passed")
	}
}

func TestOtherSchemeRangeHoldsNoPlainVersion(t *testing.T) {
	d := &Document{Products: []DocProduct{{Product: "f5:nginx", Advisories: []Advisory{
		{ID: "CVE-2022-41741", Ranges: []Range{{Start: "1.1.3", End: "1.22.0"}, {Start: "r22", End: "r27"}}},
	}}}}
	d.index()
	for _, v := range []string{"1.18.0", "1.30.0"} {
		r := d.Matches([]string{"f5:nginx"}, v)
		if r.Unclear != 0 {
			t.Errorf("%s: the Plus range made it unclear", v)
		}
	}
	if r := d.Matches([]string{"f5:nginx"}, "1.30.0"); len(r.Affected) != 0 {
		t.Errorf("1.30.0 matched %+v", r.Affected)
	}
	if r := d.Matches([]string{"f5:nginx"}, "1.18.0"); len(r.Affected) != 1 {
		t.Errorf("1.18.0 did not match: %+v", r)
	}
}
