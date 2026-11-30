// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package formats

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

func adv(kev bool, score float64, ids ...string) *scan.Advisories {
	a := &scan.Advisories{Listed: []scan.Advisory{}}
	for _, id := range ids {
		a.Listed = append(a.Listed, scan.Advisory{ID: id, KnownExploited: kev,
			Severity: []scan.Severity{{Source: "nvd", Type: "Primary", Version: "3.1", Vector: "v", BaseScore: score}}})
	}
	return a
}

func site(techs ...scan.Technology) *scan.Result { return &scan.Result{Technologies: techs} }

func rows(t *testing.T, fields []string, f Filter, sortBy string, sites map[string]*scan.Result, order []string) [][]string {
	t.Helper()
	var b bytes.Buffer
	tb, err := NewTable(csv.NewWriter(&b), fields, f, sortBy, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range order {
		if err := tb.Add(d, 200, sites[d]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tb.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := csv.NewReader(strings.NewReader(b.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFieldsAndFilters(t *testing.T) {
	sites := map[string]*scan.Result{
		"a.org": site(
			scan.Technology{Name: "nginx", Slug: "nginx", Version: "1.18.0", Categories: []string{"Web servers"}, Confidence: 0.5, Advisories: adv(false, 7.5, "CVE-2021-0001")},
			scan.Technology{Name: "Hugo", Slug: "hugo", Categories: []string{"Static site generators"}, Confidence: 0.5}),
		"b.org": site(
			scan.Technology{Name: "nginx", Slug: "nginx", Version: "1.20.0", Categories: []string{"Web servers"}, Confidence: 0.5, Advisories: adv(true, 5.0, "CVE-2022-0002", "CVE-2022-0003")}),
		"c.org": site(
			scan.Technology{Name: "PHP", Slug: "php", Version: "7.4.1", Confidence: 0.5, Advisories: adv(true, 9.8, "CVE-2020-0004")}),
	}
	order := []string{"a.org", "b.org", "c.org"}
	fields := []string{"domain", "technology", "advisories", "known_exploited", "max_cvss", "advisory_ids"}

	got := rows(t, fields, Filter{Tech: []string{"NGINX"}}, "", sites, order)
	if len(got) != 3 || got[1][0] != "a.org" || got[2][0] != "b.org" {
		t.Fatalf("tech filter: %v", got)
	}
	if got[2][2] != "2" || got[2][3] != "2" || got[2][4] != "5" || got[2][5] != "CVE-2022-0002;CVE-2022-0003" {
		t.Errorf("columns: %v", got[2])
	}
	if got := rows(t, fields, Filter{KEV: true}, "", sites, order); len(got) != 3 {
		t.Errorf("kev: %v", got)
	}
	if got := rows(t, fields, Filter{MinCVSS: 9}, "", sites, order); len(got) != 2 || got[1][0] != "c.org" {
		t.Errorf("min-cvss: %v", got)
	}
	if got := rows(t, fields, Filter{HasVersion: true, Category: []string{"web servers"}}, "", sites, order); len(got) != 3 {
		t.Errorf("category: %v", got)
	}
	if got := rows(t, fields, Filter{Tech: []string{"nothing"}}, "", sites, order); len(got) != 1 || len(got[0]) != len(fields) {
		t.Errorf("no match must still write the header: %v", got)
	}
	// Hugo has no advisory block: the columns are empty, not 0.
	if got := rows(t, fields, Filter{Tech: []string{"hugo"}}, "", sites, order); got[1][2] != "" || got[1][4] != "" {
		t.Errorf("not consulted must be empty: %v", got[1])
	}
}

func TestSortOrders(t *testing.T) {
	sites := map[string]*scan.Result{
		"a.org": site(scan.Technology{Name: "nginx", Advisories: adv(false, 9.8, "CVE-2021-0001")}),
		"b.org": site(scan.Technology{Name: "nginx", Advisories: adv(true, 5.0, "CVE-2022-0002")}),
		"c.org": site(scan.Technology{Name: "Hugo"}),
		"d.org": site(scan.Technology{Name: "PHP", Advisories: adv(true, 7.0, "CVE-2020-0004")}),
	}
	order := []string{"a.org", "b.org", "c.org", "d.org"}
	domains := func(sortBy string) string {
		var out []string
		for _, r := range rows(t, []string{"domain"}, Filter{}, sortBy, sites, order)[1:] {
			out = append(out, r[0])
		}
		return strings.Join(out, " ")
	}
	if got := domains("kev"); got != "d.org b.org a.org c.org" {
		t.Errorf("kev: %s", got)
	}
	if got := domains("cvss"); got != "a.org d.org b.org c.org" {
		t.Errorf("cvss: %s", got)
	}
	if got := domains("technology"); got != "c.org a.org b.org d.org" {
		t.Errorf("technology: %s", got)
	}
	if _, err := NewTable(csv.NewWriter(&bytes.Buffer{}), nil, Filter{}, "risk", false); err == nil {
		t.Error("an unknown sort was accepted")
	}
}

func TestParseFieldsAndCheck(t *testing.T) {
	if f, err := ParseFields(""); err != nil || len(f) != len(CSVHeader) {
		t.Errorf("default: %v %v", f, err)
	}
	if _, err := ParseFields("domain,nope"); err == nil {
		t.Error("unknown field accepted")
	}
	for _, f := range []Filter{{MinHealth: "great"}, {Lifecycle: "old"}, {MinConfidence: 2}, {MinCVSS: 11}} {
		if f.Check() == nil {
			t.Errorf("%+v accepted", f)
		}
	}
	if !(Filter{}).Site(site()) {
		t.Error("an inactive filter must keep every site")
	}
	if (Filter{KEV: true}).Site(site(scan.Technology{Name: "x"})) {
		t.Error("a site without KEV passed --kev")
	}
}
