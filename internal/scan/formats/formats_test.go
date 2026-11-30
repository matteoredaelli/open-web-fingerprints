// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package formats

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

func sample() *scan.Result {
	no := false
	return &scan.Result{
		Target: scan.Target{URL: "https://example.org/", Host: "example.org"},
		Technologies: []scan.Technology{
			{Name: "PHP", Slug: "php", Version: "7.4.1", CPE: []string{"cpe:2.3:a:php:php:7.4.1:*:*:*:*:*:*:*"}, Confidence: 0.5,
				Categories: []string{"Programming languages"}, Sources: []string{"a", "b"},
				Lifecycle: &scan.Lifecycle{Cycle: "7.4", Status: "eol", EOL: "2022-11-28", BehindLatest: &no}},
			{Name: "=HYPERLINK(\"x\")", Slug: "evil"},
			{Name: "HTML5", Slug: "html5", Generic: true},
		},
		Checks: &scan.Checks{
			Headers: &scan.HeaderChecks{
				Headers: []scan.HeaderCheck{{Name: "strict-transport-security", Status: scan.CheckMissing, Note: "browsers are not told"},
					{Name: "content-security-policy", Status: scan.CheckWeak}, {Name: "referrer-policy", Status: scan.CheckOK}},
				Cookies: []scan.CookieCheck{{Name: "sid", Issues: []string{"no_httponly"}}},
			},
			Delivery: &scan.Delivery{HTTP: &scan.SchemeCheck{Status: 200}},
		},
	}
}

func TestCSV(t *testing.T) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if err := WriteCSVHeader(w); err != nil {
		t.Fatal(err)
	}
	if err := WriteCSVRows(w, "example.org", 200, sample(), false); err != nil {
		t.Fatal(err)
	}
	w.Flush()
	rows, err := csv.NewReader(&b).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || len(rows[0]) != len(CSVHeader) {
		t.Fatalf("rows: %v", rows)
	}
	php := rows[1]
	if php[2] != "PHP" || php[5] != "7.4.1" || php[7] != "Programming languages" || php[9] != "a;b" || php[10] != "eol" || php[11] != "false" {
		t.Errorf("%v", php)
	}
	if !strings.HasPrefix(rows[2][2], "'=") {
		t.Errorf("a formula must be neutralised: %q", rows[2][2])
	}
}

func TestSARIF(t *testing.T) {
	s := NewSARIF("test")
	s.Add(sample())
	var b bytes.Buffer
	if err := s.Write(&b); err != nil {
		t.Fatal(err)
	}
	var d struct {
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct{ Rules []struct{ ID string } }
			}
			Results []struct {
				RuleID, Level string
				Message       struct{ Text string }
			}
		}
	}
	if err := json.Unmarshal(b.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Version != "2.1.0" || len(d.Runs) != 1 {
		t.Fatalf("%s", b.String())
	}
	got := map[string]string{}
	for _, r := range d.Runs[0].Results {
		got[r.RuleID] = r.Level
	}
	want := map[string]string{"owf/header/strict-transport-security": "note", "owf/header/content-security-policy": "warning",
		"owf/cookie": "note", "owf/delivery/http-without-https-redirect": "warning", "owf/lifecycle/eol": "warning"}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	if len(d.Runs[0].Tool.Driver.Rules) != len(want) {
		t.Errorf("rules: %+v", d.Runs[0].Tool.Driver.Rules)
	}
}
