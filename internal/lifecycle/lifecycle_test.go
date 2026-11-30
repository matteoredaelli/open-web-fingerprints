// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package lifecycle

import (
	"context"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/domain"
	"github.com/matteoredaelli/open-web-fingerprints/schemas"
)

// now is the moment the tests judge support at; the fixture's dates are around it.
var now = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func fixture(t *testing.T) *Dataset {
	t.Helper()
	ds, err := Read(context.Background(), os.DirFS("testdata/snapshot"))
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

func product(t *testing.T, ds *Dataset, slug string) Product {
	t.Helper()
	for _, p := range ds.Products {
		if p.Slug == slug {
			return p
		}
	}
	t.Fatalf("no product %q", slug)
	return Product{}
}

func cycle(t *testing.T, p Product, name string) Cycle {
	t.Helper()
	for _, c := range p.Cycles {
		if c.Cycle == name {
			return c
		}
	}
	t.Fatalf("%s has no cycle %q", p.Slug, name)
	return Cycle{}
}

func TestReadFixture(t *testing.T) {
	ds := fixture(t)
	if len(ds.Products) != 4 || len(ds.Warnings) != 0 {
		t.Fatalf("products %d, warnings %v", len(ds.Products), ds.Warnings)
	}
	php := product(t, ds, "php")
	if php.Name != "PHP" || php.Category != "lang" {
		t.Errorf("php: %+v", php)
	}
	// Both spellings of the CPE give one key.
	if len(php.CPE) != 1 || php.CPE[0] != "php:php" {
		t.Errorf("php CPE: %v", php.CPE)
	}
	c := cycle(t, php, "8.2")
	if c.EOL.Date != "2026-12-31" || c.EOAS.Date != "2024-12-31" || c.Latest != "8.2.36" || c.ReleaseDate != "2022-12-08" {
		t.Errorf("php 8.2: %+v", c)
	}

	// jQuery writes every stage as a date, true or false.
	jq := product(t, ds, "jquery")
	if c := cycle(t, jq, "3"); c.EOAS.Date != "2026-01-17" || !c.EOL.Set || c.EOL.Flag || c.EOL.Date != "" {
		t.Errorf("jquery 3: eoas %+v eol %+v", c.EOAS, c.EOL)
	}
	if c := cycle(t, jq, "2"); !c.EOL.Flag || c.EOL.Date != "" || !c.EOL.Set {
		t.Errorf("jquery 2 eol: %+v", c.EOL)
	}
	// "3.10" must stay "3.10", not become the float 3.1.
	py := product(t, ds, "python")
	cycle(t, py, "3.10")
	cycle(t, py, "3.1")
	// A name is a release line, but not a numeric one.
	if c := cycle(t, product(t, ds, "sharepoint"), "subscription"); c.numeric != nil {
		t.Errorf("a named line must not be numeric: %+v", c)
	}
}

func TestReadErrors(t *testing.T) {
	good := "---\ntitle: X\nreleases:\n  - releaseCycle: \"1\"\n    releaseDate: 2020-01-01\n    eol: 2021-01-01\n---\n"
	cases := map[string]string{
		"bad date":         "---\ntitle: X\nreleases:\n  - releaseCycle: \"1\"\n    eol: next year\n---\n",
		"no front matter":  "title: X\n",
		"no releases":      "---\ntitle: X\n---\n",
		"no release cycle": "---\ntitle: X\nreleases:\n  - eol: 2021-01-01\n---\n",
	}
	for name, body := range cases {
		fsys := fstest.MapFS{"products/good.md": {Data: []byte(good)}, "products/bad.md": {Data: []byte(body)}}
		ds, err := Read(context.Background(), fsys)
		if err != nil {
			t.Errorf("%s: one bad file must not stop the read: %v", name, err)
			continue
		}
		if len(ds.Products) != 1 || len(ds.Warnings) != 1 || !strings.Contains(ds.Warnings[0], "products/bad.md") {
			t.Errorf("%s: products %d, warnings %v", name, len(ds.Products), ds.Warnings)
		}
	}
	if _, err := Read(context.Background(), fstest.MapFS{"products/bad.md": {Data: []byte("x")}}); err == nil {
		t.Error("a snapshot without a single product must be an error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Read(ctx, fstest.MapFS{"products/good.md": {Data: []byte(good)}}); err == nil {
		t.Error("a cancelled context must stop the read")
	}
}

func tech(id, slug, name string, cpe ...string) domain.Technology {
	return domain.Technology{ID: domain.TechnologyID("tech_" + id), Slug: slug, Name: name, CPE: cpe}
}

func TestLink(t *testing.T) {
	ds := fixture(t)
	techs := []domain.Technology{
		tech("1", "php", "PHP", "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"),
		// no CPE: found by name.
		tech("2", "jquery", "jQuery"),
		// the CPE of another product's plugin must not count: this is a Python plugin for WordPress.
		tech("3", "py-wp", "Python for WordPress", "cpe:2.3:a:python:python:*:*:*:*:*:wordpress:*:*"),
		tech("4", "sharepoint", "SharePoint"),
	}
	res, err := Link(ds, techs, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range res.Products {
		got[p.Product] = p.TechnologySlug + "/" + p.Match
	}
	if got["php"] != "php/cpe" || got["jquery"] != "jquery/name" || got["sharepoint"] != "sharepoint/name" {
		t.Errorf("links: %v", got)
	}
	if _, linked := got["python"]; linked || len(res.Unmatched) != 1 || res.Unmatched[0] != "python" {
		t.Errorf("python must stay unlinked (a plugin's CPE is not the language's): %v, unmatched %v", got, res.Unmatched)
	}
}

func TestLinkNeverChoosesBetweenCandidates(t *testing.T) {
	ds := fixture(t)
	techs := []domain.Technology{tech("1", "php", "PHP"), tech("2", "php-2", "php")}
	res, err := Link(ds, techs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Products) != 0 || len(res.Ambiguous) != 1 || !strings.Contains(res.Ambiguous[0], "php: 2 technologies fit (php, php-2)") {
		t.Errorf("products %v, ambiguous %v", res.Products, res.Ambiguous)
	}
}

func TestLinkOneProductPerTechnology(t *testing.T) {
	ds := &Dataset{Products: []Product{
		{Slug: "varnish", Name: "Varnish", Cycles: []Cycle{{Cycle: "7"}}},
		{Slug: "vinyl-cache", Name: "Vinyl Cache", CPE: []string{"varnish-cache:varnish"}, Cycles: []Cycle{{Cycle: "9"}}},
	}}
	techs := []domain.Technology{tech("1", "varnish", "Varnish", "cpe:2.3:a:varnish-cache:varnish:*:*:*:*:*:*:*:*")}
	res, err := Link(ds, techs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Products) != 1 || res.Products[0].Product != "varnish" {
		t.Fatalf("the first product (by file name) keeps the technology: %+v", res.Products)
	}
	if len(res.Ambiguous) != 1 || !strings.Contains(res.Ambiguous[0], "vinyl-cache: technology varnish is already linked to varnish") {
		t.Errorf("ambiguous: %v", res.Ambiguous)
	}
}

func TestLinkDecisionsWin(t *testing.T) {
	ds := fixture(t)
	techs := []domain.Technology{tech("1", "php", "PHP"), tech("2", "php-2", "php"), tech("3", "jquery", "jQuery"), tech("4", "jq2", "jQuery Mobile")}
	res, err := Link(ds, techs, Decisions{"php": "php-2", "jquery": "", "python": "jq2"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range res.Products {
		got[p.Product] = p.TechnologySlug + "/" + p.Match
	}
	if got["php"] != "php-2/map" || got["python"] != "jq2/map" {
		t.Errorf("decisions: %v", got)
	}
	if _, linked := got["jquery"]; linked || len(res.Ignored) != 1 || res.Ignored[0] != "jquery" {
		t.Errorf("a product decided \"\" must never be linked: %v, ignored %v", got, res.Ignored)
	}
	if _, err := Link(ds, techs, Decisions{"php": "no-such-technology"}); err == nil {
		t.Error("a decision naming a technology that does not exist must be an error, not silently dropped")
	}
}

func buildDoc(t *testing.T) *Document {
	t.Helper()
	ds := fixture(t)
	techs := []domain.Technology{tech("1", "php", "PHP"), tech("2", "jquery", "jQuery"), tech("3", "python", "Python"), tech("4", "sharepoint", "SharePoint")}
	res, err := Link(ds, techs, nil)
	if err != nil {
		t.Fatal(err)
	}
	doc := Build(res, strings.Repeat("a", 40), "unreviewed", "sha256:abc", now)
	b, err := doc.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.ValidateLifecycle(b); err != nil {
		t.Fatalf("the document must satisfy its schema: %v", err)
	}
	// The consumer parses the file, so the tests do too.
	parsed, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestAssess(t *testing.T) {
	doc := buildDoc(t)
	cases := []struct {
		tech, version string
		ok            bool
		cycle, status string
	}{
		{"tech_1", "8.2.7", true, "8.2", StatusSecurityOnly}, // eoas 2024-12-31 passed, eol 2026-12-31 not
		{"tech_1", "7.4.33", true, "7.4", StatusEOL},
		{"tech_1", "v8.5.1", true, "8.5", StatusSupported},
		{"tech_1", "8.2", true, "8.2", StatusSecurityOnly},
		{"tech_1", "8", false, "", ""},                     // "8" is in no line: 8.2 and 8.3 differ
		{"tech_2", "3.7.1", true, "3", StatusSecurityOnly}, // eol false, eoas passed
		{"tech_2", "2.2.4", true, "2", StatusEOL},          // eol true without a date
		{"tech_2", "4.1.0", true, "4", StatusSupported},
		{"tech_3", "3.10.1", true, "3.10", StatusEOL}, // not in 3.1 (eol 2012)
		{"tech_3", "3.1.5", true, "3.1", StatusEOL},
		{"tech_3", "3.1", true, "3.1", StatusEOL},
		{"tech_3", "3.100.0", false, "", ""},
		{"tech_4", "subscription", false, "", ""},
		{"tech_9", "1.0", false, "", ""},
		{"tech_1", "latest", false, "", ""},
		{"tech_1", "05187", false, "", ""},    // a hash read as a version
		{"tech_1", "20240115", false, "", ""}, // a build date
		{"tech_1", "", false, "", ""},
	}
	for _, c := range cases {
		a, ok := doc.Assess(c.tech, c.version, now)
		if ok != c.ok || a.Cycle != c.cycle || a.Status != c.status {
			t.Errorf("%s %q: got %+v ok=%v, want cycle %q status %q ok=%v", c.tech, c.version, a, ok, c.cycle, c.status, c.ok)
		}
	}
	if a, _ := doc.Assess("tech_1", "8.2.7", now); a.Product != "php" || a.EOL != "2026-12-31" || a.EOAS != "2024-12-31" || a.Latest != "8.2.36" {
		t.Errorf("assessment details: %+v", a)
	}
}

func TestAssessTurnsWithTime(t *testing.T) {
	doc := buildDoc(t)
	before := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	if a, _ := doc.Assess("tech_1", "8.2.7", before); a.Status != StatusSecurityOnly {
		t.Errorf("the day before eol: %+v", a)
	}
	if a, _ := doc.Assess("tech_1", "8.2.7", before.AddDate(0, 0, 1)); a.Status != StatusEOL {
		t.Errorf("on the eol date the line is over: %+v", a)
	}
}

func TestDocumentIsDeterministic(t *testing.T) {
	a, b := buildDoc(t), buildDoc(t)
	ja, _ := a.JSON()
	jb, _ := b.JSON()
	if string(ja) != string(jb) {
		t.Error("two builds of the same input differ")
	}
	if !strings.Contains(string(ja), `"redistributable": "unreviewed"`) || !strings.Contains(string(ja), "internal use only") {
		t.Error("the document must say that the source is unreviewed")
	}
}

func TestSchemaRejectsBadDocuments(t *testing.T) {
	doc := buildDoc(t)
	good, _ := doc.JSON()
	for name, mutate := range map[string]func(string) string{
		"bad date":  func(s string) string { return strings.Replace(s, `"2026-12-31"`, `"31/12/2026"`, 1) },
		"bad match": func(s string) string { return strings.Replace(s, `"match": "name"`, `"match": "guess"`, 1) },
		"no redistrib.": func(s string) string {
			return strings.Replace(s, `"redistributable": "unreviewed"`, `"redistributable": "maybe"`, 1)
		},
		"extra property": func(s string) string {
			return strings.Replace(s, `"schema_version"`, `"vulnerabilities": [], "schema_version"`, 1)
		},
	} {
		bad := mutate(string(good))
		if bad == string(good) {
			t.Fatalf("%s: the mutation changed nothing", name)
		}
		if err := schemas.ValidateLifecycle([]byte(bad)); err == nil {
			t.Errorf("%s: must not validate", name)
		}
	}
}
