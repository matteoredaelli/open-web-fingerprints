// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package curated

import (
	"context"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/matteoredaelli/open-web-fingerprints/internal/extractor"
	"github.com/matteoredaelli/open-web-fingerprints/internal/extractor/extractortest"
)

// The real rule files are the fixture: they are the project's own data, so a
// bad example fails here before an import does.
func repoSource() extractor.Source {
	return extractor.Source{
		ID: "owf-curated", Revision: "test", License: "GPL-3.0-or-later",
		FS: os.DirFS("../../.."),
	}
}

func TestContract(t *testing.T) {
	extractortest.RunContract(t, New(), repoSource())
}

func extract(t *testing.T, body string) (*extractor.ExtractionResult, error) {
	t.Helper()
	return New().Extract(context.Background(), extractor.Source{
		ID: "c", FS: fstest.MapFS{"curated/t.yaml": {Data: []byte(body)}},
	})
}

const okRule = `
technologies:
  - key: acme
    name: Acme
    categories: [Analytics]
    rules:
      - id: script
        observation: script_url
        operator: regex
        pattern: 'cdn\.acme\.com/'
        basis: test
        match: ['https://cdn.acme.com/a.js']
        nomatch: ['https://example.com/a.js']
`

func TestRealFilesHaveRules(t *testing.T) {
	res, err := New().Extract(context.Background(), repoSource())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Technologies) == 0 || len(res.Fingerprints) < len(res.Technologies) {
		t.Fatalf("technologies %d, fingerprints %d", len(res.Technologies), len(res.Fingerprints))
	}
	for _, f := range res.Fingerprints {
		if f.Confidence != nil {
			t.Errorf("%s: curated rules carry no confidence", f.TechnologyKey)
		}
	}
}

func TestAccepts(t *testing.T) {
	res, err := extract(t, okRule)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Technologies) != 1 || len(res.Fingerprints) != 1 || res.Fingerprints[0].RegexFlavor != "re2" {
		t.Fatalf("%+v", res)
	}
}

func TestRefuses(t *testing.T) {
	cases := map[string]struct{ from, to, want string }{
		"example that does not match": {"https://cdn.acme.com/a.js", "https://other.com/a.js", "should match"},
		"nomatch that matches":        {"https://example.com/a.js", "https://cdn.acme.com/b.js", "should not match"},
		"no basis":                    {"basis: test", "basis: ' '", "no basis"},
		"bad regex":                   {`cdn\.acme\.com/`, `(?<n>x)(?=y)`, "not RE2"},
		"unknown operator":            {"operator: regex", "operator: fuzzy", "unknown operator"},
		"unknown field":               {"basis: test", "basis: test\n        confidence: 0.9", "field confidence"},
		"bad key":                     {"key: acme", "key: Acme", "lower case"},
		"no category":                 {"categories: [Analytics]", "categories: []", "no category"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			body := strings.Replace(okRule, c.from, c.to, 1)
			if body == okRule {
				t.Fatal("test replaced nothing")
			}
			_, err := extract(t, body)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
	t.Run("regex without a negative example", func(t *testing.T) {
		body := strings.Replace(okRule, "nomatch: ['https://example.com/a.js']", "", 1)
		if _, err := extract(t, body); err == nil || !strings.Contains(err.Error(), "nomatch") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("duplicate technology", func(t *testing.T) {
		body := okRule + strings.Replace(okRule, "technologies:", "", 1)
		if _, err := extract(t, body); err == nil || !strings.Contains(err.Error(), "also in") {
			t.Fatalf("got %v", err)
		}
	})
}
