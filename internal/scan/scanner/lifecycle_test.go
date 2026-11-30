// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/domain"
	"github.com/matteoredaelli/open-web-fingerprints/internal/lifecycle"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/scantest"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// phpDoc is a lifecycle document that knows PHP (real dates from the endoflife.date fixture)
// under the technology ID given.
func phpDoc(t *testing.T, id, registrySHA string) *lifecycle.Document {
	t.Helper()
	ds, err := lifecycle.Read(context.Background(), os.DirFS("../../lifecycle/testdata/snapshot"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := lifecycle.Link(ds, []domain.Technology{{ID: domain.TechnologyID(id), Slug: "php", Name: "PHP"}}, lifecycle.Decisions{"php": "php"})
	if err != nil {
		t.Fatal(err)
	}
	doc := lifecycle.Build(res, "601e296789afdd2110b87cdcc32ae86acd9d41a6", "unreviewed", registrySHA, time.Now())
	return &doc
}

func TestScanWithLifecycle(t *testing.T) {
	srv := scantest.Site()
	defer srv.Close()
	opt := options(t)
	plain, err := Scan(context.Background(), opt, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	php := tech(plain, "PHP")
	if php == nil || php.Version != "8.2.1" {
		t.Fatalf("the test site must show PHP 8.2.1: %+v", php)
	}
	if php.Lifecycle != nil || plain.LifecycleSource != nil {
		t.Fatal("without a lifecycle file the result must carry no lifecycle")
	}

	opt.Lifecycle = phpDoc(t, php.ID, plain.Registry.ContentSHA256)
	res, err := Scan(context.Background(), opt, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(res); err != nil {
		t.Fatalf("the result must satisfy its schema: %v", err)
	}
	l := tech(res, "PHP").Lifecycle
	// The scan clock is 2026-11-20: active support of 8.2 ended 2024-12-31, life ends 2026-12-31.
	if l == nil || l.Cycle != "8.2" || l.Status != lifecycle.StatusSecurityOnly || l.EOL != "2026-12-31" || l.EOAS != "2024-12-31" || l.Product != "php" {
		t.Fatalf("PHP lifecycle: %+v", l)
	}
	// 8.2.1 is a patch release behind the newest of its line.
	if l.Latest == "" || l.BehindLatest == nil || !*l.BehindLatest {
		t.Errorf("PHP 8.2.1 must be behind %q: %+v", l.Latest, l)
	}
	ref := res.LifecycleSource
	if ref == nil || ref.Source != "endoflife-date" || ref.License != "MIT" || ref.Redistributable != "unreviewed" || ref.Revision == "" || ref.Notice == "" {
		t.Errorf("lifecycle source: %+v", ref)
	}
	for _, w := range res.Warnings {
		if w.Code == "lifecycle_other_registry" {
			t.Errorf("the file was built for this registry: %+v", w)
		}
	}
	// Another technology with a version is untouched: the file does not know it.
	if four := tech(res, "4D"); four == nil || four.Lifecycle != nil {
		t.Errorf("4D: %+v", four)
	}
}

func TestLifecycleOfAnotherRegistryIsUsedAndSaid(t *testing.T) {
	srv := scantest.Site()
	defer srv.Close()
	opt := options(t)
	plain, _ := Scan(context.Background(), opt, srv.URL)
	opt.Lifecycle = phpDoc(t, tech(plain, "PHP").ID, "sha256:0000000000000000000000000000000000000000000000000000000000000000")
	res, err := Scan(context.Background(), opt, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if tech(res, "PHP").Lifecycle == nil {
		t.Error("technology IDs are stable: the file is still used")
	}
	found := false
	for _, w := range res.Warnings {
		found = found || w.Code == "lifecycle_other_registry"
	}
	if !found {
		t.Errorf("a file linked to another export must be reported: %+v", res.Warnings)
	}
}

func TestApplyLifecycleRules(t *testing.T) {
	doc := phpDoc(t, "tech_00000000-0000-7000-8000-000000000001", "")
	at := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	techs := []scan.Technology{
		{ID: "tech_00000000-0000-7000-8000-000000000001", Name: "PHP", Version: "7.4.33"},
		{ID: "tech_00000000-0000-7000-8000-000000000001", Name: "PHP without version"},
		// shown as one with the record the file knows
		{ID: "tech_00000000-0000-7000-8000-000000000009", Name: "PHP again", Version: "8.3.1", SameName: []string{"tech_00000000-0000-7000-8000-000000000001"}},
		{ID: "tech_00000000-0000-7000-8000-000000000001", Name: "PHP odd version", Version: "latest"},
	}
	ref, warns := applyLifecycle(doc, techs, "sha256:x", at, nil)
	if techs[0].Lifecycle == nil || techs[0].Lifecycle.Status != lifecycle.StatusEOL {
		t.Errorf("7.4.33: %+v", techs[0].Lifecycle)
	}
	if techs[1].Lifecycle != nil || techs[3].Lifecycle != nil {
		t.Error("a technology with no version, or one that is not a number, has no line")
	}
	if techs[2].Lifecycle == nil || techs[2].Lifecycle.Cycle != "8.3" {
		t.Errorf("a technology shown as one with the known record: %+v", techs[2].Lifecycle)
	}
	if ref == nil || len(warns) != 0 {
		t.Errorf("ref %+v, warnings %v (a file without a registry hash cannot mismatch)", ref, warns)
	}
}
