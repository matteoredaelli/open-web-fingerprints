// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/lifecycle"
	"github.com/matteoredaelli/open-web-fingerprints/schemas"
)

const lifecycleSnapshot = "../../internal/lifecycle/testdata/snapshot"

var lifecycleRevision = strings.Repeat("c", 40)

func TestLifecycleBuild(t *testing.T) {
	nowFunc = func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }
	dir := t.TempDir()
	db := filepath.Join(dir, "owf.db")
	mustRun(t, db, "init")
	mustRun(t, db, "import", "enthec-webappanalyzer", "--snapshot", fixture, "--revision", "9e52f10")
	exp := filepath.Join(dir, "registry.json")
	mustRun(t, db, "export", "--include-unreviewed", "-o", exp)
	out := filepath.Join(dir, "lifecycle.json")
	build := []string{"lifecycle", "build", "--registry", exp, "--snapshot", lifecycleSnapshot, "--revision", lifecycleRevision, "-o", out}

	// The source is not reviewed for redistribution: nothing is written without saying so.
	if _, err := run(t, db, build...); err == nil || !strings.Contains(err.Error(), "--include-unreviewed") {
		t.Fatalf("build must refuse without --include-unreviewed, got %v", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a refused build wrote the file")
	}

	text := mustRun(t, db, append(build, "--include-unreviewed")...)
	if !strings.Contains(text, "products linked") || !strings.Contains(text, "internal use only") {
		t.Errorf("report: %s", text)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := schemas.ValidateLifecycle(b); err != nil {
		t.Fatal(err)
	}
	doc, err := lifecycle.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Source.Revision != lifecycleRevision || doc.Source.Redistributable != "unreviewed" || doc.Registry == nil || !strings.HasPrefix(doc.Registry.ContentSHA256, "sha256:") {
		t.Errorf("provenance of the document: %+v registry %+v", doc.Source, doc.Registry)
	}
	var php *lifecycle.DocProduct
	for i := range doc.Products {
		if doc.Products[i].Product == "php" {
			php = &doc.Products[i]
		}
	}
	if php == nil || php.TechnologySlug != "php" || !strings.HasPrefix(php.TechnologyID, "tech_") {
		t.Fatalf("php must be linked to the registry's php: %+v", doc.Products)
	}
	if a, ok := doc.Assess(php.TechnologyID, "7.4.33", nowFunc()); !ok || a.Status != lifecycle.StatusEOL {
		t.Errorf("PHP 7.4.33: %+v ok=%v", a, ok)
	}

	// Decisions: a product ignored by decision is not in the file.
	m := filepath.Join(dir, "map.json")
	if err := os.WriteFile(m, []byte(`{"php": ""}`), 0o644); err != nil {
		t.Fatal(err)
	}
	mustRun(t, db, append(build, "--include-unreviewed", "--map", m)...)
	b, _ = os.ReadFile(out)
	if strings.Contains(string(b), `"product": "php"`) {
		t.Error("php was decided \"never link\" and is still in the file")
	}
}

func TestLifecycleBuildErrors(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "owf.db")
	mustRun(t, db, "init")
	mustRun(t, db, "import", "enthec-webappanalyzer", "--snapshot", fixture, "--revision", "9e52f10")
	exp := filepath.Join(dir, "registry.json")
	mustRun(t, db, "export", "--include-unreviewed", "-o", exp)
	bad := filepath.Join(dir, "map.json")
	if err := os.WriteFile(bad, []byte(`{"php": "no-such-technology"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	notJSON := filepath.Join(dir, "notjson")
	if err := os.WriteFile(notJSON, []byte("registry"), 0o644); err != nil {
		t.Fatal(err)
	}
	base := []string{"lifecycle", "build", "--include-unreviewed", "-o", filepath.Join(dir, "l.json")}
	cases := map[string][]string{
		"no registry":          append(append([]string{}, base...), "--snapshot", lifecycleSnapshot, "--revision", lifecycleRevision),
		"snapshot no revision": append(append([]string{}, base...), "--registry", exp, "--snapshot", lifecycleSnapshot),
		"short revision":       append(append([]string{}, base...), "--registry", exp, "--snapshot", lifecycleSnapshot, "--revision", "abc"),
		"registry not export":  append(append([]string{}, base...), "--registry", notJSON, "--snapshot", lifecycleSnapshot, "--revision", lifecycleRevision),
		"unknown slug in map":  append(append([]string{}, base...), "--registry", exp, "--snapshot", lifecycleSnapshot, "--revision", lifecycleRevision, "--map", bad),
		"missing snapshot":     append(append([]string{}, base...), "--registry", exp, "--snapshot", "/nonexistent", "--revision", lifecycleRevision),
	}
	for name, args := range cases {
		if _, err := run(t, db, args...); err == nil {
			t.Errorf("%s: must fail", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "l.json")); err == nil {
		t.Error("a failed build left a file")
	}
}
