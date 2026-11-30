// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package client_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/scantest"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
	"github.com/matteoredaelli/open-web-fingerprints/scan/client"
)

func TestScan(t *testing.T) {
	reg, err := client.ParseRegistry(scantest.RegistryJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	if reg.Ref().ContentSHA256 == "" {
		t.Error("the registry reference has no hash")
	}
	srv := scantest.Site()
	defer srv.Close()

	// The test site is on a local address: refused unless asked for.
	if _, err := client.Scan(context.Background(), reg, client.Options{NoFavicon: true}, srv.URL); err == nil {
		t.Fatal("a local address must be refused by default")
	}
	res, err := client.Scan(context.Background(), reg, client.Options{AllowPrivate: true, NoFavicon: true}, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Validate(res); err != nil {
		t.Fatalf("the result must satisfy its schema: %v", err)
	}
	found := false
	for _, tc := range res.Technologies {
		found = found || tc.Name == "PHP"
	}
	if !found {
		t.Errorf("PHP not found among %d technologies", len(res.Technologies))
	}
}

func TestScanWithoutRegistry(t *testing.T) {
	if _, err := client.Scan(context.Background(), nil, client.Options{}, "example.org"); err == nil {
		t.Error("no registry must be an error")
	}
}

// Scanning a site with a registry export written by `owf export`.
func ExampleScan() {
	reg, err := client.LoadRegistry("registry.json")
	if err != nil {
		return
	}
	res, err := client.Scan(context.Background(), reg, client.Options{DNS: true, Depth: 1}, "https://example.org")
	if err != nil {
		return
	}
	for _, tc := range res.Technologies {
		_ = tc.Name + " " + tc.Version
	}
}

func TestLifecycle(t *testing.T) {
	reg, err := client.ParseRegistry(scantest.RegistryJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	srv := scantest.Site()
	defer srv.Close()
	plain, err := client.Scan(context.Background(), reg, client.Options{AllowPrivate: true, NoFavicon: true}, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var phpID string
	for _, tc := range plain.Technologies {
		if tc.Name == "PHP" {
			phpID = tc.ID
		}
	}
	if phpID == "" {
		t.Fatal("the test site must show PHP")
	}
	doc := `{"schema_version":"0.1.0","notice":"n","source":{"slug":"endoflife-date","name":"endoflife.date","url":"https://example.org","license":"MIT","revision":"r","redistributable":"unreviewed"},
	"products":[{"product":"php","name":"PHP","technology_id":"` + phpID + `","technology_slug":"php","match":"map","cycles":[{"cycle":"8.2","eol":"2020-01-01"}]}]}`
	lc, err := client.ParseLifecycle([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Scan(context.Background(), reg, client.Options{AllowPrivate: true, NoFavicon: true, Lifecycle: lc}, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Validate(res); err != nil {
		t.Fatalf("the result must satisfy its schema: %v", err)
	}
	var got *scan.Lifecycle
	for _, tc := range res.Technologies {
		if tc.Name == "PHP" {
			got = tc.Lifecycle
		}
	}
	if got == nil || got.Status != "eol" || got.Cycle != "8.2" || res.LifecycleSource == nil {
		t.Errorf("lifecycle: %+v source %+v", got, res.LifecycleSource)
	}

	// A file that does not satisfy the schema is refused, not half-read.
	if _, err := client.ParseLifecycle([]byte(`{"products": []}`)); err == nil {
		t.Error("an invalid lifecycle file must be refused")
	}
	if _, err := client.LoadLifecycle("/nonexistent/lifecycle.json"); err == nil {
		t.Error("a missing file must be an error")
	}
}

func TestLoadThirdPartyLists(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "mine.txt")
	if err := os.WriteFile(good, []byte("tracker.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.LoadThirdPartyLists([]string{"tracking=domains:" + good}); err != nil {
		t.Fatal(err)
	}
	for name, spec := range map[string]string{
		"no category":      "domains:" + good,
		"unknown category": "nope=domains:" + good,
		"unknown format":   "ads=csv:" + good,
		"missing file":     "ads=domains:" + filepath.Join(dir, "absent.txt"),
	} {
		if _, err := client.LoadThirdPartyLists([]string{spec}); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
	// The same file twice is the same list name: refused.
	if _, err := client.LoadThirdPartyLists([]string{"ads=domains:" + good, "tracking=domains:" + good}); err == nil {
		t.Error("two lists with one name must be refused")
	}
}

func TestExtractSelectors(t *testing.T) {
	reg, err := client.ParseRegistry(scantest.RegistryJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	srv := scantest.Site()
	defer srv.Close()
	// A selector that does not parse is refused before any request is made.
	for _, bad := range [][]string{{"h1["}, {""}, {"div::prop(x)"}, {"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"}} {
		if err := client.ValidateSelectors(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
		if _, err := client.Scan(context.Background(), reg, client.Options{AllowPrivate: true, NoFavicon: true, Extract: bad}, srv.URL); err == nil {
			t.Errorf("scan with %q must fail", bad)
		}
	}
	res, err := client.Scan(context.Background(), reg, client.Options{AllowPrivate: true, NoFavicon: true, Extract: []string{"title", "a::attr(href)"}}, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Validate(res); err != nil {
		t.Fatal(err)
	}
	if res.Pages[0].Facts == nil || res.Pages[0].Facts.Title != "Acme" {
		t.Errorf("facts: %+v", res.Pages[0].Facts)
	}
	found := map[string]bool{}
	for _, e := range res.Extracts {
		found[e.Selector] = true
	}
	if !found["title"] || !found["a::attr(href)"] {
		t.Errorf("extracts: %+v", res.Extracts)
	}
}
