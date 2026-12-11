// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/batch"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

func writeResult(t *testing.T, dir, name string, r scan.Result) string {
	t.Helper()
	b, _ := json.Marshal(r)
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func baseResult(version string) scan.Result {
	return scan.Result{SchemaVersion: scan.SchemaVersion, ScannedAt: time.Now(),
		Target:       scan.Target{URL: "https://x.example/", RegistrableDomain: "x.example"},
		Pages:        []scan.Page{{Status: 200, FinalURL: "https://x.example/"}},
		Technologies: []scan.Technology{{ID: "t1", Name: "PHP", Version: version, Evidence: []scan.Evidence{{RuleID: "fp_1", Observation: "html", Source: "s", Health: "unknown"}}}},
		Registry:     scan.RegistryRef{ContentSHA256: "sha256:a"}, Coverage: scan.Coverage{RulesTotal: 10}}
}

func TestDiffCommand(t *testing.T) {
	dir := t.TempDir()
	a := writeResult(t, dir, "a.json", baseResult("8.1.0"))
	b := writeResult(t, dir, "b.json", baseResult("8.2.1"))
	out, err := run(t, "", "diff", a, b)
	if err != nil || !strings.Contains(out, "~ PHP: 8.1.0 -> 8.2.1") {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err = run(t, "", "diff", a, a)
	if err != nil || !strings.Contains(out, "no difference") {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err = run(t, "", "diff", "--json", a, b)
	var d struct{ Total int }
	if err != nil || json.Unmarshal([]byte(out), &d) != nil || d.Total != 1 {
		t.Fatalf("%v\n%s", err, out)
	}
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"hello":1}`), 0o600)
	if _, err := run(t, "", "diff", a, bad); err == nil {
		t.Error("a file that is not a result must be refused")
	}
}

func TestClusterAndRulesCommands(t *testing.T) {
	ctx := context.Background()
	db := filepath.Join(t.TempDir(), "b.db")
	st, err := batch.Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Add(ctx, []batch.Site{{Domain: "a.example", Rank: 1}, {Domain: "b.example", Rank: 2}, {Domain: "c.example", Rank: 3}})
	for d, id := range map[string]string{"a.example": "111", "b.example": "111", "c.example": "222"} {
		r := baseResult("8.1.0")
		r.Identifiers = []scan.Identifier{{Kind: "hotjar", Value: id}}
		if id == "111" { // the two linked sites also share the AdSense documentation value
			r.Identifiers = append(r.Identifiers, scan.Identifier{Kind: "google_adsense", Value: "pub-1234567890123456"})
		}
		b, _ := json.Marshal(r)
		_ = st.SaveDone(ctx, d, 200, b, time.Now())
	}
	_ = st.Close()

	out, err := run(t, "", "cluster", "--db", db)
	if err != nil || !strings.Contains(out, "GROUP 1 (2 sites): a.example, b.example") || !strings.Contains(out, "hotjar 111") || strings.Contains(out, "c.example") {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "placeholder keys were ignored") || !strings.Contains(out, "google_adsense pub-1234567890123456") {
		t.Errorf("the placeholder key must be listed as ignored:\n%s", out)
	}
	if n := strings.Count(out, "google_adsense pub-1234567890123456"); n != 1 {
		t.Errorf("the placeholder key appears %d times, it must not be shared evidence:\n%s", n, out)
	}
	if _, err := run(t, "", "cluster", "--db", db, "--min-size", "1"); err == nil {
		t.Error("min size below 2 must be refused")
	}
	out, err = run(t, "", "batch", "rules", "--db", db)
	if err != nil || !strings.Contains(out, "fp_1") || !strings.Contains(out, "100.0%") {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err = run(t, "", "batch", "rules", "--db", db, "--json")
	var rep struct {
		Reached int
		Rules   []struct{ Sites int }
	}
	if err != nil || json.Unmarshal([]byte(out), &rep) != nil || rep.Reached != 3 || len(rep.Rules) != 1 || rep.Rules[0].Sites != 3 {
		t.Fatalf("%v\n%s", err, out)
	}
}
