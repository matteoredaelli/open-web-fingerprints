// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/batch"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// trimCount drops the "N sites" line the command writes to the error output (run merges the two).
func trimCount(s string) string {
	s = strings.TrimSuffix(s, "\n")
	if i := strings.LastIndex(s, "\n"); i >= 0 && strings.HasSuffix(s, " sites") {
		return s[:i+1]
	}
	return s + "\n"
}

func TestBatchExportFiltersFieldsAndSort(t *testing.T) {
	db := filepath.Join(t.TempDir(), "b.db")
	st, err := batch.Open(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	save := func(domain string, status int, techs ...scan.Technology) {
		t.Helper()
		if _, err := st.Add(ctx, []batch.Site{{Domain: domain}}); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(scan.Result{Technologies: techs})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDone(ctx, domain, status, b, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	nginx := func(v string, kev bool, score float64) scan.Technology {
		return scan.Technology{Name: "nginx", Slug: "nginx", Version: v, Confidence: 0.5, Advisories: &scan.Advisories{Listed: []scan.Advisory{{
			ID: "CVE-2021-0001", KnownExploited: kev, Severity: []scan.Severity{{Source: "nvd", Type: "Primary", Version: "3.1", Vector: "v", BaseScore: score}}}}}}
	}
	save("a.org", 200, nginx("1.18.0", false, 9.8))
	save("b.org", 200, nginx("1.20.0", true, 5))
	save("c.org", 404, scan.Technology{Name: "Hugo", Slug: "hugo", Confidence: 0.5})
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	out, err := run(t, "", "batch", "export", "--db", db, "--fields", "domain,technology,known_exploited,max_cvss", "--sort", "kev", "--with-advisories")
	if err != nil {
		t.Fatal(err)
	}
	out = trimCount(out)
	want := "domain,technology,known_exploited,max_cvss\nb.org,nginx,1,5\na.org,nginx,0,9.8\n"
	if out != want {
		t.Errorf("got\n%s\nwant\n%s", out, want)
	}
	out, err = run(t, "", "batch", "export", "--db", db, "--fields", "domain", "--min-cvss", "9", "--http-status", "200")
	if err != nil || trimCount(out) != "domain\na.org\n" {
		t.Errorf("min-cvss: %q %v", out, err)
	}
	out, err = run(t, "", "batch", "export", "--db", db, "--format", "jsonl", "--kev")
	out = trimCount(out)
	if err != nil || strings.Count(out, "\n") != 1 || !strings.Contains(out, "1.20.0") {
		t.Errorf("jsonl --kev: %q %v", out, err)
	}
	if _, err := run(t, "", "batch", "export", "--db", db, "--fields", "nope"); err == nil {
		t.Error("an unknown field was accepted")
	}
	if _, err := run(t, "", "batch", "export", "--db", db, "--sort", "risk"); err == nil {
		t.Error("an unknown sort was accepted")
	}
}
