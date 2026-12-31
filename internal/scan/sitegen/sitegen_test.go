// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package sitegen

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/stats"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

type fake struct{ res map[string]scan.Result }

func (f fake) Totals(context.Context) (stats.Totals, error) {
	return stats.Totals{Listed: len(f.res), Scanned: len(f.res)}, nil
}
func (f fake) Meta(context.Context) (map[string]string, error) { return nil, nil }
func (f fake) EachDone(_ context.Context, fn func(string, int, []byte) error) error {
	for _, d := range []string{"1site.example", "alpha.example", "beta.co.uk", "zeta.example"} {
		r, ok := f.res[d]
		if !ok {
			continue
		}
		b, _ := json.Marshal(r)
		if err := fn(d, 200, b); err != nil {
			return err
		}
	}
	return fn("bad.example", 200, []byte("{not json"))
}

func result(host string, techs ...scan.Technology) scan.Result {
	return scan.Result{
		SchemaVersion: scan.SchemaVersion, ScannedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Scanner: "t",
		Target:       scan.Target{Input: host, URL: "https://" + host + "/", Host: host, RegistrableDomain: host},
		Pages:        []scan.Page{{FinalURL: "https://" + host + "/", Status: 200, Facts: &scan.PageFacts{Lang: "en"}}},
		Technologies: techs,
	}
}

func tc(slug, name string, cats ...string) scan.Technology {
	return scan.Technology{Slug: slug, Name: name, Categories: cats, Confidence: 0.5, Sources: []string{"s"}}
}

func input() (fake, *scan.Stats) {
	hostile := tc("evil", `<script>alert(1)</script>`, "Cat")
	hostile.Version = `"><img src=x>`
	gen := tc("gen", "Generic Thing", "Cat")
	gen.Generic = true
	f := fake{res: map[string]scan.Result{
		"1site.example": result("1site.example", tc("nginx", "Nginx", "Web servers", "Web servers"), hostile),
		"alpha.example": result("alpha.example", tc("nginx", "Nginx", "Web servers"), gen),
		"beta.co.uk":    result("beta.co.uk", tc("nginx", "Nginx", "Web servers"), tc("wp", "WordPress", "CMS")),
		"zeta.example":  result("zeta.example", tc("wp", "WordPress", "CMS")),
	}}
	st := &scan.Stats{SchemaVersion: scan.StatsSchemaVersion, GeneratedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC),
		Sites:    scan.StatsSites{Listed: 4, Scanned: 4, Reached: 4},
		Registry: scan.StatsSource{Notice: "internal use only"}}
	return f, st
}

func read(t *testing.T, dir, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBuildPagesAndNavigation(t *testing.T) {
	f, st := input()
	dir := t.TempDir()
	sum, err := Build(context.Background(), f, dir, Options{Stats: st, Sites: true, MinSites: 1})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Sites != 4 || sum.SitePages != 4 || sum.Unreadable != 1 || sum.Technologies != 3 {
		t.Fatalf("summary %+v", sum)
	}
	for _, rel := range []string{
		"index.html", "stats.html", "method.html", "sites/index.html", "sites/0-9/index.html", "sites/a/index.html",
		"sites/0-9/1site.example.html", "sites/b/beta.co.uk.html", "technologies/index.html", "technologies/nginx/index.html",
		"technologies/az/n/index.html", "categories/index.html", "categories/web-servers/index.html", "roles/index.html", "tld/index.html", "tld/uk/index.html", marker,
	} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			t.Errorf("missing %s", rel)
		}
	}
	ng := read(t, dir, "technologies/nginx/index.html")
	if !strings.Contains(ng, "alpha.example") || !strings.Contains(ng, `href="../../sites/a/alpha.example.html"`) {
		t.Errorf("technology page does not list and link its sites")
	}
	if strings.Contains(read(t, dir, "technologies/index.html"), "Generic Thing") {
		t.Errorf("a generic technology is in the directory")
	}
	if !strings.Contains(read(t, dir, "sites/0-9/1site.example.html"), `href="../../technologies/index.html"`) {
		t.Errorf("a site report has no navigation")
	}
	if strings.Count(read(t, dir, "technologies/nginx/index.html"), "Web servers") < 1 {
		t.Errorf("category missing")
	}
	if !strings.Contains(read(t, dir, "index.html"), "internal use only") {
		t.Errorf("the notice is not on the home page")
	}
	roles := read(t, dir, "roles/index.html")
	if !strings.Contains(roles, "Application platforms") || !strings.Contains(roles, "Infrastructure") || !strings.Contains(roles, "Web servers") || !strings.Contains(roles, "CMS") {
		t.Errorf("role directory is missing mapped groups or categories")
	}
}

func TestEscapingOfSiteText(t *testing.T) {
	f, st := input()
	dir := t.TempDir()
	if _, err := Build(context.Background(), f, dir, Options{Stats: st, MinSites: 1}); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"technologies/evil/index.html", "technologies/index.html", "sites/0-9/index.html"} {
		s := read(t, dir, rel)
		if strings.Contains(s, "<script>alert(1)") || strings.Contains(s, `"><img`) {
			t.Errorf("%s: unescaped text from a site", rel)
		}
	}
}

func TestWithoutSitesNoSitePagesAndNoLinks(t *testing.T) {
	f, st := input()
	dir := t.TempDir()
	sum, err := Build(context.Background(), f, dir, Options{Stats: st, MinSites: 1})
	if err != nil {
		t.Fatal(err)
	}
	if sum.SitePages != 0 {
		t.Fatalf("site pages written without --sites")
	}
	if _, err := os.Stat(filepath.Join(dir, "sites/a/alpha.example.html")); err == nil {
		t.Errorf("site page exists")
	}
	if strings.Contains(read(t, dir, "sites/a/index.html"), "alpha.example.html") {
		t.Errorf("list links to a page that does not exist")
	}
}

func TestPagination(t *testing.T) {
	f, st := input()
	dir := t.TempDir()
	if _, err := Build(context.Background(), f, dir, Options{Stats: st, MinSites: 1, PageSize: 1}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, dir, "technologies/nginx/index.html"), `href="page-2.html"`) {
		t.Errorf("no next link")
	}
	if !strings.Contains(read(t, dir, "technologies/nginx/page-3.html"), `href="page-2.html"`) {
		t.Errorf("no previous link on the last page")
	}
}

func TestMinSitesLeavesTechnologiesOut(t *testing.T) {
	f, st := input()
	dir := t.TempDir()
	sum, err := Build(context.Background(), f, dir, Options{Stats: st, MinSites: 2})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Technologies != 2 || sum.NotListed != 1 {
		t.Fatalf("summary %+v", sum)
	}
	if _, err := os.Stat(filepath.Join(dir, "technologies/evil")); err == nil {
		t.Errorf("page for a technology below the threshold")
	}
}

func TestDeterministicAndReplacesItsOwnOutput(t *testing.T) {
	f, st := input()
	a, b := t.TempDir(), t.TempDir()
	for _, d := range []string{a, b} {
		if _, err := Build(context.Background(), f, d, Options{Stats: st, Sites: true, MinSites: 1}); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range []string{"index.html", "technologies/nginx/index.html", "sites/a/alpha.example.html", "stats.html"} {
		if read(t, a, rel) != read(t, b, rel) {
			t.Errorf("%s differs between two builds", rel)
		}
	}
	// A second build into the same directory replaces the pages: no stale site page stays.
	if _, err := Build(context.Background(), f, a, Options{Stats: st, MinSites: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(a, "sites/a/alpha.example.html")); err == nil {
		t.Errorf("stale site page left behind")
	}
}

func TestRefusesForeignDirectory(t *testing.T) {
	f, st := input()
	dir := t.TempDir()
	keep := filepath.Join(dir, "precious.txt")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Build(context.Background(), f, dir, Options{Stats: st}); err == nil {
		t.Fatal("built into a directory that was not made by a build")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("a foreign file was touched")
	}
}

func TestSafeNameIsNeverAPath(t *testing.T) {
	for _, in := range []string{"../../etc/passwd", "a/b", `x"y`, "..", ""} {
		out := safeName(in)
		if strings.ContainsAny(out, `/\"`) || out == ".." || out == "" {
			t.Errorf("safeName(%q) = %q", in, out)
		}
	}
}

func TestProvidersPageCountsSitesPerPlatform(t *testing.T) {
	f := fake{res: map[string]scan.Result{
		"alpha.example": result("alpha.example", tc("amazon-s3", "Amazon S3", "CDN"), tc("amazon-cloudfront", "Amazon CloudFront", "CDN")),
		"beta.co.uk":    result("beta.co.uk", tc("amazon-web-services", "Amazon Web Services", "PaaS"), tc("cloudflare", "Cloudflare", "CDN")),
		"zeta.example":  result("zeta.example", tc("vercel", "Vercel", "PaaS"), tc("nginx", "Nginx", "Web servers")),
	}}
	_, st := input()
	dir := t.TempDir()
	sum, err := Build(context.Background(), f, dir, Options{Stats: st, MinSites: 1})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Providers != 2 {
		t.Fatalf("providers = %d, want 2 (Cloudflare and Nginx are not providers)", sum.Providers)
	}
	p := read(t, dir, "providers/index.html")
	for _, want := range []string{"2 platforms seen on 3 sites", "Amazon CloudFront, Amazon S3, Amazon Web Services", "Vercel"} {
		if !strings.Contains(p, want) {
			t.Errorf("providers page lacks %q", want)
		}
	}
	for _, d := range []string{"alpha.example", "beta.co.uk", "zeta.example"} {
		if strings.Contains(p, d) {
			t.Errorf("providers page names the site %s", d)
		}
	}
	if !strings.Contains(read(t, dir, "index.html"), `href="providers/index.html"`) {
		t.Errorf("the navigation has no link to the providers page")
	}
}

func TestProvidersPageLeavesOutWeakSignals(t *testing.T) {
	csp := tc("amazon-s3", "Amazon S3", "CDN")
	csp.Evidence = []scan.Evidence{{Observation: "http_header", Target: "Content-Security-Policy"}}
	origin := tc("amazon-web-services", "Amazon Web Services", "PaaS")
	origin.Evidence = []scan.Evidence{{Observation: "http_header", Target: "x-amz-rid"}}
	f := fake{res: map[string]scan.Result{
		"alpha.example": result("alpha.example", csp),
		"beta.co.uk":    result("beta.co.uk", origin),
	}}
	_, st := input()
	dir := t.TempDir()
	sum, err := Build(context.Background(), f, dir, Options{Stats: st, MinSites: 1})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Providers != 1 {
		t.Fatalf("providers = %d, want 1: a CSP entry is not a signal of where the site runs", sum.Providers)
	}
	p := read(t, dir, "providers/index.html")
	if !strings.Contains(p, "1 platforms seen on 1 sites") {
		t.Errorf("the page counts the weak site:\n%s", p)
	}
}
