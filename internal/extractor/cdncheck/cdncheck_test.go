// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package cdncheck

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/matteoredaelli/open-web-fingerprints/internal/domain"
	"github.com/matteoredaelli/open-web-fingerprints/internal/extractor"
	"github.com/matteoredaelli/open-web-fingerprints/internal/extractor/extractortest"
)

func fixtureSource() extractor.Source {
	return extractor.Source{
		ID: "projectdiscovery-cdncheck", URL: "https://github.com/projectdiscovery/cdncheck",
		Revision: "3f03453", License: "MIT", FS: os.DirFS("testdata/snapshot"),
	}
}

func TestContract(t *testing.T) {
	extractortest.RunContract(t, New(), fixtureSource())
}

func extract(t *testing.T, body string) *extractor.ExtractionResult {
	t.Helper()
	res, err := New().Extract(context.Background(), extractor.Source{ID: "c", FS: fstest.MapFS{File: {Data: []byte(body)}}})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func warnings(res *extractor.ExtractionResult, code string) []string {
	var out []string
	for _, w := range res.Warnings {
		if w.Code == code {
			out = append(out, w.Ref+": "+w.Message)
		}
	}
	return out
}

func TestFixture(t *testing.T) {
	res, err := New().Extract(context.Background(), fixtureSource())
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, tc := range res.Technologies {
		names[tc.Key] = tc.Name
	}
	if names["cloudflare"] != "Cloudflare" || names["akamai"] != "Akamai" || names["360-cdn"] != "360 CDN" {
		t.Errorf("technologies: %v", names)
	}
	// The three keys of the 360 CDN fold into one technology.
	for _, k := range []string{"qihoo-360-cdn", "qianxin-360-cdn"} {
		if _, ok := names[k]; ok {
			t.Errorf("%s was not folded into 360-cdn", k)
		}
	}
	var fastly *extractor.ExtractedFingerprint
	for i, f := range res.Fingerprints {
		if f.TechnologyKey == "fastly" {
			fastly = &res.Fingerprints[i]
		}
		if f.Observation != domain.ObsDNSRecord || f.Target != "CNAME" || f.Operator != domain.OpRegex {
			t.Errorf("unexpected rule shape: %+v", f)
		}
	}
	if fastly == nil || !strings.Contains(fastly.Pattern, `fastly\.net`) {
		t.Fatalf("fastly rule missing: %+v", fastly)
	}
	if len(warnings(res, "ip_ranges_not_read")) != 3 {
		t.Errorf("IP ranges not counted per group: %v", res.Warnings)
	}
	// edgesuite.net is listed under akamai and edgecast: skipped for both.
	for _, f := range res.Fingerprints {
		if strings.Contains(f.Pattern, "edgesuite") {
			t.Errorf("ambiguous domain imported: %s for %s", f.Pattern, f.TechnologyKey)
		}
	}
	if len(warnings(res, "ambiguous_domain")) == 0 {
		t.Error("ambiguous domains not reported")
	}
}

func TestPatternMatchesTargets(t *testing.T) {
	res := extract(t, `{"common":{"fastly":["fastly.net"]}}`)
	re := regexp.MustCompile("(?i)" + res.Fingerprints[0].Pattern)
	for target, want := range map[string]bool{
		"foo.global.fastly.net.": true, "fastly.net": true, "FOO.FASTLY.NET": true,
		"notfastly.net": false, "fastly.net.evil.example": false, "fastly-net.example.com": false,
	} {
		if re.MatchString(target) != want {
			t.Errorf("%q: match=%v, want %v", target, !want, want)
		}
	}
}

func TestParentCoversChild(t *testing.T) {
	res := extract(t, `{"common":{"tencent":["dnsv1.com","cdn.dnsv1.com","cdntip.com"]}}`)
	if len(res.Fingerprints) != 2 {
		t.Fatalf("want dnsv1.com and cdntip.com, got %d rules: %+v", len(res.Fingerprints), res.Fingerprints)
	}
}

func TestAmbiguousDomainIsSkippedForBoth(t *testing.T) {
	res := extract(t, `{"common":{"qianxin":["a.example","shared.example"],"legendsec":["shared.example"]}}`)
	if got := warnings(res, "ambiguous_domain"); len(got) != 1 || !strings.Contains(got[0], "legendsec, qianxin") {
		t.Errorf("ambiguous warning: %v", got)
	}
	if got := warnings(res, "no_domains"); len(got) != 1 || !strings.Contains(got[0], "legendsec") {
		t.Errorf("legendsec has nothing left and must be reported: %v", got)
	}
	if len(res.Technologies) != 1 || res.Technologies[0].Key != "qianxin" || len(res.Fingerprints) != 1 {
		t.Errorf("technologies %+v, rules %+v", res.Technologies, res.Fingerprints)
	}
}

func TestUnknownProviderIsImportedAndReported(t *testing.T) {
	res := extract(t, `{"common":{"newcdn":["new.example"]}}`)
	if len(res.Technologies) != 1 || res.Technologies[0].Name != "newcdn" {
		t.Fatalf("technologies: %+v", res.Technologies)
	}
	if len(warnings(res, "unnamed_provider")) != 1 {
		t.Errorf("unnamed provider not reported: %v", res.Warnings)
	}
}

func TestEmptyCommonIsAnError(t *testing.T) {
	_, err := New().Extract(context.Background(), extractor.Source{ID: "c", FS: fstest.MapFS{File: {Data: []byte(`{"cdn":{"x":["1.2.3.0/24"]}}`)}}})
	if err == nil {
		t.Fatal("a file without the common group must fail, not import nothing")
	}
}
