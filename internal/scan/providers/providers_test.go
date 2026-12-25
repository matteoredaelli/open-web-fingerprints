// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package providers

import (
	"testing"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

func TestOf(t *testing.T) {
	if name, ok := Of("amazon-s3"); !ok || name != "Amazon Web Services" {
		t.Errorf("amazon-s3 = %q, %v", name, ok)
	}
	if _, ok := Of("cloudflare"); ok {
		t.Errorf("Cloudflare's CDN is a proxy, not a provider")
	}
	if _, ok := Of("nginx"); ok {
		t.Errorf("a web server is not a provider")
	}
}

func TestCatalogueHasNoDuplicateSlugsAndNoEmptyProvider(t *testing.T) {
	seen := map[string]string{}
	for _, p := range Catalogue() {
		if p.Name == "" || len(p.Slugs) == 0 {
			t.Errorf("provider %q has no name or no slugs", p.Name)
		}
		for _, s := range p.Slugs {
			if other, dup := seen[s]; dup {
				t.Errorf("slug %q is in %q and %q", s, other, p.Name)
			}
			seen[s] = p.Name
		}
	}
}

func TestCatalogueIsACopy(t *testing.T) {
	c := Catalogue()
	c[0].Slugs[0] = "changed"
	if name, _ := Of("amazon-web-services"); name != "Amazon Web Services" {
		t.Errorf("changing the copy changed the catalogue")
	}
}

func ev(obs, target string) scan.Evidence {
	return scan.Evidence{Observation: obs, Target: target}
}

func TestCountsIgnoresWeakObservations(t *testing.T) {
	cases := []struct {
		name string
		cats []string
		ev   []scan.Evidence
		want bool
	}{
		{"no evidence recorded", nil, nil, true},
		{"origin header", nil, []scan.Evidence{ev("http_header", "x-amz-rid")}, true},
		{"only a DNS record", nil, []scan.Evidence{ev("dns_record", "NS")}, false},
		{"only a CSP entry", nil, []scan.Evidence{ev("http_header", "Content-Security-Policy")}, false},
		{"CSP report-only", nil, []scan.Evidence{ev("http_header", "Content-Security-Policy-Report-Only")}, false},
		{"only a Via header", []string{"CDN"}, []scan.Evidence{ev("http_header", "Via")}, false},
		{"only x-cache", nil, []scan.Evidence{ev("http_header", "x-cache")}, false},
		{"Server of a CDN", []string{"CDN"}, []scan.Evidence{ev("http_header", "Server")}, false},
		{"Server of a non-CDN", []string{"PaaS"}, []scan.Evidence{ev("http_header", "Server")}, true},
		{"a cookie is a signal", nil, []scan.Evidence{ev("cookie", "AWSALB")}, true},
		{"a weak and a strong observation", nil, []scan.Evidence{ev("dns_record", "NS"), ev("script_content", "")}, true},
	}
	for _, c := range cases {
		if got := Counts(c.cats, c.ev); got != c.want {
			t.Errorf("%s: Counts = %v, want %v", c.name, got, c.want)
		}
	}
}
