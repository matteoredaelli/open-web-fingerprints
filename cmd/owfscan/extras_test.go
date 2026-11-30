// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
	"github.com/matteoredaelli/open-web-fingerprints/scan/client"
)

func TestPrintPageExtrasAndSiteChecks(t *testing.T) {
	age := 60
	r := &scan.Result{
		Pages:       []scan.Page{{Hygiene: &scan.Hygiene{Images: scan.ImageHygiene{Total: 2, NoAlt: 1}, Forms: []scan.FormFact{{Method: "post", Domain: "pay.example", External: true, Password: true, Fields: 2}}}}},
		Identifiers: []scan.Identifier{{Kind: "hotjar", Value: "1234567"}},
		Freshness:   &scan.Freshness{CopyrightYear: 2024},
		Legal:       &scan.Legal{VAT: []string{"IT01234567890"}},
		Host:        &scan.Host{ASN: []scan.HostASN{{IP: "1.0.0.7", ASN: 13335, Org: "CLOUDFLARENET", Country: "US"}}},
	}
	var b bytes.Buffer
	printPageExtras(&b, r)
	printSiteChecks(&b, &scan.Checks{
		Files:    &scan.SiteFiles{Sitemap: &scan.SitemapCheck{Present: true, URLs: 5, URL: "https://x/sitemap.xml"}, LLMsTxt: &scan.FileCheck{Present: true, Entries: 2}},
		Delivery: &scan.Delivery{HTTP: &scan.SchemeCheck{ToHTTPS: true, Hops: 1}, Compression: "gzip", IPv6: true, Cache: scan.CacheFacts{MaxAge: &age}},
	})
	out := b.String()
	for _, want := range []string{"1 without alt", "form post to pay.example", "password", "hotjar", "1234567", "copyright 2024", "IT01234567890", "AS13335 CLOUDFLARENET US",
		"sitemap   5 URLs", "llms.txt", "leads to https in 1 hop(s)", "compression    gzip", "max-age 60s"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestASNFlagRefusesABadFile(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.tsv")
	if err := os.WriteFile(bad, []byte("not a database\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &extraFlags{asnFile: bad}
	if err := e.applyTo(&client.Options{}); err == nil {
		t.Error("a file that is not a database must be refused")
	}
	var opt client.Options
	e = &extraFlags{siteFiles: true, delivery: true, legal: true}
	if err := e.applyTo(&opt); err != nil || !opt.SiteFiles || !opt.Delivery || !opt.Legal || opt.ASN != nil {
		t.Errorf("%v %+v", err, opt)
	}
}
