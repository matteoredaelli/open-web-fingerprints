// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package thirdparty

import (
	"strings"
	"testing"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

func link(kind, rel, url, domain string, internal bool) scan.Link {
	return scan.Link{URL: url, Kind: kind, Rel: rel, Domain: domain, Internal: internal, FoundIn: "https://site.example/"}
}

func result() *scan.Result {
	return &scan.Result{
		Links: []scan.Link{
			link("a", "", "https://other.example/page", "other.example", false), // navigation: not a resource
			link("script", "", "https://www.googletagmanager.com/gtm.js?id=GTM-1", "googletagmanager.com", false),
			link("script", "", "https://www.googletagmanager.com/gtm.js?id=GTM-1", "googletagmanager.com", false), // same URL on another page
			link("img", "", "https://www.googletagmanager.com/ns.gif", "googletagmanager.com", false),
			link("link", "stylesheet", "https://fonts.googleapis.com/css?family=Roboto", "googleapis.com", false),
			link("link", "preconnect", "https://fonts.gstatic.com/", "gstatic.com", false),
			link("link", "canonical", "https://other.example/c", "other.example", false), // not a resource
			link("link", "icon", "https://cdn.example.net/favicon.ico", "example.net", false),
			link("iframe", "", "https://player.video.example/embed/1", "video.example", false),
			link("form", "", "https://pay.example.org/submit", "example.org", false),
			link("script", "", "https://site.example/app.js", "site.example", true), // first party
			link("script", "", "https://cdn.site.example/lib.js", "site.example", true),
		},
		Technologies: []scan.Technology{
			{Name: "Google Tag Manager", Evidence: []scan.Evidence{{Observation: "script_url", Matched: "https://www.googletagmanager.com/gtm.js?id=GTM-1"}}},
			{Name: "No evidence value", Evidence: []scan.Evidence{{Observation: "http_header"}}},
			{Name: "Short", Evidence: []scan.Evidence{{Matched: "x.co"}}},
		},
	}
}

func byDomain(t *testing.T, tps []scan.ThirdParty) map[string]scan.ThirdParty {
	t.Helper()
	m := map[string]scan.ThirdParty{}
	for _, tp := range tps {
		m[tp.Domain] = tp
	}
	return m
}

func TestSummarize(t *testing.T) {
	tps := Summarize(result(), nil)
	m := byDomain(t, tps)
	if len(tps) != 6 {
		t.Fatalf("domains: %v", tps)
	}
	for _, own := range []string{"site.example", "other.example"} {
		if _, ok := m[own]; ok {
			t.Errorf("%s is the site's own, or only a link to follow: not a third party", own)
		}
	}
	gtm := m["googletagmanager.com"]
	// The same URL on two pages is one resource; the image is another kind.
	if gtm.Resources[KindScript] != 1 || gtm.Resources[KindImage] != 1 || gtm.Count != 2 || !gtm.Active {
		t.Errorf("gtm: %+v", gtm)
	}
	if len(gtm.Hosts) != 1 || gtm.Hosts[0] != "www.googletagmanager.com" {
		t.Errorf("gtm hosts: %v", gtm.Hosts)
	}
	if len(gtm.Technologies) != 1 || gtm.Technologies[0] != "Google Tag Manager" {
		t.Errorf("attribution: %v", gtm.Technologies)
	}
	if fonts := m["googleapis.com"]; fonts.Resources[KindStylesheet] != 1 || fonts.Active {
		t.Errorf("a style sheet cannot run code: %+v", fonts)
	}
	if pc := m["gstatic.com"]; pc.Resources[KindPreconnect] != 1 || pc.Active {
		t.Errorf("preconnect: %+v", pc)
	}
	if v := m["video.example"]; !v.Active || v.Resources[KindFrame] != 1 {
		t.Errorf("frame: %+v", v)
	}
	if f := m["example.org"]; f.Resources[KindForm] != 1 || f.Active {
		t.Errorf("a form is sent data, not code: %+v", f)
	}
	if tps[0].Domain != "googletagmanager.com" {
		t.Errorf("most resources first: %s", tps[0].Domain)
	}
}

func TestSummarizeNothing(t *testing.T) {
	if got := Summarize(&scan.Result{Links: []scan.Link{link("a", "", "https://x.example/", "x.example", false)}}, nil); got != nil {
		t.Errorf("a link to follow is not a resource: %v", got)
	}
}

func TestLists(t *testing.T) {
	l := NewLists()
	if _, err := l.Add("easyprivacy", "tracking", "adblock", strings.NewReader("||googletagmanager.com^\n||fonts.gstatic.com^\n@@||fonts.gstatic.com^\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Add("ads", "ads", "domains", strings.NewReader("video.example\n")); err != nil {
		t.Fatal(err)
	}
	if l.Len() != 2 {
		t.Fatalf("lists: %d", l.Len())
	}
	m := byDomain(t, Summarize(result(), l))
	if h := m["googletagmanager.com"].Listed; h == nil || h.List != "easyprivacy" || h.Category != "tracking" {
		t.Errorf("gtm: %+v", h)
	}
	if h := m["video.example"].Listed; h == nil || h.Category != "ads" {
		t.Errorf("subdomain of a listed domain: %+v", h)
	}
	if m["gstatic.com"].Listed != nil {
		t.Error("an exception of the list cancels its own block")
	}
	if m["googleapis.com"].Listed != nil {
		t.Error("a domain on no list has no mark")
	}
	// No lists, or nil lists: nothing is marked, nothing breaks.
	for _, tp := range Summarize(result(), nil) {
		if tp.Listed != nil {
			t.Errorf("%s marked without lists", tp.Domain)
		}
	}
	if _, err := l.Add("easyprivacy", "tracking", "domains", strings.NewReader("x.example\n")); err == nil {
		t.Error("a list name added twice must be refused")
	}
	if _, err := l.Add("bad", "unknown-category", "domains", strings.NewReader("x.example\n")); err == nil {
		t.Error("an unknown category must be refused")
	}
	if _, err := l.Add("bad2", "ads", "csv", strings.NewReader("")); err == nil {
		t.Error("an unknown format must be refused")
	}
}

func TestParseSpec(t *testing.T) {
	c, f, p, err := ParseSpec("tracking=adblock:/tmp/easyprivacy.txt")
	if err != nil || c != "tracking" || f != "adblock" || p != "/tmp/easyprivacy.txt" {
		t.Errorf("%q %q %q %v", c, f, p, err)
	}
	// A path may contain ':' (Windows drive); only the first one separates the format.
	if _, _, p, err := ParseSpec("ads=hosts:C:\\lists\\h.txt"); err != nil || p != `C:\lists\h.txt` {
		t.Errorf("path with colon: %q %v", p, err)
	}
	for _, bad := range []string{"", "tracking", "tracking=adblock", "tracking=adblock:"} {
		if _, _, _, err := ParseSpec(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestNilListsAreSafe(t *testing.T) {
	var l *Lists
	if l.Len() != 0 || l.check("example.com") != nil {
		t.Error("nil lists must know nothing")
	}
}
