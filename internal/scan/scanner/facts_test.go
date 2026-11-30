// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/web"
)

const factsSitePage = `<!doctype html><html lang="en"><head><title>Acme Home</title>
<meta name="description" content="What Acme does"></head>
<body><h1>Welcome to Acme</h1><a class="cta" href="/buy">Buy</a><a class="cta" href="/try">Try</a></body></html>`

func factsSite() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(factsSitePage))
		case "/data.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"title":"not html"}`))
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestScanPageFactsAndExtracts(t *testing.T) {
	srv := factsSite()
	defer srv.Close()
	opt := options(t)
	res, err := Scan(context.Background(), opt, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(res); err != nil {
		t.Fatalf("the result must satisfy its schema: %v", err)
	}
	f := res.Pages[0].Facts
	if f == nil || f.Title != "Acme Home" || f.Description != "What Acme does" || f.Lang != "en" || len(f.H1) != 1 || f.H1[0] != "Welcome to Acme" || f.H1Count != 1 {
		t.Fatalf("facts: %+v", f)
	}
	if len(res.Extracts) != 0 {
		t.Errorf("no --extract, no extracts: %+v", res.Extracts)
	}

	sels, err := web.ParseSelectors([]string{"h1", "a.cta::attr(href)", "h3"})
	if err != nil {
		t.Fatal(err)
	}
	opt.Extract = sels
	res, err = Scan(context.Background(), opt, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(res); err != nil {
		t.Fatalf("the result must satisfy its schema: %v", err)
	}
	got := map[string]string{}
	for _, e := range res.Extracts {
		got[e.Selector] = strings.Join(e.Values, "|")
	}
	if len(res.Extracts) != 2 || got["h1"] != "Welcome to Acme" || got["a.cta::attr(href)"] != "/buy|/try" {
		t.Errorf("extracts: %+v", res.Extracts)
	}
}

func TestScanFactsOfNonHTMLAreAbsent(t *testing.T) {
	srv := factsSite()
	defer srv.Close()
	res, err := Scan(context.Background(), options(t), srv.URL+"/data.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Pages) == 0 || res.Pages[0].Facts != nil {
		t.Errorf("a JSON answer has no page facts: %+v", res.Pages[0].Facts)
	}
}
