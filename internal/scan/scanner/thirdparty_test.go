// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/thirdparty"
)

const thirdPartyPage = `<!doctype html><html><head><title>t</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css?family=Roboto">
<link rel="canonical" href="https://elsewhere.example/">
<script src="https://tags.tracker.example/t.js"></script>
<script src="/app.js"></script>
</head><body><img src="https://img.cdn.example/a.png"><a href="https://news.example/">news</a></body></html>`

func TestScanFindsThirdParties(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(thirdPartyPage))
	}))
	defer srv.Close()

	opt := options(t)
	res, err := Scan(context.Background(), opt, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(res); err != nil {
		t.Fatalf("the result must satisfy its schema: %v", err)
	}
	got := map[string]bool{}
	for _, tp := range res.ThirdParties {
		got[tp.Domain] = tp.Active
		if tp.Listed != nil {
			t.Errorf("%s marked without lists", tp.Domain)
		}
	}
	// "/app.js" is the site's own, a link is not a resource, and googleapis.com is a public suffix (so its hosts are separate domains).
	want := map[string]bool{"fonts.googleapis.com": false, "tracker.example": true, "cdn.example": false}
	if len(got) != len(want) {
		t.Fatalf("third parties: %v", got)
	}
	for d, active := range want {
		if a, ok := got[d]; !ok || a != active {
			t.Errorf("%s: present=%v active=%v, want active=%v (%v)", d, ok, a, active, got)
		}
	}

	lists := thirdparty.NewLists()
	if _, err := lists.Add("mine", "tracking", "domains", strings.NewReader("tracker.example\n")); err != nil {
		t.Fatal(err)
	}
	opt.ThirdPartyLists = lists
	res, err = Scan(context.Background(), opt, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	marked := 0
	for _, tp := range res.ThirdParties {
		if tp.Listed != nil {
			marked++
			if tp.Domain != "tracker.example" || tp.Listed.List != "mine" || tp.Listed.Category != "tracking" {
				t.Errorf("mark: %+v", tp)
			}
		}
	}
	if marked != 1 {
		t.Errorf("marked: %d", marked)
	}
}
