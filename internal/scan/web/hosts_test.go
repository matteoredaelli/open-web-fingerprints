// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import "testing"

func TestHTMLHosts(t *testing.T) {
	got := HTMLHosts([]byte(`<html><head><link href="//CDN.example.net/a.css" rel=stylesheet><script src="/local.js"></script></head>
<body><img srcset="https://img.example.org/a.png 1x, https://img2.example.org/b.png 2x"><a href="mailto:a@b.c">m</a>
<img src="data:image/gif;base64,AAAA"><form action="https://pay.example.com/x"></form></body></html>`), "https://www.example.com/page")
	for _, h := range []string{"cdn.example.net", "www.example.com", "img.example.org", "img2.example.org", "pay.example.com"} {
		if !got[h] {
			t.Errorf("missing %s in %v", h, got)
		}
	}
	if len(got) != 5 {
		t.Errorf("%v", got)
	}
}
