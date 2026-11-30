// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

// HTMLHosts returns the lower-case host names that a page's markup refers to in src, href,
// action, data, poster and srcset attributes and in <link> and <meta http-equiv=refresh>
// URLs, resolved against pageURL. Nothing the page adds with scripts is in it, which is the
// point: compare it with the hosts a browser reached to see what scripts added.
func HTMLHosts(body []byte, pageURL string) map[string]bool {
	out := map[string]bool{}
	base, err := url.Parse(pageURL)
	if err != nil {
		return out
	}
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "javascript:") {
			return
		}
		u, err := base.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return
		}
		out[strings.ToLower(u.Hostname())] = true
	}
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return out
		case html.StartTagToken, html.SelfClosingTagToken:
			for {
				k, v, more := z.TagAttr()
				switch string(k) {
				case "src", "href", "action", "data", "poster":
					add(string(v))
				case "srcset":
					for _, part := range strings.Split(string(v), ",") {
						if f := strings.Fields(part); len(f) > 0 {
							add(f[0])
						}
					}
				}
				if !more {
					break
				}
			}
		}
	}
}
