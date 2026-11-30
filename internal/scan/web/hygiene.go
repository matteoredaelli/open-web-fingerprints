// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/html"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// maxForms bounds the forms listed for one page.
const maxForms = 20

// PageHygiene counts how a page is built. pageURL is the address of the page: it says what is
// third-party and whether http:// resources are mixed content. It returns nil for an empty
// body or one that does not parse.
func PageHygiene(body []byte, pageURL string) *scan.Hygiene {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil
	}
	base, _ := url.Parse(pageURL)
	own := ""
	if base != nil {
		own = RegistrableDomain(base.Hostname())
	}
	secure := base != nil && base.Scheme == "https"
	h := &scan.Hygiene{}
	third := func(raw string) bool {
		u, ok := NormalizeURL(base, raw)
		return ok && u.Hostname() != "" && own != "" && RegistrableDomain(u.Hostname()) != own
	}
	mixed := func(raw string) {
		if !secure {
			return
		}
		if u, ok := NormalizeURL(base, raw); ok && u.Scheme == "http" {
			h.MixedContent++
		}
	}
	var walk func(n *html.Node, inHead bool)
	walk = func(n *html.Node, inHead bool) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "head":
				inHead = true
			case "body":
				inHead = false
			case "img":
				h.Images.Total++
				if !hasAttr(n, "alt") {
					h.Images.NoAlt++
				}
				if strings.EqualFold(attr(n, "loading"), "lazy") {
					h.Images.Lazy++
				}
				if modernImage(attr(n, "src")) || modernSrcset(attr(n, "srcset")) {
					h.Images.Modern++
				}
				mixed(attr(n, "src"))
			case "source":
				if t := strings.ToLower(attr(n, "type")); t == "image/webp" || t == "image/avif" || modernSrcset(attr(n, "srcset")) {
					h.Images.Modern++
				}
				mixed(attr(n, "src"))
			case "script":
				src := strings.TrimSpace(attr(n, "src"))
				if src == "" {
					h.Scripts.Inline++
					break
				}
				h.Scripts.Total++
				mixed(src)
				isThird := third(src)
				if isThird {
					h.Scripts.ThirdParty++
					if strings.TrimSpace(attr(n, "integrity")) != "" {
						h.Scripts.ThirdPartySRI++
					}
				}
				async, def := hasAttr(n, "async"), hasAttr(n, "defer")
				if async {
					h.Scripts.Async++
				}
				if def {
					h.Scripts.Defer++
				}
				if inHead && !async && !def && !strings.EqualFold(strings.TrimSpace(attr(n, "type")), "module") {
					h.Scripts.Blocking++
				}
			case "iframe", "audio", "video", "embed":
				mixed(attr(n, "src"))
			case "meta":
				if strings.EqualFold(attr(n, "name"), "viewport") {
					h.Viewport = true
				}
			case "link":
				rel := attr(n, "rel")
				switch {
				case hasRel(rel, "manifest"):
					h.Manifest = true
				case hasRel(rel, "icon") || hasRel(rel, "apple-touch-icon") || hasRel(rel, "mask-icon"):
					h.Icons++
				case hasRel(rel, "stylesheet"):
					mixed(attr(n, "href"))
				}
			case "a":
				if strings.EqualFold(strings.TrimSpace(attr(n, "target")), "_blank") {
					rel := attr(n, "rel")
					if !hasRel(rel, "noopener") && !hasRel(rel, "noreferrer") {
						h.BlankNoOpener++
					}
				}
			case "form":
				if len(h.Forms) < maxForms {
					h.Forms = append(h.Forms, formFact(n, base, own))
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, inHead)
		}
	}
	walk(doc, false)
	return h
}

func hasAttr(n *html.Node, key string) bool {
	for _, a := range n.Attr {
		if a.Key == key {
			return true
		}
	}
	return false
}

func modernImage(src string) bool {
	if i := strings.IndexAny(src, "?#"); i >= 0 {
		src = src[:i]
	}
	src = strings.ToLower(src)
	return strings.HasSuffix(src, ".webp") || strings.HasSuffix(src, ".avif")
}

func modernSrcset(set string) bool {
	for _, part := range strings.Split(set, ",") {
		if f := strings.Fields(part); len(f) > 0 && modernImage(f[0]) {
			return true
		}
	}
	return false
}

func formFact(n *html.Node, base *url.URL, own string) scan.FormFact {
	f := scan.FormFact{Method: "get"}
	if strings.EqualFold(strings.TrimSpace(attr(n, "method")), "post") {
		f.Method = "post"
	}
	if act := strings.TrimSpace(attr(n, "action")); act != "" {
		if u, ok := NormalizeURL(base, act); ok && u.Hostname() != "" {
			if d := RegistrableDomain(u.Hostname()); d != own {
				f.Domain, f.External = d, true
			}
		}
	}
	var walk func(*html.Node)
	walk = func(c *html.Node) {
		if c.Type == html.ElementNode {
			switch c.Data {
			case "input":
				switch t := strings.ToLower(strings.TrimSpace(attr(c, "type"))); t {
				case "password":
					f.Password = true
					f.Fields++
				case "file":
					f.Upload = true
					f.Fields++
				case "hidden", "submit", "button", "image", "reset":
				default:
					f.Fields++
				}
			case "select", "textarea":
				f.Fields++
			}
		}
		for k := c.FirstChild; k != nil; k = k.NextSibling {
			walk(k)
		}
	}
	walk(n)
	return f
}

// Identifier kinds.
const (
	IDGoogleAnalytics = "google_analytics"
	IDGoogleTag       = "google_tag_manager"
	IDGoogleAds       = "google_ads"
	IDAdSense         = "google_adsense"
	IDFacebookPixel   = "facebook_pixel"
	IDHotjar          = "hotjar"
	IDClarity         = "microsoft_clarity"
	IDMatomo          = "matomo"
)

// maxIdentifiers bounds how many identifiers one scan keeps.
const maxIdentifiers = 40

var identifierRules = []struct {
	kind string
	re   *regexp.Regexp
}{
	{IDGoogleTag, regexp.MustCompile(`\b(GTM-[A-Z0-9]{4,8})\b`)},
	// G- ids are also words (G-SHOCK), so one is taken only where a Google tag loads or is configured.
	{IDGoogleAnalytics, regexp.MustCompile(`(?:gtag/js\?id=|['"]config['"]\s*,\s*['"])(G-[A-Z0-9]{8,12})\b`)},
	{IDGoogleAnalytics, regexp.MustCompile(`\b(UA-\d{4,10}-\d{1,4})\b`)},
	{IDGoogleAds, regexp.MustCompile(`\b(AW-\d{8,12})\b`)},
	{IDAdSense, regexp.MustCompile(`\bca-(pub-\d{10,20})\b`)},
	{IDFacebookPixel, regexp.MustCompile(`fbq\(\s*['"]init['"]\s*,\s*['"](\d{8,20})['"]`)},
	{IDFacebookPixel, regexp.MustCompile(`facebook\.com/tr\?[^"'\s]*?\bid=(\d{8,20})`)},
	{IDHotjar, regexp.MustCompile(`\bhjid\s*[:=]\s*(\d{4,9})\b`)},
	{IDHotjar, regexp.MustCompile(`static\.hotjar\.com/c/hotjar-(\d{4,9})\.js`)},
	{IDClarity, regexp.MustCompile(`clarity\.ms/tag/([a-z0-9]{8,12})\b`)},
	{IDClarity, regexp.MustCompile(`["']clarity["']\s*,\s*["']script["']\s*,\s*["']([a-z0-9]{8,12})["']`)},
}

var (
	matomoSite   = regexp.MustCompile(`['"]setSiteId['"]\s*,\s*['"]?(\d{1,8})['"]?`)
	matomoTarget = regexp.MustCompile(`(?:setTrackerUrl['"]\s*,\s*|\bu\s*=\s*)['"](?:https?:)?//([a-z0-9.-]+)/`)
)

// PageIdentifiers returns the analytics, advertising and tag identifiers in a page's source
// (scripts, inline code, noscript images), found by fixed patterns of their format. A value is
// only what matched the pattern. page is recorded on each.
func PageIdentifiers(body []byte, page string) []scan.Identifier {
	var out []scan.Identifier
	seen := map[string]bool{}
	add := func(kind, value string) {
		if k := kind + "\x00" + value; !seen[k] && len(out) < maxIdentifiers {
			seen[k] = true
			out = append(out, scan.Identifier{Kind: kind, Value: value, Page: page})
		}
	}
	for _, r := range identifierRules {
		for _, m := range r.re.FindAllSubmatch(body, -1) {
			add(r.kind, string(m[1]))
		}
	}
	if s := matomoSite.FindSubmatch(body); s != nil {
		if t := matomoTarget.FindSubmatch(body); t != nil {
			add(IDMatomo, string(t[1])+"/"+string(s[1]))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Value < out[j].Value
	})
	return out
}

var (
	copyrightRE = regexp.MustCompile(`(?i)(?:©|&copy;|\(c\)|copyright)[^0-9<]{0,20}((?:19|20)\d\d)(?:\s*[-–—]\s*((?:19|20)\d\d))?`)
	tagRE       = regexp.MustCompile(`<[^>]*>`)
)

// CopyrightYear returns the latest year written next to a © sign or the word "copyright" in the
// visible text, or 0. A range gives its end. Years in the future beyond maxYear are ignored.
func CopyrightYear(body []byte, maxYear int) int {
	text := tagRE.ReplaceAll(body, []byte(" "))
	best := 0
	for _, m := range copyrightRE.FindAllSubmatch(text, 200) {
		for _, g := range m[1:] {
			if len(g) == 0 {
				continue
			}
			if y, err := strconv.Atoi(string(g)); err == nil && y <= maxYear && y > best {
				best = y
			}
		}
	}
	return best
}

var (
	vatLabel = regexp.MustCompile(`(?i)(?:p\.?\s?iva|partita\s+iva|\bvat\b(?:\s*(?:no\.?|number|id|reg(?:istration)?\.?(?:\s*no\.?)?))?|ust-?\s?id(?:nr)?\.?|\btva\b|n°\s*tva|\bnif\b|\bcif\b)\s*[:.\-]?\s*((?:[A-Z]{2}[ ]?)?[0-9][0-9 .]{5,15}[0-9])`)
	vatClean = regexp.MustCompile(`[ .]`)
)

// maxVAT bounds the numbers kept.
const maxVAT = 5

// PageLegal reads the numbers and policy links of a page: the VAT numbers written next to a
// label, and the links to privacy, cookie, terms and imprint pages.
func PageLegal(body []byte, pageURL string) *scan.Legal {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	l := &scan.Legal{}
	text := tagRE.ReplaceAll(body, []byte(" "))
	seen := map[string]bool{}
	for _, m := range vatLabel.FindAllSubmatch(text, 50) {
		v := strings.ToUpper(vatClean.ReplaceAllString(string(m[1]), ""))
		digits := 0
		for _, r := range v {
			if r >= '0' && r <= '9' {
				digits++
			}
		}
		if digits >= 7 && len(v) <= 14 && !seen[v] && len(l.VAT) < maxVAT {
			seen[v] = true
			l.VAT = append(l.VAT, v)
		}
	}
	doc, err := html.Parse(bytes.NewReader(body))
	if err == nil {
		base, _ := url.Parse(pageURL)
		kinds := map[string]bool{}
		var walk func(*html.Node)
		walk = func(n *html.Node) {
			if n.Type == html.ElementNode && n.Data == "a" {
				if u, ok := NormalizeURL(base, attr(n, "href")); ok {
					if k := legalKind(u.Path+" "+nodeText(n), u); k != "" && !kinds[k] {
						kinds[k] = true
						l.Pages = append(l.Pages, scan.LegalPage{Kind: k, URL: u.String()})
					}
				}
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
		}
		walk(doc)
	}
	sort.Slice(l.Pages, func(i, j int) bool { return l.Pages[i].Kind < l.Pages[j].Kind })
	if len(l.VAT) == 0 && len(l.Pages) == 0 {
		return nil
	}
	return l
}

func legalKind(s string, _ *url.URL) string {
	s = strings.ToLower(cut(s, 200))
	switch {
	case strings.Contains(s, "cookie"):
		return "cookies"
	case strings.Contains(s, "privacy"), strings.Contains(s, "datenschutz"), strings.Contains(s, "confidentialit"),
		strings.Contains(s, "riservatezza"), strings.Contains(s, "privacidad"):
		return "privacy"
	case strings.Contains(s, "terms"), strings.Contains(s, "condizioni"), strings.Contains(s, "conditions g"), strings.Contains(s, "agb"):
		return "terms"
	case strings.Contains(s, "imprint"), strings.Contains(s, "impressum"), strings.Contains(s, "mentions l"), strings.Contains(s, "note legali"):
		return "imprint"
	}
	return ""
}
