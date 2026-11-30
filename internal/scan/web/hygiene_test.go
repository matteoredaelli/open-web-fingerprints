// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"strings"
	"testing"
)

const hygienePage = `<!doctype html><html><head>
<meta name="viewport" content="width=device-width">
<link rel="manifest" href="/m.json"><link rel="icon" href="/i.png"><link rel="apple-touch-icon" href="/a.png">
<link rel="stylesheet" href="http://example.com/s.css">
<script src="/app.js"></script>
<script src="https://cdn.other.net/x.js" integrity="sha384-abc" crossorigin async></script>
<script src="https://cdn.other.net/y.js" defer></script>
<script type="module" src="/m.js"></script>
<script>var x=1</script>
</head><body>
<img src="/a.webp" alt="a" loading="lazy"><img src="/b.png"><img src="/c.png" alt="">
<picture><source srcset="/d.avif 1x" type="image/avif"><img src="/d.jpg" alt="d"></picture>
<a href="https://x.org" target="_blank">x</a><a href="https://y.org" target="_blank" rel="noopener">y</a>
<iframe src="http://video.example.com/v"></iframe>
<form method="POST" action="https://pay.other.net/go"><input type="password" name="p"><input type="file"><input type="hidden"><input type="submit"><textarea></textarea></form>
<form action="/search"><input name="q"></form>
</body></html>`

func TestPageHygiene(t *testing.T) {
	h := PageHygiene([]byte(hygienePage), "https://www.example.com/")
	if h == nil {
		t.Fatal("nil")
	}
	if h.Images.Total != 4 || h.Images.NoAlt != 1 || h.Images.Lazy != 1 || h.Images.Modern != 2 {
		t.Errorf("images %+v", h.Images)
	}
	s := h.Scripts
	if s.Total != 4 || s.ThirdParty != 2 || s.ThirdPartySRI != 1 || s.Async != 1 || s.Defer != 1 || s.Blocking != 1 || s.Inline != 1 {
		t.Errorf("scripts %+v", s)
	}
	if h.BlankNoOpener != 1 {
		t.Errorf("blank %d", h.BlankNoOpener)
	}
	if h.MixedContent != 2 { // the stylesheet and the iframe
		t.Errorf("mixed %d", h.MixedContent)
	}
	if !h.Viewport || !h.Manifest || h.Icons != 2 {
		t.Errorf("viewport/manifest/icons %+v", h)
	}
	if len(h.Forms) != 2 {
		t.Fatalf("forms %+v", h.Forms)
	}
	f := h.Forms[0]
	if f.Method != "post" || !f.External || f.Domain != "other.net" || !f.Password || !f.Upload || f.Fields != 3 {
		t.Errorf("form %+v", f)
	}
	if g := h.Forms[1]; g.Method != "get" || g.External || g.Domain != "" || g.Fields != 1 {
		t.Errorf("form %+v", g)
	}
}

func TestPageHygieneHTTPPageHasNoMixedContent(t *testing.T) {
	h := PageHygiene([]byte(hygienePage), "http://www.example.com/")
	if h.MixedContent != 0 {
		t.Errorf("mixed %d on an http page", h.MixedContent)
	}
	if PageHygiene([]byte("  "), "https://a.com/") != nil {
		t.Error("an empty body has no hygiene")
	}
}

func TestPageIdentifiers(t *testing.T) {
	src := `<script async src="https://www.googletagmanager.com/gtag/js?id=G-ABCDEF1234"></script>
<script>gtag('config','G-ABCDEF1234');ga('create','UA-1234567-1');
fbq('init', '123456789012345'); var _hjSettings={hjid:1234567,hjsv:6};
(function(c,l,a,r,i,t,y){})(window,document,"clarity","script","abcdefghij");
window.adsbygoogle; <script src="//pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-1234567890123456"></script>
GTM-ABC123 <p>The G-SHOCK watch and G-ABCDEFGH12</p>
var _paq=[]; _paq.push(['setTrackerUrl', '//stats.example.org/matomo.php']); _paq.push(['setSiteId', '3']);</script>`
	got := PageIdentifiers([]byte(src), "https://a.com/")
	want := map[string]bool{
		"google_analytics:G-ABCDEF1234": true, "google_analytics:UA-1234567-1": true, "google_tag_manager:GTM-ABC123": true,
		"google_adsense:pub-1234567890123456": true, "facebook_pixel:123456789012345": true, "hotjar:1234567": true,
		"microsoft_clarity:abcdefghij": true, "matomo:stats.example.org/3": true,
	}
	for _, id := range got {
		k := id.Kind + ":" + id.Value
		if !want[k] {
			t.Errorf("unexpected %s", k)
		}
		delete(want, k)
	}
	for k := range want {
		t.Errorf("missing %s", k)
	}
}

func TestCopyrightYear(t *testing.T) {
	cases := map[string]int{
		`<footer>© 2012-2024 Acme</footer>`:           2024,
		`<p>Copyright &copy; 2019 Acme</p>`:           2019,
		`<p>(c) 2021 and Copyright 2022</p>`:          2022,
		`<p>Founded in 1999. Prices valid 2031</p>`:   0,
		`<footer>© 2090 Acme</footer>`:                0,
		`<footer><span>©</span> <b>2023</b></footer>`: 2023,
	}
	for in, want := range cases {
		if got := CopyrightYear([]byte(in), 2026); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
}

func TestPageLegal(t *testing.T) {
	body := `<footer>Acme S.p.A. - P.IVA IT 01234567890 - Reg. imprese 123
VAT: GB 123 4567 89. Prices incl. VAT 22%. USt-IdNr. DE123456789</footer>
<a href="/privacy-policy">Privacy</a><a href="/cookie">Cookie policy</a><a href="/it/termini">Condizioni di vendita</a>
<a href="/impressum">Impressum</a><a href="/about">About</a>`
	l := PageLegal([]byte(body), "https://acme.it/")
	if l == nil {
		t.Fatal("nil")
	}
	if strings.Join(l.VAT, ",") != "IT01234567890,GB123456789,DE123456789" {
		t.Errorf("vat %v", l.VAT)
	}
	kinds := ""
	for _, p := range l.Pages {
		kinds += p.Kind + " "
	}
	if kinds != "cookies imprint privacy terms " {
		t.Errorf("pages %q", kinds)
	}
	if PageLegal([]byte("<p>hello</p>"), "https://a.com/") != nil {
		t.Error("nothing to report must be nil")
	}
}

func TestAlternates(t *testing.T) {
	body := `<head><link rel="alternate" hreflang="it" href="/it/"><link rel="alternate" hreflang="EN-gb" href="https://a.com/en/">
<link rel="alternate" hreflang="x-default" href="/"><link rel="alternate" href="/feed"><link rel="alternate" hreflang="it" href="/it/"></head>`
	got := Alternates([]byte(body), "https://a.com/")
	if len(got) != 3 || got[0].Lang != "it" || got[0].URL != "https://a.com/it/" || got[1].Lang != "en-gb" || got[2].Lang != "x-default" {
		t.Errorf("%+v", got)
	}
}
