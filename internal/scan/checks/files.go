// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package checks

import (
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// maxUnzipped bounds a sitemap after decompression, so a small file cannot expand without limit.
const maxUnzipped = 20 << 20

// maxLanguages bounds the hreflang values kept from a sitemap.
const maxLanguages = 50

var isoDate = regexp.MustCompile(`^(\d{4})-(\d{2})-(\d{2})`)

// Sitemap summarises a sitemap or sitemap index. body may be gzip data (a .xml.gz file). Nothing
// but counts, the dates and the language codes is kept: the addresses it lists are not.
func Sitemap(url string, body []byte, truncated bool) *scan.SitemapCheck {
	c := &scan.SitemapCheck{URL: url}
	if len(body) > 2 && body[0] == 0x1f && body[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			c.Note = "not a readable gzip file"
			return c
		}
		b, err := io.ReadAll(io.LimitReader(zr, maxUnzipped))
		if err != nil && len(b) == 0 {
			c.Note = "not a readable gzip file"
			return c
		}
		body = b
	}
	d := xml.NewDecoder(bytes.NewReader(body))
	d.Strict = false
	langs := map[string]bool{}
	root, inLastmod := "", false
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			if root == "" {
				root = name
				if root != "urlset" && root != "sitemapindex" {
					c.Note = "not a sitemap (root element " + cutStr(root, 30) + ")"
					return c
				}
				c.Present, c.Index = true, root == "sitemapindex"
				continue
			}
			switch name {
			case "url":
				c.URLs++
			case "sitemap":
				c.Sitemaps++
			case "lastmod":
				inLastmod = true
			case "link":
				for _, a := range t.Attr {
					if a.Name.Local == "hreflang" && len(langs) < maxLanguages && len(a.Value) <= 20 && a.Value != "" {
						langs[strings.ToLower(a.Value)] = true
					}
				}
			}
		case xml.CharData:
			if inLastmod {
				if m := isoDate.FindString(strings.TrimSpace(string(t))); m != "" {
					if _, err := time.Parse("2006-01-02", m); err == nil {
						if c.LastmodMin == "" || m < c.LastmodMin {
							c.LastmodMin = m
						}
						if m > c.LastmodMax {
							c.LastmodMax = m
						}
					}
				}
			}
		case xml.EndElement:
			if strings.EqualFold(t.Name.Local, "lastmod") {
				inLastmod = false
			}
		}
	}
	if root == "" {
		c.Note = "not a sitemap"
		return c
	}
	if truncated {
		c.Truncated = true
	}
	for l := range langs {
		c.Languages = append(c.Languages, l)
	}
	sort.Strings(c.Languages)
	return c
}

func cutStr(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// AdsTxt summarises an ads.txt file: how many seller records it has and how many distinct ad
// systems they name. A line is "domain, account id, DIRECT|RESELLER[, certification id]".
func AdsTxt(url string, body []byte) *scan.FileCheck {
	c := &scan.FileCheck{URL: url, Bytes: len(body)}
	systems := map[string]bool{}
	for _, line := range strings.Split(string(body), "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		f := strings.Split(line, ",")
		if len(f) < 3 {
			continue
		}
		kind := strings.ToUpper(strings.TrimSpace(f[2]))
		if kind != "DIRECT" && kind != "RESELLER" {
			continue
		}
		c.Entries++
		systems[strings.ToLower(strings.TrimSpace(f[0]))] = true
	}
	c.Sellers = len(systems)
	c.Present = c.Entries > 0
	if !c.Present {
		c.Note = "no seller record found"
	}
	return c
}

var mdLink = regexp.MustCompile(`\]\(\s*[^)\s]+`)

// LLMsTxt summarises an llms.txt file: its size and how many links it lists.
func LLMsTxt(url string, body []byte) *scan.FileCheck {
	c := &scan.FileCheck{URL: url, Bytes: len(body), Present: len(bytes.TrimSpace(body)) > 0}
	c.Entries = len(mdLink.FindAll(body, -1))
	return c
}

// Humans summarises a humans.txt file: only its presence and size (the people it names are not kept).
func Humans(url string, body []byte) *scan.FileCheck {
	return &scan.FileCheck{URL: url, Bytes: len(body), Present: len(bytes.TrimSpace(body)) > 0}
}

var feedLayouts = []string{
	time.RFC1123Z, time.RFC1123, time.RFC822Z, time.RFC822, time.RFC3339, time.RFC3339Nano,
	"Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST", "2006-01-02T15:04:05", "2006-01-02",
}

func parseFeedDate(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, l := range feedLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// Feed summarises an RSS or Atom feed: the number of items and the dates of the newest and
// oldest. Titles and links are not kept.
func Feed(url string, body []byte, now time.Time) *scan.FeedCheck {
	c := &scan.FeedCheck{URL: url}
	d := xml.NewDecoder(bytes.NewReader(body))
	d.Strict = false
	var latest, oldest time.Time
	var cur string // element whose text is wanted
	inItem := false
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			switch name {
			case "rss", "rdf":
				c.Format, c.Present = "rss", true
			case "feed":
				c.Format, c.Present = "atom", true
			case "item", "entry":
				inItem = true
				c.Items++
			case "pubdate", "published", "updated", "date":
				if inItem {
					cur = name
				}
			}
		case xml.CharData:
			if cur != "" {
				if tm, ok := parseFeedDate(string(t)); ok && !tm.After(now.Add(48*time.Hour)) {
					if latest.IsZero() || tm.After(latest) {
						latest = tm
					}
					if oldest.IsZero() || tm.Before(oldest) {
						oldest = tm
					}
				}
			}
		case xml.EndElement:
			name := strings.ToLower(t.Name.Local)
			if name == "item" || name == "entry" {
				inItem = false
			}
			cur = ""
		}
	}
	if !c.Present {
		return &scan.FeedCheck{URL: url}
	}
	if !latest.IsZero() {
		c.Latest, c.Oldest = latest.Format("2006-01-02"), oldest.Format("2006-01-02")
	}
	return c
}

// MaxSitemapEntries bounds the addresses read from one sitemap file.
const MaxSitemapEntries = 50000

// SitemapEntries returns the page addresses of a sitemap and, for a sitemap index, the addresses of
// the sitemaps it lists. The body may be gzip data. Anything that is not a sitemap gives nothing.
func SitemapEntries(body []byte) (urls, sitemaps []string) {
	if len(body) > 2 && body[0] == 0x1f && body[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, nil
		}
		b, _ := io.ReadAll(io.LimitReader(zr, maxUnzipped))
		body = b
	}
	d := xml.NewDecoder(bytes.NewReader(body))
	d.Strict = false
	root, parent, inLoc := "", "", false
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			switch {
			case root == "":
				if name != "urlset" && name != "sitemapindex" {
					return nil, nil
				}
				root = name
			case name == "url" || name == "sitemap":
				parent = name
			case name == "loc":
				inLoc = true
			}
		case xml.CharData:
			if inLoc {
				v := strings.TrimSpace(string(t))
				switch {
				case v == "":
				case parent == "url" && len(urls) < MaxSitemapEntries:
					urls = append(urls, v)
				case parent == "sitemap" && len(sitemaps) < 1000:
					sitemaps = append(sitemaps, v)
				}
			}
		case xml.EndElement:
			switch strings.ToLower(t.Name.Local) {
			case "loc":
				inLoc = false
			case "url", "sitemap":
				parent = ""
			}
		}
	}
	return urls, sitemaps
}
