// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package vuln looks up published advisories (CVE) that list a detected version of a
// technology as affected. It is a lookup in a file the user builds from feeds the user
// downloads: it fetches nothing, tests nothing and does not say that a site is vulnerable.
package vuln

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// SchemaVersion is the version of the document format (a draft).
const SchemaVersion = "0.1.0"

// Notice is written in every document and repeated in every result that uses one.
const Notice = "Advisories are copied from the feeds named in sources. An advisory that lists a version as affected does not mean that the site is vulnerable: the version comes from a rule that can be wrong, distributions fix without changing the version, banners can be edited, and a configuration or module can make an advisory not apply. Severity values are the feeds' own, not a judgement of this project. The sources are not yet reviewed for redistribution: internal use only."

// Document is the output of `owf vuln build`.
type Document struct {
	SchemaVersion string       `json:"schema_version"`
	GeneratedAt   *time.Time   `json:"generated_at,omitempty"`
	Sources       []DocSource  `json:"sources"`
	Registry      *DocRegistry `json:"registry,omitempty"`
	Notice        string       `json:"notice"`
	Products      []DocProduct `json:"products"`

	byProduct map[string]*DocProduct
}

// DocSource is the provenance of the advisories.
type DocSource struct {
	Slug            string `json:"slug"`
	Name            string `json:"name"`
	URL             string `json:"url"`
	License         string `json:"license"`
	Revision        string `json:"revision"` // a hash of the files read, or the feed's own version
	Date            string `json:"date,omitempty"`
	Redistributable string `json:"redistributable"` // yes | no | unreviewed
}

// DocRegistry names the registry export the products were taken from.
type DocRegistry struct {
	ContentSHA256 string `json:"content_sha256,omitempty"`
}

// DocProduct is the advisories of one CPE vendor:product.
type DocProduct struct {
	Product    string     `json:"product"` // "vendor:product", lower case
	Advisories []Advisory `json:"advisories"`
}

// Advisory is one CVE that lists versions of a product as affected.
type Advisory struct {
	ID        string `json:"id"`
	Published string `json:"published,omitempty"` // YYYY-MM-DD
	// Ranges are the affected versions. A product with no range listed means all versions.
	Ranges []Range `json:"ranges"`
	// Conditional is true when the feed lists the product only together with something else
	// (an operating system, another component). The match then says less.
	Conditional bool `json:"conditional,omitempty"`
	// Severity lists every assessment the feed carries, each with its source. None is chosen.
	Severity       []Severity `json:"severity,omitempty"`
	KnownExploited bool       `json:"known_exploited,omitempty"`
}

// Range is an interval of versions. An empty bound is open on that side.
type Range struct {
	Start         string `json:"start,omitempty"`
	StartExcluded bool   `json:"start_excluded,omitempty"`
	End           string `json:"end,omitempty"`
	EndExcluded   bool   `json:"end_excluded,omitempty"`
}

// Severity is one assessment as the feed gives it.
type Severity struct {
	Source    string  `json:"source"`  // who assessed it, as the feed names them
	Type      string  `json:"type"`    // Primary or Secondary
	Version   string  `json:"version"` // CVSS version: 2.0, 3.0, 3.1, 4.0
	Vector    string  `json:"vector"`
	BaseScore float64 `json:"base_score"`
	Rating    string  `json:"rating,omitempty"` // the feed's own label (LOW ... CRITICAL)
}

// JSON encodes the document with a trailing newline.
func (d Document) JSON() ([]byte, error) {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Parse decodes a document and indexes it for Match.
func Parse(b []byte) (*Document, error) {
	var d Document
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("vuln: %w", err)
	}
	d.index()
	return &d, nil
}

func (d *Document) index() {
	d.byProduct = make(map[string]*DocProduct, len(d.Products))
	for i := range d.Products {
		d.byProduct[d.Products[i].Product] = &d.Products[i]
	}
}

// Match is an advisory that lists a detected version as affected.
type Match struct {
	Advisory
	// FixedIn is the first version after the affected range, when the feed says one
	// (the end of a range that excludes it). It is what the feed says, not a guarantee.
	FixedIn string
}

// Result is what Matches finds for one detected version.
type Result struct {
	Affected []Match
	// Unclear counts the advisories of the product that could not be judged: the version
	// stops before a bound ("8.2" against "fixed in 8.2.5"), or a bound has another form ("2023-10-10").
	Unclear int
	// Comparable is false when the version is not a plain dotted number: nothing was judged.
	Comparable bool
	// Known is true when the document has the product at all.
	Known bool
}

// ProductKeys returns the "vendor:product" keys of CPE 2.3 names, without duplicates.
func ProductKeys(cpes []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, c := range cpes {
		f := strings.Split(c, ":")
		if len(f) < 5 || f[0] != "cpe" || f[1] != "2.3" || f[3] == "" || f[4] == "" || f[3] == "*" || f[4] == "*" {
			continue
		}
		k := strings.ToLower(f[3]) + ":" + strings.ToLower(f[4])
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

// Matches finds the advisories of the products (CPE keys, see ProductKeys) that list version
// as affected. Without a version nothing is judged: a name alone says nothing about a release.
func (d *Document) Matches(products []string, version string) Result {
	r := Result{Comparable: Comparable(version)}
	if version == "" || !r.Comparable {
		for _, p := range products {
			if d.byProduct[p] != nil {
				r.Known = true
			}
		}
		return r
	}
	seen := map[string]bool{}
	for _, p := range products {
		dp := d.byProduct[p]
		if dp == nil {
			continue
		}
		r.Known = true
		for _, a := range dp.Advisories {
			if seen[a.ID] {
				continue
			}
			st, fixed := judge(a.Ranges, version)
			switch st {
			case affected:
				seen[a.ID] = true
				r.Affected = append(r.Affected, Match{Advisory: a, FixedIn: fixed})
			case unclear:
				seen[a.ID] = true
				r.Unclear++
			}
		}
	}
	sort.Slice(r.Affected, func(i, j int) bool { return r.Affected[i].ID > r.Affected[j].ID })
	return r
}

type verdict int

const (
	outside verdict = iota
	affected
	unclear
)

// judge says whether the version is in any range. A range that cannot be decided counts
// only when no other range holds the version.
func judge(ranges []Range, version string) (verdict, string) {
	if len(ranges) == 0 {
		return affected, ""
	}
	out := outside
	for _, r := range ranges {
		switch inRange(r, version) {
		case affected:
			return affected, r.fixedIn()
		case unclear:
			out = unclear
		}
	}
	return out, ""
}

// otherScheme is true for a bound that starts with a letter ("r22", "x14.3.3": NGINX Plus
// releases, Cisco trains). Such a range counts releases a plain dotted version does not name,
// so it holds no plain version. A "v" before a digit is only a prefix.
func otherScheme(bound string) bool {
	if bound == "" {
		return false
	}
	c := bound[0]
	isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	if !isLetter {
		return false
	}
	prefixed := (c == 'v' || c == 'V') && len(bound) > 1 && bound[1] >= '0' && bound[1] <= '9'
	return !prefixed
}

func (r Range) fixedIn() string {
	if r.EndExcluded {
		return r.End
	}
	return ""
}

func inRange(r Range, version string) verdict {
	if otherScheme(r.Start) || otherScheme(r.End) {
		return outside
	}
	v := affected
	if r.Start != "" {
		c, ok := compare(version, r.Start)
		switch {
		case !ok:
			v = unclear
		case c < 0 || (c == 0 && r.StartExcluded):
			return outside
		}
	}
	if r.End != "" {
		c, ok := compare(version, r.End)
		switch {
		case !ok:
			v = unclear
		case c > 0 || (c == 0 && r.EndExcluded):
			return outside
		}
	}
	return v
}
