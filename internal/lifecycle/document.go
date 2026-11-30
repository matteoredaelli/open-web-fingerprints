// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package lifecycle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// SchemaVersion is the version of the document format (a draft).
const SchemaVersion = "0.1.0"

// Notice is written in every document.
const Notice = "Support dates are copied from endoflife.date (MIT). They say when a release line stops being supported by its maintainers, not whether a given installation is vulnerable or safe. The source is not yet reviewed for redistribution: internal use only."

// Document is the output: the lifecycle of the products that were linked to
// a technology of a registry export.
type Document struct {
	SchemaVersion string       `json:"schema_version"`
	GeneratedAt   *time.Time   `json:"generated_at,omitempty"`
	Source        DocSource    `json:"source"`
	Registry      *DocRegistry `json:"registry,omitempty"`
	Notice        string       `json:"notice"`
	Products      []DocProduct `json:"products"`
}

// DocSource is the provenance of the dates.
type DocSource struct {
	Slug            string `json:"slug"`
	Name            string `json:"name"`
	URL             string `json:"url"`
	License         string `json:"license"`
	Revision        string `json:"revision"`
	Redistributable string `json:"redistributable"` // yes | no | unreviewed
}

// DocRegistry names the registry export the products were linked to, so that a
// consumer can tell whether the two files belong together.
type DocRegistry struct {
	ContentSHA256 string `json:"content_sha256,omitempty"`
}

// Match says how a product was linked to a technology.
const (
	MatchCPE  = "cpe"  // same CPE vendor and product
	MatchName = "name" // same name, slug or alias
	MatchMap  = "map"  // a reviewer's decision
)

// DocProduct is one product linked to one technology.
type DocProduct struct {
	Product        string     `json:"product"`
	Name           string     `json:"name"`
	Category       string     `json:"category,omitempty"`
	TechnologyID   string     `json:"technology_id"`
	TechnologySlug string     `json:"technology_slug"`
	Match          string     `json:"match"`
	Cycles         []DocCycle `json:"cycles"`
}

// DocCycle is one release line.
type DocCycle struct {
	Cycle             string     `json:"cycle"`
	ReleaseDate       string     `json:"release_date,omitempty"`
	EOAS              DateOrBool `json:"eoas,omitzero"`
	EOL               DateOrBool `json:"eol,omitzero"`
	EOES              DateOrBool `json:"eoes,omitzero"`
	LTS               DateOrBool `json:"lts,omitzero"`
	Discontinued      DateOrBool `json:"discontinued,omitzero"`
	Latest            string     `json:"latest,omitempty"`
	LatestReleaseDate string     `json:"latest_release_date,omitempty"`
	Link              string     `json:"link,omitempty"`

	numeric []string
}

// MarshalJSON writes the date, or the flag.
func (d DateOrBool) MarshalJSON() ([]byte, error) {
	if d.Date != "" {
		return json.Marshal(d.Date)
	}
	return json.Marshal(d.Flag)
}

// UnmarshalJSON reads a date string or a boolean.
func (d *DateOrBool) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch string(b) {
	case "true":
		*d = DateOrBool{Set: true, Flag: true}
		return nil
	case "false":
		*d = DateOrBool{Set: true}
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("a date or a boolean was expected: %w", err)
	}
	if _, err := time.Parse(time.DateOnly, s); err != nil {
		return fmt.Errorf("%q is not a date (YYYY-MM-DD)", s)
	}
	*d = DateOrBool{Set: true, Date: s}
	return nil
}

// JSON encodes the document with a trailing newline.
func (d Document) JSON() ([]byte, error) {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Parse decodes a document and indexes its cycles for Assess.
func Parse(b []byte) (*Document, error) {
	var d Document
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("lifecycle: %w", err)
	}
	d.index()
	return &d, nil
}

func (d *Document) index() {
	for i := range d.Products {
		for j := range d.Products[i].Cycles {
			c := &d.Products[i].Cycles[j]
			c.numeric = nil
			if numericCycle.MatchString(c.Cycle) {
				c.numeric = strings.Split(c.Cycle, ".")
			}
		}
	}
}

// Status of a release line at a moment.
const (
	StatusSupported    = "supported"     // neither active support nor life has ended
	StatusSecurityOnly = "security_only" // active support has ended, life has not
	StatusEOL          = "eol"           // life has ended
)

// Assessment is the lifecycle of one detected version.
type Assessment struct {
	Product string `json:"product"`
	Cycle   string `json:"cycle"`
	Status  string `json:"status"`
	// EOL and EOAS repeat the dates of the cycle (empty when upstream has none or gave a flag).
	EOL  string `json:"eol,omitempty"`
	EOAS string `json:"eoas,omitempty"`
	// Latest is the newest release of the cycle upstream knew at the revision.
	Latest string `json:"latest,omitempty"`
}

// Assess finds the release line of a version of a technology and says whether it
// is still supported at now. It returns false when the technology has no
// lifecycle, or the version is in no numeric release line ("8.2.7" is in "8.2",
// "3.10.1" is not in "3.1"). The most specific line wins ("8.2" over "8").
func (d *Document) Assess(technologyID, version string, now time.Time) (Assessment, bool) {
	parts, ok := versionParts(version)
	if !ok {
		return Assessment{}, false
	}
	for i := range d.Products {
		p := &d.Products[i]
		if p.TechnologyID != technologyID {
			continue
		}
		var best *DocCycle
		for j := range p.Cycles {
			c := &p.Cycles[j]
			if len(c.numeric) == 0 || len(c.numeric) > len(parts) || !equalParts(c.numeric, parts[:len(c.numeric)]) {
				continue
			}
			if best == nil || len(c.numeric) > len(best.numeric) {
				best = c
			}
		}
		if best == nil {
			return Assessment{}, false
		}
		return best.assess(p.Product, now), true
	}
	return Assessment{}, false
}

func (c *DocCycle) assess(product string, now time.Time) Assessment {
	a := Assessment{Product: product, Cycle: c.Cycle, EOL: c.EOL.Date, EOAS: c.EOAS.Date, Latest: c.Latest}
	switch {
	case c.EOL.Ended(now):
		a.Status = StatusEOL
	case c.EOAS.Ended(now):
		a.Status = StatusSecurityOnly
	default:
		a.Status = StatusSupported
	}
	return a
}

var versionRE = regexp.MustCompile(`^[vV]?(\d+(?:\.\d+)*)`)

// versionParts returns the numeric components of the start of a version. A first
// component that is not plausibly a major version is refused: rules sometimes read a hash or
// a build number ("05187", "20240115") where a version should be, and a lifecycle for that
// would be a claim about nothing.
func versionParts(v string) ([]string, bool) {
	m := versionRE.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return nil, false
	}
	parts := strings.Split(m[1], ".")
	if first := parts[0]; len(first) > 4 || (len(first) > 1 && first[0] == '0') {
		return nil, false
	}
	return parts, true
}

func equalParts(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		// "08" and "8" are the same number.
		if strings.TrimLeft(a[i], "0") != strings.TrimLeft(b[i], "0") {
			return false
		}
	}
	return true
}

// Build makes the document of a linking. redistributable is the status of the source
// ("unreviewed" until a maintainer decides); registrySHA is the content hash of the
// registry export the products were linked to (empty when unknown).
func Build(res *Result, revision, redistributable, registrySHA string, now time.Time) Document {
	t := now.UTC().Truncate(time.Second)
	d := Document{
		SchemaVersion: SchemaVersion, GeneratedAt: &t, Notice: Notice,
		Source: DocSource{
			Slug: SourceSlug, Name: SourceName, URL: SourceURL, License: SourceLicense,
			Revision: revision, Redistributable: redistributable,
		},
		Products: res.Products,
	}
	if d.Products == nil {
		d.Products = []DocProduct{}
	}
	if registrySHA != "" {
		d.Registry = &DocRegistry{ContentSHA256: registrySHA}
	}
	d.index()
	return d
}
