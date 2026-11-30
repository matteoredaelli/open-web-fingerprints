// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package lifecycle holds the support dates of the versions of products, read
// from endoflife.date (https://github.com/endoflife-date/endoflife.date), and
// links them to the technologies of a registry export.
//
// It is a dataset of its own, not part of the registry: a lifecycle is not an
// observation rule, and the registry's rule that a source owns the content it
// created would not hold for dates added to a technology that another source
// made. The output (Document) names the technology it belongs to and keeps the
// provenance of the source. Nothing here is about vulnerabilities: only the
// dates on which a release stops being supported.
//
// Reading is pure: it takes a snapshot as fs.FS and does no network or
// database access.
package lifecycle

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Upstream is the identity of the source, shared by the reader, the catalogue
// and the output.
const (
	SourceSlug    = "endoflife-date"
	SourceName    = "endoflife.date"
	SourceURL     = "https://github.com/endoflife-date/endoflife.date"
	SourceBranch  = "master"
	SourceLicense = "MIT"
	// Root is the directory of the product files in the repository.
	Root = "products"
)

// DateOrBool is a date or a flag, as endoflife.date writes end-of-life and
// support fields: a date when it is known, true when the stage is over without
// a known date, false when it has no end yet (or does not apply).
type DateOrBool struct {
	// Set is false when the field was absent upstream.
	Set bool
	// Date is "YYYY-MM-DD" when upstream gave a date; Flag is meaningful only
	// when Date is empty.
	Date string
	Flag bool
}

// UnmarshalYAML reads a date or a boolean.
func (d *DateOrBool) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: a date or a boolean was expected", n.Line)
	}
	switch strings.ToLower(n.Value) {
	case "true":
		*d = DateOrBool{Set: true, Flag: true}
	case "false":
		*d = DateOrBool{Set: true}
	default:
		if _, err := time.Parse(time.DateOnly, n.Value); err != nil {
			return fmt.Errorf("line %d: %q is not a date (YYYY-MM-DD) or a boolean", n.Line, n.Value)
		}
		*d = DateOrBool{Set: true, Date: n.Value}
	}
	return nil
}

// Ended reports whether the stage is over at the given moment: a date that has
// passed, or the flag true. An absent field has not ended.
func (d DateOrBool) Ended(now time.Time) bool {
	if !d.Set {
		return false
	}
	if d.Date == "" {
		return d.Flag
	}
	t, err := time.Parse(time.DateOnly, d.Date)
	return err == nil && !now.Before(t)
}

// Cycle is one release line of a product ("8.2" for PHP).
type Cycle struct {
	Cycle             string
	ReleaseDate       string
	EOAS              DateOrBool // end of active support
	EOL               DateOrBool // end of life
	EOES              DateOrBool // end of extended security support
	LTS               DateOrBool // long-term support (a date is when it became one)
	Discontinued      DateOrBool
	Latest            string
	LatestReleaseDate string
	Link              string
	numeric           []string // the parts of Cycle when it is a dotted number, else nil
}

// Product is one file of endoflife.date.
type Product struct {
	// Slug is the file name without .md, the product's identifier upstream.
	Slug     string
	Name     string
	Category string
	// CPE are the identifiers of the CPE dictionary the product declares, as
	// "vendor:product" (lower case).
	CPE    []string
	Cycles []Cycle
}

// Dataset is a snapshot of endoflife.date.
type Dataset struct {
	Products []Product
	Warnings []string
}

type fmCycle struct {
	ReleaseCycle      string     `yaml:"releaseCycle"`
	ReleaseDate       string     `yaml:"releaseDate"`
	EOAS              DateOrBool `yaml:"eoas"`
	EOL               DateOrBool `yaml:"eol"`
	EOES              DateOrBool `yaml:"eoes"`
	LTS               DateOrBool `yaml:"lts"`
	Discontinued      DateOrBool `yaml:"discontinued"`
	Latest            string     `yaml:"latest"`
	LatestReleaseDate string     `yaml:"latestReleaseDate"`
	Link              string     `yaml:"link"`
}

type fmProduct struct {
	Title       string              `yaml:"title"`
	Category    string              `yaml:"category"`
	Identifiers []map[string]string `yaml:"identifiers"`
	Releases    []fmCycle           `yaml:"releases"`
}

var numericCycle = regexp.MustCompile(`^\d+(\.\d+)*$`)

// IsProductFile reports whether a repository path is a product file.
func IsProductFile(p string) bool {
	return path.Dir(p) == Root && strings.HasSuffix(p, ".md")
}

// Read parses every product of a snapshot. A file that cannot be read is
// skipped and reported in Warnings; no product at all is an error.
func Read(ctx context.Context, fsys fs.FS) (*Dataset, error) {
	files, err := fs.Glob(fsys, Root+"/*.md")
	if err != nil {
		return nil, fmt.Errorf("lifecycle: list products: %w", err)
	}
	sort.Strings(files)
	ds := &Dataset{}
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, fmt.Errorf("lifecycle: read %s: %w", f, err)
		}
		p, err := parseProduct(strings.TrimSuffix(path.Base(f), ".md"), b)
		if err != nil {
			ds.Warnings = append(ds.Warnings, fmt.Sprintf("%s: skipped: %v", f, err))
			continue
		}
		ds.Products = append(ds.Products, p)
	}
	if len(ds.Products) == 0 {
		return nil, fmt.Errorf("lifecycle: no product files under %s", Root)
	}
	return ds, nil
}

func parseProduct(slug string, b []byte) (Product, error) {
	front, ok := frontMatter(b)
	if !ok {
		return Product{}, fmt.Errorf("no front matter")
	}
	var raw fmProduct
	if err := yaml.Unmarshal(front, &raw); err != nil {
		return Product{}, err
	}
	if raw.Title == "" || len(raw.Releases) == 0 {
		return Product{}, fmt.Errorf("no title or no releases")
	}
	p := Product{Slug: slug, Name: raw.Title, Category: raw.Category}
	seen := map[string]bool{}
	for _, id := range raw.Identifiers {
		if c := id["cpe"]; c != "" {
			if k, ok := cpeKey(c); ok && !seen[k] {
				seen[k] = true
				p.CPE = append(p.CPE, k)
			}
		}
	}
	for _, r := range raw.Releases {
		if r.ReleaseCycle == "" {
			return Product{}, fmt.Errorf("a release without releaseCycle")
		}
		c := Cycle{
			Cycle: r.ReleaseCycle, ReleaseDate: r.ReleaseDate, EOAS: r.EOAS, EOL: r.EOL, EOES: r.EOES,
			LTS: r.LTS, Discontinued: r.Discontinued, Latest: r.Latest,
			LatestReleaseDate: r.LatestReleaseDate, Link: r.Link,
		}
		if numericCycle.MatchString(c.Cycle) {
			c.numeric = strings.Split(c.Cycle, ".")
		}
		p.Cycles = append(p.Cycles, c)
	}
	return p, nil
}

// frontMatter returns the YAML between the first two "---" lines.
func frontMatter(b []byte) ([]byte, bool) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	if !bytes.HasPrefix(b, []byte("---")) {
		return nil, false
	}
	rest := b[3:]
	i := bytes.Index(rest, []byte("\n---"))
	if i < 0 {
		return nil, false
	}
	return rest[:i], true
}

// cpeKey turns a CPE 2.2 or 2.3 identifier into "vendor:product".
func cpeKey(v string) (string, bool) {
	var f []string
	switch {
	case strings.HasPrefix(v, "cpe:2.3:"):
		f = strings.Split(strings.TrimPrefix(v, "cpe:2.3:"), ":")
	case strings.HasPrefix(v, "cpe:/"):
		f = strings.Split(strings.TrimPrefix(v, "cpe:/"), ":")
	default:
		return "", false
	}
	if len(f) < 3 || f[1] == "" || f[2] == "" || f[1] == "*" || f[2] == "*" {
		return "", false
	}
	return strings.ToLower(f[1]) + ":" + strings.ToLower(f[2]), true
}
