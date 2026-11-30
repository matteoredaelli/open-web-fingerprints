// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package vuln

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
)

// Source identifiers written in documents.
const (
	NVDSlug = "nist-nvd"
	NVDName = "NVD (National Vulnerability Database), CVE API 2.0 format"
	NVDURL  = "https://nvd.nist.gov/developers/vulnerabilities"
	KEVSlug = "cisa-kev"
	KEVName = "CISA Known Exploited Vulnerabilities catalog"
	KEVURL  = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
	// LicenseTBD is written where the project has not yet read the terms of a feed.
	LicenseTBD = "not reviewed"
)

// Dataset is what was read from NVD files.
type Dataset struct {
	Products map[string][]Advisory
	// SHA256 identifies the files read (a hash of their names and content hashes).
	SHA256 string
	Files  int
	CVEs   int // entries read
	Kept   int // advisories kept
	// Rejected counts entries the feed marks as rejected; Skipped those without a usable CPE range.
	Rejected, Skipped int
	Warnings          []string
}

type nvdFile struct {
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID         string `json:"id"`
	Published  string `json:"published"`
	VulnStatus string `json:"vulnStatus"`
	Metrics    map[string][]struct {
		Source   string `json:"source"`
		Type     string `json:"type"`
		CVSSData struct {
			Version      string  `json:"version"`
			VectorString string  `json:"vectorString"`
			BaseScore    float64 `json:"baseScore"`
			BaseSeverity string  `json:"baseSeverity"`
		} `json:"cvssData"`
		BaseSeverity string `json:"baseSeverity"` // CVSS v2 puts it here
	} `json:"metrics"`
	Configurations []struct {
		Operator string `json:"operator"`
		Nodes    []struct {
			Operator string `json:"operator"`
			Negate   bool   `json:"negate"`
			CPEMatch []struct {
				Vulnerable            bool   `json:"vulnerable"`
				Criteria              string `json:"criteria"`
				VersionStartIncluding string `json:"versionStartIncluding"`
				VersionStartExcluding string `json:"versionStartExcluding"`
				VersionEndIncluding   string `json:"versionEndIncluding"`
				VersionEndExcluding   string `json:"versionEndExcluding"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

// ReadNVD reads every *.json and *.json.gz file of fsys that has the NVD CVE API 2.0 shape
// (`{"vulnerabilities":[{"cve":{...}}]}`: the API pages or the yearly feed files). Only the
// products in wanted are kept; a nil wanted keeps all. Nothing is fetched.
func ReadNVD(ctx context.Context, fsys fs.FS, wanted map[string]bool) (*Dataset, error) {
	ds := &Dataset{Products: map[string][]Advisory{}}
	var names []string
	err := fs.WalkDir(fsys, ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !e.IsDir() && (strings.HasSuffix(p, ".json") || strings.HasSuffix(p, ".json.gz")) {
			names = append(names, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, fmt.Errorf("no .json or .json.gz file found")
	}
	total := sha256.New()
	for _, n := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sum, err := ds.readFile(fsys, n, wanted)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		fmt.Fprintf(total, "%s %s\n", n, sum)
		ds.Files++
	}
	ds.SHA256 = hex.EncodeToString(total.Sum(nil))
	for p := range ds.Products {
		as := ds.Products[p]
		sort.Slice(as, func(i, j int) bool { return as[i].ID < as[j].ID })
	}
	return ds, nil
}

func (ds *Dataset) readFile(fsys fs.FS, name string, wanted map[string]bool) (string, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	tee := io.TeeReader(f, h)
	r := io.Reader(tee)
	if path.Ext(name) == ".gz" {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return "", err
		}
		defer func() { _ = gz.Close() }()
		r = gz
	}
	var nf nvdFile
	if err := json.NewDecoder(r).Decode(&nf); err != nil {
		return "", err
	}
	_, _ = io.Copy(io.Discard, tee) // finish the hash when the decoder stopped early
	if len(nf.Vulnerabilities) == 0 {
		ds.Warnings = append(ds.Warnings, name+": no vulnerabilities in it")
	}
	for _, v := range nf.Vulnerabilities {
		if v.CVE.ID == "" {
			ds.Warnings = append(ds.Warnings, name+": an entry without a CVE ID was skipped (is this an NVD file?)")
			break
		}
		ds.add(v.CVE, wanted)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (ds *Dataset) add(c nvdCVE, wanted map[string]bool) {
	ds.CVEs++
	if strings.EqualFold(c.VulnStatus, "Rejected") {
		ds.Rejected++
		return
	}
	byProduct := map[string]*Advisory{}
	for _, cfg := range c.Configurations {
		conditional := (strings.EqualFold(cfg.Operator, "AND") && len(cfg.Nodes) > 1)
		for _, n := range cfg.Nodes {
			cond := conditional || n.Negate
			for _, m := range n.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				keys := ProductKeys([]string{m.Criteria})
				if len(keys) == 0 || (wanted != nil && !wanted[keys[0]]) {
					continue
				}
				r, ok := rangeOf(m.Criteria, m.VersionStartIncluding, m.VersionStartExcluding, m.VersionEndIncluding, m.VersionEndExcluding)
				if !ok {
					continue
				}
				a := byProduct[keys[0]]
				if a == nil {
					a = &Advisory{ID: c.ID, Published: day(c.Published), Severity: severities(c)}
					byProduct[keys[0]] = a
				}
				a.Conditional = a.Conditional || cond
				a.Ranges = appendRange(a.Ranges, r)
			}
		}
	}
	if len(byProduct) == 0 {
		ds.Skipped++
		return
	}
	for k, a := range byProduct {
		if a.Ranges == nil {
			a.Ranges = []Range{}
		}
		// A range with no bounds at all is "every version": keep only that.
		for _, r := range a.Ranges {
			if r == (Range{}) {
				a.Ranges = nil
				break
			}
		}
		if a.Ranges == nil {
			a.Ranges = []Range{}
		}
		ds.Products[k] = append(ds.Products[k], *a)
		ds.Kept++
	}
}

func appendRange(rs []Range, r Range) []Range {
	for _, x := range rs {
		if x == r {
			return rs
		}
	}
	return append(rs, r)
}

// rangeOf turns the fields of an NVD cpeMatch into a range. ok is false for a CPE whose
// version is "-" (not applicable) or empty.
func rangeOf(criteria, startIn, startEx, endIn, endEx string) (Range, bool) {
	f := strings.Split(criteria, ":")
	if len(f) < 6 {
		return Range{}, false
	}
	var r Range
	r.Start, r.StartExcluded = firstNonEmpty(startIn, startEx), startIn == "" && startEx != ""
	r.End, r.EndExcluded = firstNonEmpty(endIn, endEx), endIn == "" && endEx != ""
	if r.Start != "" || r.End != "" {
		return r, true
	}
	switch v := f[5]; v {
	case "*":
		return Range{}, true // every version
	case "-", "":
		return Range{}, false
	default:
		v = strings.ToLower(v)
		return Range{Start: v, End: v}, true // exactly this version
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func day(ts string) string {
	if len(ts) >= 10 {
		return ts[:10]
	}
	return ""
}

// severities lists every CVSS assessment of the CVE, newest version first, each with its source.
func severities(c nvdCVE) []Severity {
	var out []Severity
	for _, key := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		for _, m := range c.Metrics[key] {
			if m.CVSSData.VectorString == "" {
				continue
			}
			rating := m.CVSSData.BaseSeverity
			if rating == "" {
				rating = m.BaseSeverity
			}
			out = append(out, Severity{
				Source: m.Source, Type: m.Type, Version: m.CVSSData.Version,
				Vector: m.CVSSData.VectorString, BaseScore: m.CVSSData.BaseScore, Rating: rating,
			})
		}
	}
	return out
}
