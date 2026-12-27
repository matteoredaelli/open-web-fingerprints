// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package curated reads the rules the project writes itself (curated/*.yaml),
// as opposed to the ones imported from other projects.
//
// A rule file lists technologies, each with rules. The extractor is strict: an
// unknown field, a duplicate key, a regex that RE2 cannot compile or a regex rule
// whose own examples do not behave as written is an error, not a warning. Every
// regex rule must carry at least one `match` and one `nomatch` example, so that a
// rule is never added without a positive and a negative sample. The examples are
// checked with the same case-insensitive semantics as the registry.
//
// Rules have no confidence: the registry's default applies. A `basis` says where
// the rule comes from; it is kept in raw and never replaced by a claim of tests.
package curated

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/matteoredaelli/open-web-fingerprints/internal/domain"
	"github.com/matteoredaelli/open-web-fingerprints/internal/extractor"
)

// ID is the stable extractor identifier.
const ID = "curated"

// Root is the directory of the rule files in the repository.
const Root = "curated"

// IsRuleFile reports whether a snapshot path is a rule file.
func IsRuleFile(p string) bool {
	return strings.HasPrefix(p, Root+"/") && strings.HasSuffix(p, ".yaml")
}

type file struct {
	Technologies []tech `yaml:"technologies"`
}

type tech struct {
	Key         string   `yaml:"key"`
	Name        string   `yaml:"name"`
	Website     string   `yaml:"website"`
	Description string   `yaml:"description"`
	Categories  []string `yaml:"categories"`
	SaaS        *bool    `yaml:"saas"`
	CPE         []string `yaml:"cpe"`
	Rules       []rule   `yaml:"rules"`
}

type rule struct {
	ID          string   `yaml:"id"`
	Group       string   `yaml:"group"`
	Observation string   `yaml:"observation"`
	Target      string   `yaml:"target"`
	Operator    string   `yaml:"operator"`
	Pattern     string   `yaml:"pattern"`
	Version     string   `yaml:"version_extract"`
	Basis       string   `yaml:"basis"`
	Match       []string `yaml:"match"`
	NoMatch     []string `yaml:"nomatch"`
}

var keyRE = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

var operators = map[string]domain.Operator{
	"exists": domain.OpExists, "equals": domain.OpEquals,
	"contains": domain.OpContains, "regex": domain.OpRegex,
}

// Extractor implements extractor.Extractor.
type Extractor struct{}

// New returns a curated-rules extractor.
func New() *Extractor { return &Extractor{} }

// ID implements extractor.Extractor.
func (*Extractor) ID() string { return ID }

// Name implements extractor.Extractor.
func (*Extractor) Name() string { return "Rules written by the project" }

// Capabilities implements extractor.CapabilityReporter.
func (*Extractor) Capabilities() []extractor.Capability {
	return []extractor.Capability{extractor.CapTechnologies, extractor.CapFingerprints, extractor.CapCategories}
}

// Extract implements extractor.Extractor.
func (x *Extractor) Extract(ctx context.Context, src extractor.Source) (*extractor.ExtractionResult, error) {
	if src.FS == nil {
		return nil, fmt.Errorf("curated: source %q has no snapshot filesystem", src.ID)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	names, err := fs.Glob(src.FS, Root+"/*.yaml")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, fmt.Errorf("curated: no %s/*.yaml in the snapshot", Root)
	}
	res := &extractor.ExtractionResult{Metadata: map[string]any{"revision": src.Revision}}
	seenTech := map[string]string{}
	seenCat := map[string]bool{}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b, err := fs.ReadFile(src.FS, name)
		if err != nil {
			return nil, fmt.Errorf("curated: read %s: %w", name, err)
		}
		var f file
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&f); err != nil {
			return nil, fmt.Errorf("curated: parse %s: %w", name, err)
		}
		for _, t := range f.Technologies {
			if err := x.addTech(res, name, t, seenTech, seenCat); err != nil {
				return nil, fmt.Errorf("curated: %s: %w", path.Base(name), err)
			}
		}
	}
	res.Metadata["technologies"] = len(res.Technologies)
	res.Metadata["fingerprints"] = len(res.Fingerprints)
	return res, nil
}

func (x *Extractor) addTech(res *extractor.ExtractionResult, file string, t tech, seenTech map[string]string, seenCat map[string]bool) error {
	if !keyRE.MatchString(t.Key) {
		return fmt.Errorf("technology key %q must be lower case words joined by hyphens", t.Key)
	}
	if prev, dup := seenTech[t.Key]; dup {
		return fmt.Errorf("technology %q is also in %s", t.Key, prev)
	}
	seenTech[t.Key] = file
	if strings.TrimSpace(t.Name) == "" {
		return fmt.Errorf("technology %q has no name", t.Key)
	}
	if len(t.Categories) == 0 {
		return fmt.Errorf("technology %q has no category", t.Key)
	}
	if len(t.Rules) == 0 {
		return fmt.Errorf("technology %q has no rules", t.Key)
	}
	var cpes []string
	for _, c := range t.CPE {
		n, ok := extractor.NormalizeCPE(c)
		if !ok {
			return fmt.Errorf("technology %q: bad cpe %q", t.Key, c)
		}
		cpes = append(cpes, n)
	}
	catKeys := make([]string, 0, len(t.Categories))
	for _, c := range t.Categories {
		catKeys = append(catKeys, c)
		if !seenCat[c] {
			seenCat[c] = true
			res.Categories = append(res.Categories, extractor.ExtractedCategory{
				Key: c, Name: c, File: file, Raw: mustJSON(map[string]string{"name": c}),
			})
		}
	}
	res.Technologies = append(res.Technologies, extractor.ExtractedTechnology{
		Key: t.Key, File: file, Name: t.Name, Description: t.Description, Website: t.Website,
		CategoryKeys: catKeys, CPE: cpes, SaaS: t.SaaS,
		Raw: mustJSON(map[string]any{"key": t.Key, "name": t.Name}),
	})
	ids := map[string]bool{}
	for _, r := range t.Rules {
		if r.ID == "" || !keyRE.MatchString(r.ID) {
			return fmt.Errorf("%s: rule id %q must be lower case words joined by hyphens", t.Key, r.ID)
		}
		if ids[r.ID] {
			return fmt.Errorf("%s: duplicate rule id %q", t.Key, r.ID)
		}
		ids[r.ID] = true
		fp, err := buildRule(t.Key, file, r)
		if err != nil {
			return fmt.Errorf("%s/%s: %w", t.Key, r.ID, err)
		}
		res.Fingerprints = append(res.Fingerprints, fp)
	}
	return nil
}

func buildRule(techKey, file string, r rule) (extractor.ExtractedFingerprint, error) {
	var zero extractor.ExtractedFingerprint
	op, ok := operators[r.Operator]
	if !ok {
		return zero, fmt.Errorf("unknown operator %q", r.Operator)
	}
	if r.Observation == "" {
		return zero, fmt.Errorf("no observation")
	}
	if strings.TrimSpace(r.Basis) == "" {
		return zero, fmt.Errorf("no basis: say where the rule comes from")
	}
	fp := extractor.ExtractedFingerprint{
		TechnologyKey: techKey, GroupKey: r.Group,
		Observation: domain.Observation(r.Observation), Target: r.Target,
		Operator: op, Pattern: r.Pattern, VersionExtract: r.Version, File: file,
		Raw: mustJSON(map[string]any{"rule": r.ID, "basis": r.Basis, "match": r.Match, "nomatch": r.NoMatch}),
	}
	if op == domain.OpExists {
		if r.Pattern != "" {
			return zero, fmt.Errorf("operator exists takes no pattern")
		}
		return fp, nil
	}
	if r.Pattern == "" {
		return zero, fmt.Errorf("operator %s needs a pattern", r.Operator)
	}
	if op != domain.OpRegex {
		return fp, nil
	}
	// The registry matches case-insensitively.
	re, err := regexp.Compile("(?i)" + r.Pattern)
	if err != nil {
		return zero, fmt.Errorf("pattern is not RE2: %w", err)
	}
	fp.RegexFlavor = domain.FlavorRE2
	if len(r.Match) == 0 || len(r.NoMatch) == 0 {
		return zero, fmt.Errorf("a regex rule needs at least one match and one nomatch example")
	}
	for _, s := range r.Match {
		if !re.MatchString(s) {
			return zero, fmt.Errorf("example %q should match %q and does not", s, r.Pattern)
		}
	}
	for _, s := range r.NoMatch {
		if re.MatchString(s) {
			return zero, fmt.Errorf("example %q should not match %q and does", s, r.Pattern)
		}
	}
	return fp, nil
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // plain strings and lists
	}
	return b
}
