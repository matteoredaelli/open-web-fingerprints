// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package cdncheck extracts fingerprints from sources_data.json of
// ProjectDiscovery's cdncheck (https://github.com/projectdiscovery/cdncheck).
//
// The file has four groups: cdn, waf and cloud map a provider to IP ranges;
// common maps a provider to the domains its CNAME targets live under. Only
// common is read: each domain becomes a dns_record rule on the CNAME of the
// scanned host. The IP ranges are counted and skipped, because the scanner has
// no IP observation yet (and they are about 125000 entries that change daily).
//
// A domain that the file assigns to more than one provider is skipped for all of
// them: a rule that names the wrong provider is worse than a missing one.
package cdncheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/internal/domain"
	"github.com/matteoredaelli/open-web-fingerprints/internal/extractor"
)

// ID is the stable extractor identifier.
const ID = "cdncheck"

// File is the data file in the repository root.
const File = "sources_data.json"

// provider says how the file's provider key is named and classified here. The
// file only has keys ("qihoo-360-cdn"); names are chosen to equal the ones the
// other sources use, so that the reconciler can match them.
type provider struct {
	name string
	// canon is the key of the technology this key is folded into, when the file
	// lists one product under several keys. Empty means the key itself.
	canon string
	// cats are the category keys: cdn, security (a WAF).
	cats []string
}

var cdn, sec = "cdn", "security"

var providers = map[string]provider{
	"15cdn":           {name: "15CDN", cats: []string{cdn}},
	"360-cdn":         {name: "360 CDN", cats: []string{cdn}},
	"akamai":          {name: "Akamai", cats: []string{cdn}},
	"aliyun":          {name: "Alibaba Cloud CDN", cats: []string{cdn, sec}},
	"amazon":          {name: "Amazon Web Services", cats: []string{cdn}},
	"arvancloud":      {name: "ArvanCloud", cats: []string{cdn, sec}},
	"baidu":           {name: "Baidu CDN", cats: []string{cdn}},
	"baishan":         {name: "Baishan Cloud", cats: []string{cdn}},
	"bluedon":         {name: "Bluedon", cats: []string{sec}},
	"cloudflare":      {name: "Cloudflare", cats: []string{cdn, sec}},
	"cndns":           {name: "CNDNS", cats: []string{cdn}},
	"dbappsecurity":   {name: "DBAPPSecurity", cats: []string{sec}},
	"dnion":           {name: "DNION", cats: []string{cdn}},
	"edgecast":        {name: "EdgeCast", cats: []string{cdn}},
	"f5":              {name: "F5 Distributed Cloud Services", cats: []string{cdn, sec}},
	"fastly":          {name: "Fastly", cats: []string{cdn}},
	"huawei":          {name: "Huawei Cloud CDN", cats: []string{cdn}},
	"huawei-waf":      {name: "Huawei Cloud WAF", cats: []string{sec}},
	"incapsula":       {name: "Incapsula", cats: []string{cdn, sec}},
	"jdcloud":         {name: "JD Cloud CDN", cats: []string{cdn}},
	"jiasule":         {name: "Jiasule", cats: []string{cdn, sec}},
	"legendsec":       {name: "Legendsec", cats: []string{sec}},
	"nsfocus":         {name: "NSFocus", cats: []string{sec}},
	"qianxin":         {name: "Qianxin WAF", cats: []string{sec}},
	"qianxin-360-cdn": {name: "360 CDN", canon: "360-cdn", cats: []string{cdn}},
	"qihoo-360-cdn":   {name: "360 CDN", canon: "360-cdn", cats: []string{cdn}},
	"qiniu":           {name: "Qiniu", cats: []string{cdn}},
	"qrator":          {name: "Qrator", cats: []string{cdn, sec}},
	"sangfor":         {name: "Sangfor", cats: []string{sec}},
	"tencent":         {name: "Tencent Cloud CDN", cats: []string{cdn, sec}},
	"upyun":           {name: "UPYUN", cats: []string{cdn}},
	"wangdi":          {name: "Wangdi", cats: []string{cdn}},
	"wangsu":          {name: "Wangsu", cats: []string{cdn}},
	"yundun":          {name: "Yundun", cats: []string{cdn, sec}},
}

var categories = []extractor.ExtractedCategory{
	{Key: cdn, Name: "CDN", Group: "Servers", File: File},
	{Key: sec, Name: "Security", Group: "Security", File: File},
}

// Extractor implements extractor.Extractor.
type Extractor struct{}

// New returns a cdncheck extractor.
func New() *Extractor { return &Extractor{} }

// ID implements extractor.Extractor.
func (*Extractor) ID() string { return ID }

// Name implements extractor.Extractor.
func (*Extractor) Name() string { return "cdncheck CDN and WAF CNAME domains" }

// Capabilities implements extractor.CapabilityReporter.
func (*Extractor) Capabilities() []extractor.Capability {
	return []extractor.Capability{extractor.CapTechnologies, extractor.CapFingerprints, extractor.CapCategories}
}

// Extract implements extractor.Extractor.
func (x *Extractor) Extract(ctx context.Context, src extractor.Source) (*extractor.ExtractionResult, error) {
	if src.FS == nil {
		return nil, fmt.Errorf("cdncheck: source %q has no snapshot filesystem", src.ID)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b, err := fs.ReadFile(src.FS, File)
	if err != nil {
		return nil, fmt.Errorf("cdncheck: read %s: %w", File, err)
	}
	var doc map[string]map[string][]string
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("cdncheck: parse %s: %w", File, err)
	}
	common := doc["common"]
	if len(common) == 0 {
		return nil, fmt.Errorf("cdncheck: %s has no \"common\" group", File)
	}
	res := &extractor.ExtractionResult{Metadata: map[string]any{"revision": src.Revision}}
	warn := func(code, ref, msg string) {
		res.Warnings = append(res.Warnings, extractor.Warning{Code: code, Ref: ref, Message: msg})
	}

	// Fold keys into technologies and collect their domains.
	type tech struct {
		key     string
		name    string
		cats    []string
		domains map[string]bool
		raw     []string
	}
	techs := map[string]*tech{}
	owners := map[string]map[string]bool{} // domain -> technology keys
	for _, k := range sortedKeys(common) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p, known := providers[k]
		canon := k
		if p.canon != "" {
			canon = p.canon
		}
		if !known {
			p = provider{name: k}
			warn("unnamed_provider", k, "provider not in the name table: imported under its key, to be named by a maintainer")
		}
		t := techs[canon]
		if t == nil {
			t = &tech{key: canon, name: p.name, cats: p.cats, domains: map[string]bool{}}
			techs[canon] = t
		}
		t.raw = append(t.raw, k)
		for _, d := range common[k] {
			d = strings.ToLower(strings.Trim(strings.TrimSpace(d), "."))
			if d == "" {
				continue
			}
			t.domains[d] = true
			if owners[d] == nil {
				owners[d] = map[string]bool{}
			}
			owners[d][canon] = true
		}
	}

	ambiguous := map[string][]string{}
	for d, o := range owners {
		if len(o) > 1 {
			ambiguous[d] = sortedKeys(o)
		}
	}
	for _, d := range sortedKeys(ambiguous) {
		warn("ambiguous_domain", d, fmt.Sprintf("assigned to %s: skipped for all of them", strings.Join(ambiguous[d], ", ")))
	}

	used := map[string]bool{}
	for _, key := range sortedKeys(techs) {
		t := techs[key]
		for _, c := range t.cats {
			used[c] = true
		}
		var doms []string
		for d := range t.domains {
			if _, amb := ambiguous[d]; !amb {
				doms = append(doms, d)
			}
		}
		sort.Strings(doms)
		doms = withoutCovered(doms)
		if len(doms) == 0 {
			warn("no_domains", key, "every domain of the provider is ambiguous: technology not imported")
			continue
		}
		raw := mustJSON(map[string]any{"keys": t.raw, "domains": doms})
		res.Technologies = append(res.Technologies, extractor.ExtractedTechnology{
			Key: key, File: File, Name: t.name, CategoryKeys: t.cats, Raw: raw,
		})
		for _, d := range doms {
			res.Fingerprints = append(res.Fingerprints, extractor.ExtractedFingerprint{
				TechnologyKey: key, Observation: domain.ObsDNSRecord, Target: "CNAME",
				Operator: domain.OpRegex, Pattern: `(?:^|\.)` + regexp.QuoteMeta(d) + `\.?$`,
				RegexFlavor: domain.FlavorRE2, File: File,
				Raw: mustJSON(map[string]any{"provider": key, "domain": d}),
			})
		}
	}
	for _, c := range categories {
		if used[c.Key] {
			c.Raw = mustJSON(map[string]string{"key": c.Key})
			res.Categories = append(res.Categories, c)
		}
	}

	// The IP ranges are not read: say how many.
	for _, g := range []string{"cdn", "waf", "cloud"} {
		n := 0
		for _, v := range doc[g] {
			n += len(v)
		}
		if n > 0 {
			warn("ip_ranges_not_read", g, fmt.Sprintf("%d IP ranges of %d providers not read: the scanner has no IP observation", n, len(doc[g])))
		}
	}
	res.Metadata["providers"] = len(common)
	res.Metadata["technologies"] = len(res.Technologies)
	return res, nil
}

// withoutCovered drops a domain when the list also has a parent of it
// ("cdn.dnsv1.com" next to "dnsv1.com"): the parent's rule already matches.
// doms is sorted.
func withoutCovered(doms []string) []string {
	set := make(map[string]bool, len(doms))
	for _, d := range doms {
		set[d] = true
	}
	var out []string
	for _, d := range doms {
		covered := false
		for i := 0; i < len(d); i++ {
			if d[i] == '.' && set[d[i+1:]] {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, d)
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // the values are plain strings and lists
	}
	return b
}
