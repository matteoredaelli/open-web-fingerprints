// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package rulesuse counts, over the results of a batch, how many sites each registry rule matched.
// It helps decide which rules deserve a test case or a correction: a rule that matches on a large
// share of sites may be right (HSTS) or a false positive. The counts are not evidence of health: a
// scan is not a test, and the registry's health field is not changed by them.
package rulesuse

import (
	"sort"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// Rule is one rule and the sites it matched.
type Rule struct {
	RuleID      string  `json:"rule_id"`
	Technology  string  `json:"technology"`
	Observation string  `json:"observation"`
	Target      string  `json:"target,omitempty"`
	Source      string  `json:"source"`
	Health      string  `json:"health"`
	Sites       int     `json:"sites"`
	Share       float64 `json:"share"`
}

// Report is the outcome.
type Report struct {
	Reached int `json:"reached"`
	// DistinctRules is how many different rules matched on at least one site; RulesTotal is the
	// number of rules the scans evaluated or tried (the largest figure seen in a result).
	DistinctRules int `json:"distinct_rules"`
	RulesTotal    int `json:"rules_total"`
	// Rules are the most matched rules.
	Rules []Rule `json:"rules"`
	// Health counts the matched rules by their health in the registry.
	Health map[string]int `json:"matched_by_health"`
}

// Acc accumulates results.
type Acc struct {
	reached, total int
	rules          map[string]*Rule
}

// New returns an empty accumulator.
func New() *Acc { return &Acc{rules: map[string]*Rule{}} }

// Add reads the result of one reached site. A rule counts once per site however many pages or
// technologies it appears under.
func (a *Acc) Add(r *scan.Result) {
	a.reached++
	if n := r.Coverage.RulesTotal; n > a.total {
		a.total = n
	}
	seen := map[string]bool{}
	for _, t := range append(append([]scan.Technology(nil), r.Technologies...), r.DomainSignals...) {
		for _, e := range t.Evidence {
			if e.RuleID == "" || seen[e.RuleID] {
				continue
			}
			seen[e.RuleID] = true
			x := a.rules[e.RuleID]
			if x == nil {
				x = &Rule{RuleID: e.RuleID, Technology: t.Name, Observation: e.Observation, Target: e.Target, Source: e.Source, Health: e.Health}
				a.rules[e.RuleID] = x
			}
			x.Sites++
		}
	}
}

// Report returns the top most matched rules (all when top is 0), those on at least minSites sites.
func (a *Acc) Report(top, minSites int) *Report {
	out := &Report{Reached: a.reached, DistinctRules: len(a.rules), RulesTotal: a.total, Rules: []Rule{}, Health: map[string]int{}}
	for _, x := range a.rules {
		out.Health[x.Health]++
		if x.Sites < minSites {
			continue
		}
		c := *x
		if a.reached > 0 {
			c.Share = float64(int(float64(c.Sites)/float64(a.reached)*10000+0.5)) / 10000
		}
		out.Rules = append(out.Rules, c)
	}
	sort.Slice(out.Rules, func(i, j int) bool {
		if out.Rules[i].Sites != out.Rules[j].Sites {
			return out.Rules[i].Sites > out.Rules[j].Sites
		}
		return out.Rules[i].RuleID < out.Rules[j].RuleID
	})
	if top > 0 && len(out.Rules) > top {
		out.Rules = out.Rules[:top]
	}
	return out
}
