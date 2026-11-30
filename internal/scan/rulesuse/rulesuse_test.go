// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package rulesuse

import (
	"testing"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

func site(rules ...string) *scan.Result {
	r := &scan.Result{Coverage: scan.Coverage{RulesTotal: 100}}
	for _, id := range rules {
		r.Technologies = append(r.Technologies, scan.Technology{Name: "T-" + id, Evidence: []scan.Evidence{
			{RuleID: id, Observation: "html", Source: "s", Health: "unknown"}, {RuleID: id, Observation: "html", Source: "s", Health: "unknown"}}})
	}
	return r
}

func TestReport(t *testing.T) {
	a := New()
	a.Add(site("r1", "r2"))
	a.Add(site("r1"))
	a.Add(site("r1", "r3"))
	a.Add(site())
	rep := a.Report(2, 1)
	if rep.Reached != 4 || rep.DistinctRules != 3 || rep.RulesTotal != 100 || rep.Health["unknown"] != 3 {
		t.Fatalf("%+v", rep)
	}
	if len(rep.Rules) != 2 || rep.Rules[0].RuleID != "r1" || rep.Rules[0].Sites != 3 || rep.Rules[0].Share != 0.75 {
		t.Errorf("a rule counts once per site: %+v", rep.Rules)
	}
	if got := a.Report(0, 2).Rules; len(got) != 1 {
		t.Errorf("min sites: %+v", got)
	}
}
