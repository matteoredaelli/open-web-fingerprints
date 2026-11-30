// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package formats

import (
	"fmt"
	"strings"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// Filter keeps the technologies that satisfy all of its conditions. The zero value keeps all.
type Filter struct {
	// Tech keeps technologies whose name or slug equals one of these (case ignored).
	Tech []string
	// Category keeps technologies in one of these categories (case ignored).
	Category []string
	// HasVersion keeps technologies with a detected version.
	HasVersion bool
	// MinConfidence keeps technologies with at least this confidence.
	MinConfidence float64
	// MinHealth keeps technologies with at least one matching rule at least this healthy
	// (broken, degraded, unknown, ok); empty keeps all.
	MinHealth string
	// Lifecycle keeps technologies whose release line has this status (supported,
	// security_only, eol).
	Lifecycle string
	// WithAdvisories keeps technologies with at least one listed advisory.
	WithAdvisories bool
	// KEV keeps technologies with at least one listed advisory that CISA KEV lists.
	KEV bool
	// MinCVSS keeps technologies with a listed advisory that has a feed base score of at least
	// this value (0: off). Any assessment counts, whichever CVSS version or source gave it.
	MinCVSS float64
}

// Check reports an invalid value.
func (f Filter) Check() error {
	switch f.MinHealth {
	case "", "broken", "degraded", "unknown", "ok":
	default:
		return fmt.Errorf("--min-health must be broken, degraded, unknown or ok")
	}
	switch f.Lifecycle {
	case "", "supported", "security_only", "eol":
	default:
		return fmt.Errorf("--lifecycle-status must be supported, security_only or eol")
	}
	if f.MinConfidence < 0 || f.MinConfidence > 1 {
		return fmt.Errorf("--min-confidence must be between 0 and 1")
	}
	if f.MinCVSS < 0 || f.MinCVSS > 10 {
		return fmt.Errorf("--min-cvss must be between 0 and 10")
	}
	return nil
}

// Active reports whether the filter keeps less than everything.
func (f Filter) Active() bool {
	return len(f.Tech) > 0 || len(f.Category) > 0 || f.HasVersion || f.MinConfidence > 0 ||
		f.MinHealth != "" || f.Lifecycle != "" || f.WithAdvisories || f.KEV || f.MinCVSS > 0
}

var healthRank = map[string]int{"broken": 0, "degraded": 1, "unknown": 2, "ok": 3}

// Technology reports whether t satisfies every condition.
func (f Filter) Technology(t scan.Technology) bool {
	if len(f.Tech) > 0 && !anyFold(f.Tech, t.Name, t.Slug) {
		return false
	}
	if len(f.Category) > 0 && !anyFold(f.Category, t.Categories...) {
		return false
	}
	if f.HasVersion && t.Version == "" {
		return false
	}
	if t.Confidence < f.MinConfidence {
		return false
	}
	if f.MinHealth != "" {
		ok := false
		for _, e := range t.Evidence {
			if r, known := healthRank[e.Health]; known && r >= healthRank[f.MinHealth] {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if f.Lifecycle != "" && (t.Lifecycle == nil || t.Lifecycle.Status != f.Lifecycle) {
		return false
	}
	if f.WithAdvisories && (t.Advisories == nil || len(t.Advisories.Listed) == 0) {
		return false
	}
	if f.KEV && (t.Advisories == nil || kevCount(t.Advisories) == 0) {
		return false
	}
	if f.MinCVSS > 0 {
		m, ok := maxCVSS(t.Advisories)
		if !ok || m < f.MinCVSS {
			return false
		}
	}
	return true
}

// Site reports whether a result has at least one technology that satisfies the filter. An
// inactive filter keeps every site.
func (f Filter) Site(res *scan.Result) bool {
	if !f.Active() {
		return true
	}
	for _, t := range res.Technologies {
		if f.Technology(t) {
			return true
		}
	}
	return false
}

func anyFold(want []string, have ...string) bool {
	for _, w := range want {
		for _, h := range have {
			if strings.EqualFold(strings.TrimSpace(w), h) {
				return true
			}
		}
	}
	return false
}
