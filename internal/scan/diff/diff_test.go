// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package diff

import (
	"testing"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

func res(at time.Time, techs ...scan.Technology) *scan.Result {
	return &scan.Result{ScannedAt: at, Target: scan.Target{URL: "https://x.example/", RegistrableDomain: "x.example"},
		Technologies: techs, Registry: scan.RegistryRef{ContentSHA256: "sha256:a"},
		Pages: []scan.Page{{Status: 200, FinalURL: "https://x.example/", Facts: &scan.PageFacts{Title: "Old"}}}}
}

func tc(id, name, v string) scan.Technology { return scan.Technology{ID: id, Name: name, Version: v} }

func find(d *Diff, section, name string) *Change {
	for _, s := range d.Sections {
		if s.Title != section {
			continue
		}
		for i := range s.Changes {
			if s.Changes[i].Name == name {
				return &s.Changes[i]
			}
		}
	}
	return nil
}

func TestCompare(t *testing.T) {
	a := res(time.Now(), tc("t1", "PHP", "8.1.0"), tc("t2", "Nginx", "1.2"), tc("t3", "jQuery", "3.5.1"))
	b := res(time.Now(), tc("t1", "PHP", "8.2.1"), tc("t3", "jQuery", "3.5.1"), tc("t4", "Hugo", ""))
	a.Identifiers = []scan.Identifier{{Kind: "hotjar", Value: "111"}}
	b.Identifiers = []scan.Identifier{{Kind: "hotjar", Value: "222"}}
	b.Pages[0].Facts.Title = "New"
	b.Host = &scan.Host{IPs: []string{"1.2.3.4"}}
	d := Compare(a, b)
	if c := find(d, "Technologies", "PHP"); c == nil || c.Kind != Changed || c.Before != "8.1.0" || c.After != "8.2.1" {
		t.Errorf("PHP: %+v", c)
	}
	if c := find(d, "Technologies", "Nginx"); c == nil || c.Kind != Removed {
		t.Errorf("Nginx: %+v", c)
	}
	if c := find(d, "Technologies", "Hugo"); c == nil || c.Kind != Added {
		t.Errorf("Hugo: %+v", c)
	}
	if find(d, "Technologies", "jQuery") != nil {
		t.Error("an unchanged technology is not a change")
	}
	if find(d, "Identifiers", "hotjar 111").Kind != Removed || find(d, "Identifiers", "hotjar 222").Kind != Added {
		t.Error("identifiers")
	}
	if c := find(d, "Page", "title"); c == nil || c.Before != "Old" || c.After != "New" {
		t.Errorf("title: %+v", c)
	}
	if c := find(d, "Host", "addresses"); c == nil || c.Kind != Added {
		t.Errorf("addresses: %+v", c)
	}
	if d.Total != 7 || len(d.Notes) != 0 {
		t.Errorf("total %d notes %v", d.Total, d.Notes)
	}
}

func TestSameResultHasNoChanges(t *testing.T) {
	a := res(time.Now(), tc("t1", "PHP", "8.1.0"))
	if d := Compare(a, a); d.Total != 0 || len(d.Sections) != 0 {
		t.Errorf("%+v", d)
	}
}

func TestNotesOnOtherRegistryAndDomain(t *testing.T) {
	a, b := res(time.Now()), res(time.Now())
	b.Registry.ContentSHA256 = "sha256:b"
	b.Target.RegistrableDomain = "y.example"
	if d := Compare(a, b); len(d.Notes) != 2 {
		t.Errorf("%v", d.Notes)
	}
}

func TestSupportStatusChange(t *testing.T) {
	a, b := tc("t1", "PHP", "8.1.0"), tc("t1", "PHP", "8.1.0")
	a.Lifecycle = &scan.Lifecycle{Status: "supported"}
	b.Lifecycle = &scan.Lifecycle{Status: "eol"}
	d := Compare(res(time.Now(), a), res(time.Now(), b))
	if c := find(d, "Technologies", "PHP (support status)"); c == nil || c.After != "eol" {
		t.Errorf("%+v", d.Sections)
	}
}
