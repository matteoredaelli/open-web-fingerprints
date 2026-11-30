// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/lifecycle"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// applyLifecycle sets the support status on each technology whose detected version falls in
// a release line of the document, judged at the time of the scan, and returns where the dates
// come from. A technology without a version is left alone: a name alone says nothing about the
// line. When the technology was shown as one with others of the same name (SameName), the
// document may know it under any of their IDs. A document built for another registry export
// is used all the same (the IDs of technologies are stable) but the result says so.
func applyLifecycle(doc *lifecycle.Document, techs []scan.Technology, registrySHA string, at time.Time, warnings []scan.Warning) (*scan.LifecycleRef, []scan.Warning) {
	for i := range techs {
		t := &techs[i]
		if t.Version == "" {
			continue
		}
		for _, id := range append([]string{t.ID}, t.SameName...) {
			if a, ok := doc.Assess(id, t.Version, at); ok {
				t.Lifecycle = &scan.Lifecycle{
					Product: a.Product, Cycle: a.Cycle, Status: a.Status, EOL: a.EOL, EOAS: a.EOAS, Latest: a.Latest,
				}
				if b, ok := lifecycle.Behind(t.Version, a.Latest); ok {
					t.Lifecycle.BehindLatest = &b
				}
				break
			}
		}
	}
	if doc.Registry != nil && doc.Registry.ContentSHA256 != "" && doc.Registry.ContentSHA256 != registrySHA {
		warnings = append(warnings, scan.Warning{
			Code:    "lifecycle_other_registry",
			Message: "the lifecycle file was linked to another registry export than the one scanned with; technologies added or merged since may be missing from it",
			Ref:     doc.Registry.ContentSHA256,
		})
	}
	return &scan.LifecycleRef{
		Source: doc.Source.Slug, URL: doc.Source.URL, Revision: doc.Source.Revision, License: doc.Source.License,
		Redistributable: doc.Source.Redistributable, Notice: doc.Notice,
	}, warnings
}
