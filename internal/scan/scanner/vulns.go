// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"github.com/matteoredaelli/open-web-fingerprints/internal/vuln"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// applyAdvisories looks up each detected version in the document and sets the advisories that
// name it as affected. A technology without a version is left alone (a name alone says nothing
// about a release), and so is one the file does not know or whose version is not a plain dotted
// number: no claim is made either way. It returns where the advisories come from.
func applyAdvisories(doc *vuln.Document, techs []scan.Technology, registrySHA string, warnings []scan.Warning) (*scan.AdvisoryRef, []scan.Warning) {
	for i := range techs {
		t := &techs[i]
		if t.Version == "" {
			continue
		}
		r := doc.Matches(vuln.ProductKeys(t.CPE), t.Version)
		if !r.Known || !r.Comparable {
			continue
		}
		a := &scan.Advisories{Listed: []scan.Advisory{}, Unclear: r.Unclear}
		for _, m := range r.Affected {
			x := scan.Advisory{
				ID: m.ID, Published: m.Published, FixedIn: m.FixedIn,
				Conditional: m.Conditional, KnownExploited: m.KnownExploited,
			}
			for _, s := range m.Severity {
				x.Severity = append(x.Severity, scan.Severity{
					Source: s.Source, Type: s.Type, Version: s.Version, Vector: s.Vector,
					BaseScore: s.BaseScore, Rating: s.Rating,
				})
			}
			a.Listed = append(a.Listed, x)
		}
		t.Advisories = a
	}
	if doc.Registry != nil && doc.Registry.ContentSHA256 != "" && doc.Registry.ContentSHA256 != registrySHA {
		warnings = append(warnings, scan.Warning{
			Code:    "vulns_other_registry",
			Message: "the vulnerabilities file was built from another registry export than the one scanned with; products added since may be missing from it",
			Ref:     doc.Registry.ContentSHA256,
		})
	}
	ref := &scan.AdvisoryRef{Notice: doc.Notice}
	for _, s := range doc.Sources {
		ref.Sources = append(ref.Sources, scan.AdvisorySource{
			Source: s.Slug, URL: s.URL, Revision: s.Revision, Date: s.Date,
			License: s.License, Redistributable: s.Redistributable,
		})
	}
	return ref, warnings
}
