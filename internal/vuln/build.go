// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package vuln

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/domain"
)

// WantedProducts returns the "vendor:product" keys of the CPE names of the technologies.
func WantedProducts(techs []domain.Technology) map[string]bool {
	w := map[string]bool{}
	for _, t := range techs {
		for _, k := range ProductKeys(t.CPE) {
			w[k] = true
		}
	}
	return w
}

// ReadKEV reads the CISA catalog (JSON) and returns the set of CVE IDs and its release date.
func ReadKEV(b []byte) (ids map[string]bool, date string, err error) {
	var k struct {
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, "", fmt.Errorf("kev: %w", err)
	}
	if len(k.Vulnerabilities) == 0 {
		return nil, "", fmt.Errorf("kev: no vulnerabilities in the file")
	}
	ids = make(map[string]bool, len(k.Vulnerabilities))
	for _, v := range k.Vulnerabilities {
		ids[strings.ToUpper(v.CVEID)] = true
	}
	return ids, day(k.DateReleased), nil
}

// KEVInput is the catalog read by ReadKEV, with a hash of the file.
type KEVInput struct {
	IDs    map[string]bool
	Date   string
	SHA256 string
}

// Build makes the document. kev may be nil. registrySHA is the content hash of the registry
// export the products were taken from.
func Build(ds *Dataset, kev *KEVInput, registrySHA, redistributable string, now time.Time) Document {
	t := now.UTC().Truncate(time.Second)
	d := Document{
		SchemaVersion: SchemaVersion, GeneratedAt: &t, Notice: Notice,
		Sources: []DocSource{{
			Slug: NVDSlug, Name: NVDName, URL: NVDURL, License: LicenseTBD,
			Revision: ds.SHA256, Redistributable: redistributable,
		}},
	}
	if kev != nil {
		d.Sources = append(d.Sources, DocSource{
			Slug: KEVSlug, Name: KEVName, URL: KEVURL, License: LicenseTBD,
			Revision: kev.SHA256, Date: kev.Date, Redistributable: redistributable,
		})
	}
	keys := make([]string, 0, len(ds.Products))
	for k := range ds.Products {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	d.Products = []DocProduct{}
	for _, k := range keys {
		as := append([]Advisory(nil), ds.Products[k]...)
		if kev != nil {
			for i := range as {
				as[i].KnownExploited = kev.IDs[strings.ToUpper(as[i].ID)]
			}
		}
		d.Products = append(d.Products, DocProduct{Product: k, Advisories: as})
	}
	if registrySHA != "" {
		d.Registry = &DocRegistry{ContentSHA256: registrySHA}
	}
	d.index()
	return d
}
