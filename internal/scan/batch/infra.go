// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package batch

import "strings"

// infraDomains are domains of infrastructure (CDNs, DNS servers, update and
// software-distribution hosts) that rank in the lists but have no site to read.
// A domain matches when it equals one of them or is a subdomain of one. The list
// is written here, not copied from a third-party list: keep it short and factual.
var infraDomains = []string{
	"akamai.net",
	"akamaiedge.net",
	"akamaized.net",
	"akadns.net",
	"edgekey.net",
	"edgesuite.net",
	"aaplimg.com",
	"apple-dns.net",
	"cloudfront.net",
	"gtld-servers.net",
	"gwfb.net",
	"gvt1.com",
	"gvt2.com",
	"pv-cdn.net",
	"tiktokcdn.com",
	"trafficmanager.net",
	"windowsupdate.com",
	"azureedge.net",
	"fastly.net",
}

// IsInfrastructure reports whether domain is one of infraDomains or a subdomain of one.
func IsInfrastructure(domain string) bool {
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	for _, s := range infraDomains {
		if d == s || strings.HasSuffix(d, "."+s) {
			return true
		}
	}
	return false
}

// SplitInfrastructure separates the sites on infrastructure domains from the others,
// keeping their order. It is pure: nothing is stored or scanned here.
func SplitInfrastructure(sites []Site) (kept, dropped []Site) {
	for _, s := range sites {
		if IsInfrastructure(s.Domain) {
			dropped = append(dropped, s)
			continue
		}
		kept = append(kept, s)
	}
	return kept, dropped
}
