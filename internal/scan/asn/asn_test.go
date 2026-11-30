// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package asn

import (
	"net/netip"
	"strings"
	"testing"
)

const sample = "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n" +
	"1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n" +
	"8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n" +
	"2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\t64500\tIT\tEXAMPLE-NET\n"

func TestLookup(t *testing.T) {
	d, err := Parse(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if d.Len() != 3 {
		t.Errorf("len %d (AS 0 must be skipped)", d.Len())
	}
	for ip, want := range map[string]int{"1.0.0.7": 13335, "8.8.8.8": 15169, "2001:db8::1": 64500, "::ffff:8.8.8.8": 15169} {
		e, ok := d.Lookup(netip.MustParseAddr(ip))
		if !ok || e.ASN != want {
			t.Errorf("%s: %+v %v", ip, e, ok)
		}
	}
	for _, ip := range []string{"1.0.2.1", "9.9.9.9", "0.0.0.1", "2001:db9::1"} {
		if _, ok := d.Lookup(netip.MustParseAddr(ip)); ok {
			t.Errorf("%s should not be found", ip)
		}
	}
	if e, _ := d.Lookup(netip.MustParseAddr("8.8.8.8")); e.Org != "GOOGLE" || e.Country != "US" {
		t.Errorf("%+v", e)
	}
}

func TestParseRefusesBadData(t *testing.T) {
	for _, in := range []string{"", "not a line\n", "1.0.0.0\t1.0.0.5\tx\tUS\n", "1.0.0.9\t1.0.0.5\t1\tUS\n"} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%q: want an error", in)
		}
	}
}
