// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package asn maps an IP address to the network that announces it (autonomous system number,
// organization, country) from a database file the user provides. The project ships no database.
//
// The format read is the tab-separated one of iptoasn.com ("ip2asn-combined.tsv", optionally
// gzip), a public-domain dedication (PDDL) at the time of writing; each line is
//
//	range_start  range_end  AS_number  country_code  AS_description
//
// Ranges with AS number 0 are unallocated space and are skipped. The file is read whole; lookups
// are a binary search. Nothing is fetched.
package asn

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
)

// maxLine bounds one line of the file.
const maxLine = 1 << 16

type rng struct {
	lo, hi  [16]byte
	asn     int
	country string
	org     string
}

// DB is a loaded database.
type DB struct {
	v4, v6 []rng // sorted by lo, non-overlapping
	// Source is the file name, for the notes of a result.
	Source string
}

// Entry is the answer for one address.
type Entry struct {
	ASN     int
	Org     string
	Country string
}

// Len returns the number of ranges.
func (d *DB) Len() int { return len(d.v4) + len(d.v6) }

// Load reads a database file (gzip is detected by its name or magic).
func Load(path string) (*DB, error) {
	f, err := os.Open(path) //nolint:gosec // user-supplied path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	br := bufio.NewReader(f)
	var r io.Reader = br
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("asn: %s: %w", path, err)
		}
		defer func() { _ = zr.Close() }()
		r = zr
	}
	d, err := Parse(r)
	if err != nil {
		return nil, fmt.Errorf("asn: %s: %w", path, err)
	}
	d.Source = path
	return d, nil
}

// Parse reads the text format. A malformed line is an error: a half-read database would give
// wrong answers without saying so.
func Parse(r io.Reader) (*DB, error) {
	d := &DB{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), maxLine)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.SplitN(line, "\t", 5)
		if len(f) < 4 {
			return nil, fmt.Errorf("line %d: expected tab-separated fields", n)
		}
		lo, err1 := netip.ParseAddr(f[0])
		hi, err2 := netip.ParseAddr(f[1])
		num, err3 := strconv.Atoi(f[2])
		if err1 != nil || err2 != nil || err3 != nil || lo.Is4() != hi.Is4() || hi.Less(lo) {
			return nil, fmt.Errorf("line %d: not a range with an AS number", n)
		}
		if num == 0 {
			continue
		}
		e := rng{lo: lo.As16(), hi: hi.As16(), asn: num, country: strings.TrimSpace(f[3])}
		if e.country == "None" {
			e.country = ""
		}
		if len(f) == 5 {
			e.org = strings.TrimSpace(f[4])
		}
		if lo.Is4() {
			d.v4 = append(d.v4, e)
		} else {
			d.v6 = append(d.v6, e)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if d.Len() == 0 {
		return nil, fmt.Errorf("no range found")
	}
	for _, l := range [][]rng{d.v4, d.v6} {
		sort.Slice(l, func(i, j int) bool { return string(l[i].lo[:]) < string(l[j].lo[:]) })
	}
	return d, nil
}

// Lookup returns the entry whose range holds the address.
func (d *DB) Lookup(ip netip.Addr) (Entry, bool) {
	ip = ip.Unmap()
	l := d.v6
	if ip.Is4() {
		l = d.v4
	}
	a := ip.As16()
	i := sort.Search(len(l), func(i int) bool { return string(l[i].lo[:]) > string(a[:]) })
	if i == 0 {
		return Entry{}, false
	}
	e := l[i-1]
	if string(a[:]) > string(e.hi[:]) {
		return Entry{}, false
	}
	return Entry{ASN: e.asn, Org: e.org, Country: e.country}, true
}
