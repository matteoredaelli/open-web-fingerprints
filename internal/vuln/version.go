// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package vuln

import (
	"regexp"
	"strconv"
	"strings"
)

var plainVersion = regexp.MustCompile(`^[vV]?\d+(\.\d+)*$`)

// parseVersion reads a version made only of dot-separated numbers ("8.2.7", "v1.18.0").
// Anything else (letters, "-beta", a date with dashes) is not comparable: the scanner
// does not guess how "1.0.2k" orders against "1.0.2".
func parseVersion(s string) ([]int, bool) {
	s = strings.TrimSpace(s)
	if !plainVersion.MatchString(s) {
		return nil, false
	}
	s = strings.TrimLeft(s, "vV")
	var out []int
	for _, p := range strings.Split(s, ".") {
		if len(p) > 9 { // a build number or a date, not a version component
			return nil, false
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

// Comparable reports whether version can be ordered against other versions.
func Comparable(version string) bool {
	_, ok := parseVersion(version)
	return ok
}

// compare orders a detected version against a bound of a range. ok is false when the
// result is not certain: either side is not a plain version, or the detected version
// stops before the bound does and agrees with it so far ("8.2" against "8.2.5": the
// site may be on 8.2.0 or on 8.2.9, and a page that shows only "8.2" does not say which).
func compare(version, bound string) (cmp int, ok bool) {
	v, okv := parseVersion(version)
	b, okb := parseVersion(bound)
	if !okv || !okb {
		return 0, false
	}
	n := min(len(v), len(b))
	for i := 0; i < n; i++ {
		switch {
		case v[i] < b[i]:
			return -1, true
		case v[i] > b[i]:
			return 1, true
		}
	}
	// Equal over the shorter length: the longer one decides if it has a non-zero tail.
	for _, x := range v[n:] {
		if x != 0 {
			return 1, true
		}
	}
	for _, x := range b[n:] {
		if x != 0 {
			return 0, false // the version is cut short; cannot tell
		}
	}
	return 0, true
}
