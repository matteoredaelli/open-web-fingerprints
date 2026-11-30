// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package lifecycle

import (
	"strconv"
	"strings"
)

// Behind reports whether version is older than latest, comparing the dot-separated numbers they
// start with (8.2.1 < 8.2.36). ok is false when either has no leading number or the two do not
// have the same number of leading components to compare at least as far as the shorter one has:
// a prefix that is equal and a shorter version ("8.2" against "8.2.36") is not judged, since the
// site may simply not show its patch level. Letters and suffixes after the numbers are ignored.
func Behind(version, latest string) (behind, ok bool) {
	v, l := numbers(version), numbers(latest)
	if len(v) == 0 || len(l) == 0 {
		return false, false
	}
	n := min(len(v), len(l))
	for i := 0; i < n; i++ {
		switch {
		case v[i] < l[i]:
			return true, true
		case v[i] > l[i]:
			return false, true
		}
	}
	if len(v) < len(l) {
		return false, false // equal so far, the patch level is not shown
	}
	return false, true
}

func numbers(s string) []int {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	var out []int
	for _, p := range strings.Split(s, ".") {
		end := 0
		for end < len(p) && p[end] >= '0' && p[end] <= '9' {
			end++
		}
		if end == 0 || end > 6 {
			break
		}
		n, _ := strconv.Atoi(p[:end])
		out = append(out, n)
		if end < len(p) {
			break
		}
	}
	return out
}
