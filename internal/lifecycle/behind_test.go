// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package lifecycle

import "testing"

func TestBehind(t *testing.T) {
	for _, c := range []struct {
		v, l       string
		behind, ok bool
	}{
		{"8.2.1", "8.2.36", true, true},
		{"8.2.36", "8.2.36", false, true},
		{"8.2.40", "8.2.36", false, true},
		{"1.19.0", "1.19.10", true, true},
		{"8.2", "8.2.36", false, false},
		{"v3.7.1", "3.7.1", false, true},
		{"2.4.57-ubuntu", "2.4.62", true, true},
		{"", "1.2", false, false},
		{"x", "1.2", false, false},
		{"20240101", "1.2.3", false, false},
	} {
		b, ok := Behind(c.v, c.l)
		if b != c.behind || ok != c.ok {
			t.Errorf("Behind(%q,%q) = %v,%v want %v,%v", c.v, c.l, b, ok, c.behind, c.ok)
		}
	}
}
