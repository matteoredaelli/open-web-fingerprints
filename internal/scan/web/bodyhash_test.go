// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"strings"
	"testing"
)

func TestBodyHash(t *testing.T) {
	if BodyHash(nil) != nil {
		t.Error("an empty body has no hash")
	}
	page := func(extra string) []byte {
		return []byte("<html><head><title>Shop</title></head><body>" + strings.Repeat("<p>welcome to our online shop with many products and fast delivery</p>", 40) + extra + "</body></html>")
	}
	other := []byte("<html><body>" + strings.Repeat("<div class=x>completely different content about trains timetables and tickets in Italy</div>", 40) + "</body></html>")
	a, b, c := BodyHash(page("")), BodyHash(page("<p>sale today</p>")), BodyHash(other)
	if len(a.SHA256) != 64 || len(a.SimHash) != 16 {
		t.Fatalf("%+v", a)
	}
	if a.SHA256 == b.SHA256 || a.SHA256 != BodyHash(page("")).SHA256 {
		t.Error("sha256 identifies the exact bytes")
	}
	near, ok1 := SimHashDistance(a.SimHash, b.SimHash)
	far, ok2 := SimHashDistance(a.SimHash, c.SimHash)
	if !ok1 || !ok2 || near >= far || near > 8 {
		t.Errorf("near %d far %d", near, far)
	}
	if _, ok := SimHashDistance("zz", a.SimHash); ok {
		t.Error("not a simhash")
	}
}
