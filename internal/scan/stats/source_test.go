// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package stats

import (
	"bytes"
	"compress/gzip"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/bot"
)

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write([]byte(s))
	_ = zw.Close()
	return b.Bytes()
}

func TestFromBotCountsEveryState(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	st, err := bot.Open(ctx, filepath.Join(t.TempDir(), "bot.db"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, err := st.Add(ctx, []bot.Seed{{Host: "a.com"}, {Host: "b.com"}, {Host: "c.com"}, {Host: "d.com"}}); err != nil {
		t.Fatal(err)
	}
	_ = st.Block(ctx, "c.com", "adult", "lists")
	// a.com done, b.com failed on dns; d.com stays pending.
	if j, _ := st.Claim(ctx, "w1", time.Minute); j.Domain != "a.com" {
		t.Fatalf("claimed %q", j.Domain)
	}
	if err := st.Complete(ctx, "a.com", "w1", bot.Result{Status: 200, JSON: gz(t, `{}`), Hash: "h"}); err != nil {
		t.Fatal(err)
	}
	if j, _ := st.Claim(ctx, "w2", time.Minute); j.Domain != "b.com" {
		t.Fatalf("claimed %q", j.Domain)
	}
	if err := st.Fail(ctx, "b.com", "w2", "dns", 0, time.Hour, bot.FailPolicy{}); err != nil {
		t.Fatal(err)
	}

	tot, err := FromBot(st).Totals(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := Totals{Listed: 4, Scanned: 1, Failed: 1, Pending: 1}
	if tot.Listed != want.Listed || tot.Scanned != want.Scanned || tot.Failed != want.Failed || tot.Pending != want.Pending {
		t.Fatalf("totals %+v, want %+v (blocked is in Listed only)", tot, want)
	}
	if tot.ByError["dns"] != 1 {
		t.Fatalf("errors %v", tot.ByError)
	}

	out, err := ComputeFrom(ctx, FromBot(st), Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if out.Sites.Listed != 4 || out.Sites.Scanned != 1 || out.Sites.Reached != 1 || out.Sites.Failed != 1 {
		t.Fatalf("sites %+v", out.Sites)
	}
}
