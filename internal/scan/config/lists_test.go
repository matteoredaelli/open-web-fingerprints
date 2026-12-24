// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func goodList(name string) FilterList {
	return FilterList{Name: name, URL: "https://example.org/hosts.txt", Category: "adult", Format: "hosts", Enabled: true}
}

func TestAddAndRemoveFilterList(t *testing.T) {
	c := Default()
	n, err := c.AddFilterList(goodList("mine"), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Bot.Filter.Lists) != len(c.Bot.Filter.Lists)+1 {
		t.Fatalf("not added: %d lists", len(n.Bot.Filter.Lists))
	}
	if len(c.Bot.Filter.Lists) == len(n.Bot.Filter.Lists) {
		t.Fatal("the input config was changed")
	}
	if _, err := n.AddFilterList(goodList("mine"), false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("duplicate name accepted: %v", err)
	}
	r := goodList("mine")
	r.Category = "gambling"
	rep, err := n.AddFilterList(r, true)
	if err != nil {
		t.Fatalf("replace refused: %v", err)
	}
	for _, l := range rep.Bot.Filter.Lists {
		if l.Name == "mine" && l.Category != "gambling" {
			t.Fatalf("not replaced: %+v", l)
		}
	}
	gone, err := rep.RemoveFilterList("mine")
	if err != nil || len(gone.Bot.Filter.Lists) != len(c.Bot.Filter.Lists) {
		t.Fatalf("remove: %d lists, %v", len(gone.Bot.Filter.Lists), err)
	}
	if _, err := gone.RemoveFilterList("mine"); err == nil {
		t.Fatal("removing a missing list succeeded")
	}
}

func TestFilterListIsValidated(t *testing.T) {
	c := Default()
	for name, l := range map[string]FilterList{
		"http url":   {Name: "a", URL: "http://example.org/x", Category: "adult", Format: "hosts"},
		"bad name":   {Name: "Bad Name", URL: "https://example.org/x", Category: "adult", Format: "hosts"},
		"bad format": {Name: "b", URL: "https://example.org/x", Category: "adult", Format: "yaml"},
	} {
		if _, err := c.AddFilterList(l, false); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSaveFileKeepsBackupAndRoundTrips(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "owfscan.toml")
	orig := "# my own note: keep the crawl slow\n[fetch]\ntimeout = \"12s\"\n"
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	base, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	next, err := base.AddFilterList(goodList("mine"), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveFile(path, next); err != nil {
		t.Fatal(err)
	}
	bak, err := os.ReadFile(path + ".bak")
	if err != nil || string(bak) != orig {
		t.Fatalf("backup %q %v", bak, err)
	}
	back, err := Load(path)
	if err != nil {
		t.Fatalf("written file does not parse: %v", err)
	}
	if len(back.Bot.Filter.Lists) != len(next.Bot.Filter.Lists) || back.Fetch.Timeout.D().String() != "12s" {
		t.Fatalf("round trip lost data: %+v", back.Fetch)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".owfscan-") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
}

func TestSaveFileCreatesMissingFileWithoutBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "owfscan.toml")
	next, _ := Default().AddFilterList(goodList("mine"), false)
	if err := SaveFile(path, next); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("a backup was made of a file that did not exist: %v", err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}
