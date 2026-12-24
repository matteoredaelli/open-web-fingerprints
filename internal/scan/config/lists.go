// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
)

// AddFilterList returns c with l added to the block lists of [bot.filter]. A name already used
// is refused unless replace is set, which then replaces that entry. The result is validated, so
// an https-only URL, a known category and a known format are checked here too.
func (c Config) AddFilterList(l FilterList, replace bool) (Config, error) {
	out := c
	out.Bot.Filter.Lists = append([]FilterList(nil), c.Bot.Filter.Lists...)
	found := -1
	for i, x := range out.Bot.Filter.Lists {
		if x.Name == l.Name {
			found = i
		}
	}
	switch {
	case found >= 0 && !replace:
		return c, fmt.Errorf("a list named %q is already configured (use --force to replace it)", l.Name)
	case found >= 0:
		out.Bot.Filter.Lists[found] = l
	default:
		out.Bot.Filter.Lists = append(out.Bot.Filter.Lists, l)
	}
	if err := out.Validate(); err != nil {
		return c, err
	}
	return out, nil
}

// RemoveFilterList returns c without the block list called name.
func (c Config) RemoveFilterList(name string) (Config, error) {
	out := c
	out.Bot.Filter.Lists = nil
	found := false
	for _, x := range c.Bot.Filter.Lists {
		if x.Name == name {
			found = true
			continue
		}
		out.Bot.Filter.Lists = append(out.Bot.Filter.Lists, x)
	}
	if !found {
		return c, fmt.Errorf("no list named %q is configured", name)
	}
	return out, nil
}

// SaveFile writes c to path. A file that exists is first copied to path+".bak" (the copy keeps
// what the user wrote, comments included). The new content goes to a temporary file in the same
// directory and then replaces path, so a failure leaves the old file in place.
func SaveFile(path string, c Config) error {
	var buf bytes.Buffer
	if err := Write(&buf, c); err != nil {
		return err
	}
	if old, err := os.ReadFile(path); err == nil { //nolint:gosec // the user names the file
		if err := os.WriteFile(path+".bak", old, 0o600); err != nil { //nolint:gosec // the user names the config file; the backup sits next to it
			return fmt.Errorf("backup %s.bak: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".owfscan-*.toml")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
