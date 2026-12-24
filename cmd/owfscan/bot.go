// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/bot"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/config"
)

func newBotCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "bot",
		Short: "The crawler: a frontier of domains kept in SQLite, with a block-list filter",
		Long: "bot is the crawler (work in progress: see TODO.md): `seed` fills the frontier, `run` scans it,\n" +
			"`status` shows it, `rediscover` adds the domains a run left out, `exclude` leaves a domain out,\n" +
			"`filter` manages the block lists.\n" +
			"It reads home pages only (depth 0 or 1), makes only\n" +
			"GETs and honours robots.txt; none of that is a setting.",
	}
	c.AddCommand(newBotRunCmd(), newBotStatusCmd(), newBotSeedCmd(), newBotExcludeCmd(), newBotFilterCmd(), newBotRequeueCmd(), newBotUnblockCmd(), newBotRediscoverCmd())
	return c
}

func newBotFilterCmd() *cobra.Command {
	var dir string
	c := &cobra.Command{
		Use:   "filter",
		Short: "Download, list and check the block lists",
		Long: "Block lists are chosen by you in the configuration ([[bot.filter.list]]); none is shipped,\n" +
			"because their licences differ: check each one. A list is a hint about names: it has false\n" +
			"positives and negatives and is no guarantee about the content of a site.",
	}
	c.PersistentFlags().StringVar(&dir, "dir", "", "directory of the downloaded lists (default: bot.filter.dir)")
	filterDir := func() string {
		if dir != "" {
			return dir
		}
		return cfg.Bot.Filter.Dir
	}

	refresh := &cobra.Command{
		Use:   "refresh",
		Short: "Download the enabled lists (needs the network); fails when no list is enabled",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := bot.Refresh(cmd.Context(), filterDir(), cfg.Bot.Filter.EnabledLists(), nil, nil)
			if err != nil {
				return err
			}
			failed := 0
			for _, r := range res {
				if r.Err != nil {
					failed++
					fmt.Fprintf(cmd.ErrOrStderr(), "%s: FAILED: %v\n", r.Name, r.Err)
					continue
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s: %d blocked, %d exceptions, %d bytes%s\n", r.Name,
					r.Note.Blocked, r.Note.Allowed, r.Note.Bytes, skippedText(r.Note.Skipped))
			}
			if failed > 0 {
				return fmt.Errorf("%d of %d lists failed (a failed list keeps its previous copy)", failed, len(res))
			}
			return nil
		},
	}

	list := &cobra.Command{
		Use:   "list",
		Short: "Show the configured lists and their downloaded copies",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tCATEGORY\tFORMAT\tENABLED\tBLOCKED\tFETCHED\tBLOCKS")
			for _, l := range cfg.Bot.Filter.Lists {
				one := cfg.Bot.Filter
				one.Lists = nil
				one.Lists = append(one.Lists, l)
				one.Lists[0].Enabled = true
				_, loaded, err := bot.Load(filterDir(), one)
				blocked, fetched := "-", "no copy"
				if err == nil && len(loaded) == 1 {
					blocked, fetched = fmt.Sprint(loaded[0].Note.Blocked), loaded[0].Note.FetchedAt.Format("2006-01-02")
				}
				acts := "no"
				for _, c := range cfg.Bot.Filter.ExcludeCategories {
					if c == l.Category {
						acts = "yes"
					}
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%v\t%s\t%s\t%s\n", l.Name, l.Category, l.Format, l.Enabled, blocked, fetched, acts)
			}
			return tw.Flush()
		},
	}

	check := &cobra.Command{
		Use:   "check DOMAIN...",
		Short: "Say whether domains are blocked, and by which list",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			flt, loaded, err := bot.Load(filterDir(), cfg.Bot.Filter)
			if err != nil {
				return err
			}
			if len(loaded) == 0 {
				return fmt.Errorf("no filter list is enabled (see [[bot.filter.list]] in the configuration)")
			}
			for _, d := range args {
				v := flt.Check(d)
				if v.Blocked {
					fmt.Fprintf(cmd.OutOrStdout(), "blocked  %s  list=%s category=%s entry=%s\n", d, v.List, v.Category, v.Entry)
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "allowed  %s\n", d)
				}
			}
			return nil
		},
	}
	c.AddCommand(refresh, list, check, newBotFilterAddCmd(), newBotFilterRemoveCmd())
	return c
}

func skippedText(m map[string]int) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s %d", k, m[k])
	}
	return "; skipped: " + strings.Join(parts, ", ")
}

// configFileForEdit is the file `filter add|remove` change: the one loaded at start, else the
// default location. A missing file is created from the defaults.
func configFileForEdit() (path string, base config.Config, err error) {
	path = cfgPath
	if path == "" {
		if path, err = config.DefaultPath(); err != nil {
			return "", config.Config{}, err
		}
	}
	if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
		return path, config.Default(), nil
	}
	base, err = config.Load(path)
	return path, base, err
}

func newBotFilterAddCmd() *cobra.Command {
	var url, category, format string
	var disabled, force bool
	c := &cobra.Command{
		Use:   "add NAME --url URL --category CAT --format FMT",
		Short: "Add a block list to the configuration (it is not downloaded: run `bot filter refresh`)",
		Long: "Writes a [[bot.filter.list]] entry. The file is rewritten with the comments owfscan writes;\n" +
			"comments you wrote by hand are kept only in the backup NAME.bak next to it. Refused for a\n" +
			"name already in use, unless --force replaces that entry.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, base, err := configFileForEdit()
			if err != nil {
				return err
			}
			l := config.FilterList{Name: args[0], URL: url, Category: category, Format: format, Enabled: !disabled}
			next, err := base.AddFilterList(l, force)
			if err != nil {
				return err
			}
			if err := config.SaveFile(path, next); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "added %s to %s (previous file kept as %s.bak)\n", l.Name, path, path)
			fmt.Fprintln(cmd.OutOrStdout(), "next: owfscan bot filter refresh   (downloads the enabled lists)")
			return nil
		},
	}
	c.Flags().StringVar(&url, "url", "", "https address of the list (required)")
	c.Flags().StringVar(&category, "category", "", "adult gambling malware phishing ads tracking other (required)")
	c.Flags().StringVar(&format, "format", "", "hosts | domains | adblock (required)")
	c.Flags().BoolVar(&disabled, "disabled", false, "add it switched off")
	c.Flags().BoolVar(&force, "force", false, "replace an existing list of the same name")
	_ = c.MarkFlagRequired("url")
	_ = c.MarkFlagRequired("category")
	_ = c.MarkFlagRequired("format")
	return c
}

func newBotFilterRemoveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "remove NAME",
		Short: "Remove a block list from the configuration (its downloaded copy is kept)",
		Long: "Removes the [[bot.filter.list]] entry. The downloaded files (NAME.list and NAME.json in\n" +
			"bot.filter.dir) are not deleted; remove them by hand if you want. The previous file is kept\n" +
			"as NAME.bak next to it.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, base, err := configFileForEdit()
			if err != nil {
				return err
			}
			next, err := base.RemoveFilterList(args[0])
			if err != nil {
				return err
			}
			if err := config.SaveFile(path, next); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "removed %s from %s (previous file kept as %s.bak)\n", args[0], path, path)
			return nil
		},
	}
}
