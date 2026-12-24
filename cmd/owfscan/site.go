// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/matteoredaelli/open-web-fingerprints/internal/lifecycle"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/batch"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/sitegen"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/stats"
)

func newSiteCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "site",
		Short: "Build a static web site from the results of a crawl or a batch",
	}
	c.AddCommand(newSiteBuildCmd())
	return c
}

func newSiteBuildCmd() *cobra.Command {
	var db, botDB, out, title, exclude, lifecycleFile string
	var withSites bool
	var minSites, pageSize int
	c := &cobra.Command{
		Use:   "build",
		Short: "Write the site: overview, statistics, technologies, categories, sites by letter and by TLD",
		Long: "build reads the results of a crawl (--bot bot.db) or of a batch (--db batch.db) and writes a\n" +
			"static site into --out: plain HTML files, no script, nothing loaded from the network.\n\n" +
			"  index.html          overview: numbers, most used technologies, links\n" +
			"  stats.html          the statistics page of `owfscan stats --html`\n" +
			"  technologies/       ranked list, by letter (az/a/), one page per technology: versions and the sites that use it\n" +
			"  categories/         one page per category: its technologies\n" +
			"  sites/              the sites by first letter of the domain (a/, b/, ... 0-9/, other/), paged\n" +
			"  tld/                the sites by top-level domain, paged\n" +
			"  method.html         how the data was collected, its limits, the registry notice\n\n" +
			"Without --sites the lists name the domains but there is no page for a single site. With\n" +
			"--sites every scanned site also gets its report (sites/<letter>/<domain>.html): that is what\n" +
			"the sites published about themselves, collected without being asked, and the repository's\n" +
			"plan keeps it unpublished until the legal review is done (docs/site-plan.md). The registry\n" +
			"notice is on every page.\n\n" +
			"--out must be empty, not exist, or have been made by an earlier build (it holds a .owf-site\n" +
			"file): then its generated files are replaced. Any other directory is refused. The output\n" +
			"is the same for the same input.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if botDB != "" && cmd.Flags().Changed("db") {
				return fmt.Errorf("give --db (a batch) or --bot (a crawl), not both")
			}
			if minSites < 1 || pageSize < 1 {
				return fmt.Errorf("--min-sites and --page-size are at least 1")
			}
			var src stats.Source
			if botDB != "" {
				bs, err := openBot(cmd, botDB, true)
				if err != nil {
					return err
				}
				defer func() { _ = bs.Close() }()
				src = stats.FromBot(bs)
			} else {
				if _, err := os.Stat(db); err != nil {
					return err
				}
				bt, err := batch.Open(cmd.Context(), db)
				if err != nil {
					return err
				}
				defer func() { _ = bt.Close() }()
				src = stats.FromBatch(bt)
			}
			var ex []string
			for _, e := range strings.Split(exclude, ",") {
				if e = strings.TrimSpace(e); e != "" {
					ex = append(ex, e)
				}
			}
			var doc *lifecycle.Document
			if lifecycleFile != "" {
				var err error
				if doc, err = readLifecycle(lifecycleFile); err != nil {
					return err
				}
			}
			s, err := stats.ComputeFrom(cmd.Context(), src, stats.Options{MinSites: minSites, Exclude: ex, Top: 30, Lifecycle: doc})
			if err != nil {
				return err
			}
			sum, err := sitegen.Build(cmd.Context(), src, out, sitegen.Options{Title: title, Sites: withSites, PageSize: pageSize, MinSites: minSites, Stats: s})
			if err != nil {
				return err
			}
			o := cmd.ErrOrStderr()
			fmt.Fprintf(o, "wrote %d files to %s: %d sites, %d technologies, %d categories, %d top-level domains", sum.Files, out, sum.Sites, sum.Technologies, sum.Categories, sum.TLDs)
			if withSites {
				fmt.Fprintf(o, ", %d site pages", sum.SitePages)
			}
			fmt.Fprintln(o)
			if sum.NotListed > 0 {
				fmt.Fprintf(o, "%d technologies seen on fewer than %d sites have no page\n", sum.NotListed, minSites)
			}
			if sum.Unreadable > 0 {
				fmt.Fprintf(o, "warning: %d stored results could not be read and are not in the site\n", sum.Unreadable)
			}
			return nil
		},
	}
	c.Flags().StringVar(&db, "db", "batch.db", "SQLite file of the batch (`owfscan batch run`)")
	c.Flags().StringVar(&botDB, "bot", "", "SQLite file of a crawl (`owfscan bot run`, bot.db) instead of --db")
	c.Flags().StringVarP(&out, "out", "o", "public", "directory to write the site into")
	c.Flags().StringVar(&title, "title", "", "name of the site (default \"Web observatory\")")
	c.Flags().BoolVar(&withSites, "sites", false, "also write one report page per site (site-level data: see the long help)")
	c.Flags().IntVar(&minSites, "min-sites", 3, "a technology gets a page, and is named in the statistics, only when at least this many sites show it")
	c.Flags().IntVar(&pageSize, "page-size", 200, "rows of a list page; longer lists continue on page-2.html, ...")
	c.Flags().StringVar(&exclude, "exclude", "", "comma-separated technology names to leave out of the statistics (rules known to be unreliable)")
	c.Flags().StringVar(&lifecycleFile, "lifecycle", "", "lifecycle file (`owf lifecycle build`) for the support status in the statistics")
	return c
}
