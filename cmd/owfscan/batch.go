// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/spf13/cobra"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/batch"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
	"github.com/matteoredaelli/open-web-fingerprints/scan/client"
)

const (
	maxBatchWorkers = 32
	maxBatchRate    = 20.0
	maxBatchDepth   = 1
	maxBatchPages   = 10
)

func newBatchCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "batch",
		Short: "Scan a list of sites (home page; with --depth 1 also a few internal pages) into a SQLite file that can be resumed",
		Long: "batch scans the home page of each site of a list and keeps the results in a SQLite file.\n" +
			"It does what `scan` does without extras: --depth is at most 1, and no --friends, --related, --active or\n" +
			"--browser, and the headers that change on every call are left out. A run can be stopped\n" +
			"(Ctrl-C) and resumed: finished sites are not scanned again.",
	}
	c.AddCommand(newBatchRunCmd(), newBatchStatusCmd(), newBatchRulesCmd(), newBatchExportCmd())
	return c
}

func newBatchRunCmd() *cobra.Command {
	var db, registry, verifyCache, lifecycleFile, vulnsFile string
	var lists, extract []string
	var workers, limit, depth, maxPages int
	var rate float64
	var timeout time.Duration
	var retry, noDNS, noFavicon, quiet, doChecks, useBrowser, keepInfra, skipNXDomain bool
	var chrome string
	var browserPages int
	var ex extraFlags
	c := &cobra.Command{
		Use:   "run <list>",
		Short: "Add the sites of a list to the file and scan those not yet done",
		Long: "The list has one domain per line, or \"rank,domain\" as the Tranco list is written;\n" +
			"blank lines and # comments are ignored. A site is tried as https://domain and, when the\n" +
			"name does not exist, as https://www.domain. Sites are scanned in rank order.\n\n" +
			"Requests go to sites you did not name one by one, so be polite: --rate is the most scans\n" +
			"started per second (at most 20), --workers the most at once (at most 32), and the\n" +
			"scanner identifies itself with its user agent and honours the guards of `scan`. Scan only\n" +
			"what you may scan. The file holds full results, personal contact details found on the\n" +
			"pages included: keep it private; statistics should use aggregates only.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if registry == "" {
				return fmt.Errorf("--registry is required (or env OWFSCAN_REGISTRY)")
			}
			if depth < 0 || depth > maxBatchDepth || maxPages < 1 || maxPages > maxBatchPages {
				return fmt.Errorf("--depth must be 0 to %d and --max-pages 1 to %d", maxBatchDepth, maxBatchPages)
			}
			if workers < 1 || workers > maxBatchWorkers || rate <= 0 || rate > maxBatchRate {
				return fmt.Errorf("--workers must be 1 to %d and --rate above 0 and at most %.0f", maxBatchWorkers, maxBatchRate)
			}
			reg, err := client.LoadRegistryCached(registry, stampDir(verifyCache))
			if err != nil {
				return err
			}
			f, err := os.Open(args[0]) //nolint:gosec // the user names the file
			if err != nil {
				return err
			}
			sites, skipped, err := batch.ParseList(f)
			_ = f.Close()
			if err != nil {
				return err
			}
			var infra []batch.Site
			if !keepInfra {
				sites, infra = batch.SplitInfrastructure(sites)
			}
			ctx := cmd.Context()
			var unresolved []batch.Site
			if skipNXDomain {
				sites, unresolved = batch.DropUnresolvable(ctx, sites, workers, batch.LookupHost)
			}
			st, err := batch.Open(ctx, db)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			added, err := st.Add(ctx, sites)
			if err != nil {
				return err
			}
			for k, v := range map[string]string{"list": args[0], "registry_sha256": reg.Ref().ContentSHA256, "scanner": "owfscan " + version(), "updated": time.Now().UTC().Format(time.RFC3339)} {
				if err := st.SetMeta(ctx, k, v); err != nil {
					return err
				}
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "%d sites in the list (%d new, %d skipped as not host names, %d infrastructure domains left out, %d names that do not exist left out)\n", len(sites), added, skipped, len(infra), len(unresolved))

			var opt client.Options
			cfg.Apply(&opt)
			opt.Version = version()
			opt.NoFavicon = noFavicon
			opt.Depth, opt.MaxPages = depth, maxPages
			opt.DropHeaders = dropList(false)
			(&netFlags{timeout: cfg.Fetch.Timeout.D(), maxAge: cfg.Fetch.MaxAge.D(), cacheDir: cfg.Fetch.CacheDir}).applyTo(&opt)
			opt.DNS = !noDNS
			opt.Checks = doChecks
			if err := ex.applyTo(&opt); err != nil {
				return err
			}
			if lifecycleFile != "" {
				if opt.Lifecycle, err = client.LoadLifecycle(lifecycleFile); err != nil {
					return err
				}
			}
			if browserPages < 1 || browserPages > client.MaxBrowserPages {
				return fmt.Errorf("--browser-pages must be between 1 and %d", client.MaxBrowserPages)
			}
			if browserPages > 1 && (!useBrowser || depth < 1) {
				return fmt.Errorf("--browser-pages above 1 needs --browser and --depth 1")
			}
			opt.Browser, opt.BrowserPages = useBrowser, browserPages
			if chrome != "" {
				opt.BrowserPath = chrome
			}
			if vulnsFile != "" {
				if opt.Vulns, err = client.LoadVulns(vulnsFile); err != nil {
					return err
				}
			}
			if err := client.ValidateSelectors(extract); err != nil {
				return fmt.Errorf("--extract: %w", err)
			}
			opt.Extract = extract
			if len(lists) > 0 {
				if opt.ThirdPartyLists, err = client.LoadThirdPartyLists(lists); err != nil {
					return err
				}
			}
			scanFn := func(ctx context.Context, target string) (*scan.Result, error) {
				res, err := client.Scan(ctx, reg, opt, target)
				if err != nil {
					return nil, err
				}
				if err := client.Validate(res); err != nil {
					return nil, fmt.Errorf("result: %w", err)
				}
				return res, nil
			}
			ropt := batch.Options{Workers: workers, Rate: rate, Timeout: timeout, Limit: limit, RetryFailed: retry}
			if !quiet {
				ropt.Progress = func(done, total int, d, outcome string) {
					fmt.Fprintf(cmd.ErrOrStderr(), "[%d/%d] %s %s\n", done, total, d, outcome)
				}
			}
			sum, err := batch.Run(ctx, st, scanFn, ropt)
			fmt.Fprintf(cmd.ErrOrStderr(), "scanned %d, failed %d, left %d%s\n", sum.Scanned, sum.Failed, sum.Remaining, map[bool]string{true: " (interrupted: run again to resume)"}[sum.Interrupted])
			return err
		},
	}
	c.Flags().StringVar(&db, "db", "batch.db", "SQLite file of the batch")
	c.Flags().StringVar(&registry, "registry", os.Getenv("OWFSCAN_REGISTRY"), "registry export to apply (env OWFSCAN_REGISTRY)")
	c.Flags().StringVar(&verifyCache, "verify-cache", "", "where to remember that a registry file was verified (\"off\" verifies every time)")
	c.Flags().IntVar(&workers, "workers", 4, "sites scanned at once")
	c.Flags().Float64Var(&rate, "rate", 2, "most scans started per second")
	c.Flags().DurationVar(&timeout, "timeout", 60*time.Second, "time allowed to one site, the www. retry included")
	c.Flags().IntVar(&depth, "depth", 0, "0: home page only; 1: also internal pages linked from it (robots.txt honoured)")
	c.Flags().IntVar(&maxPages, "max-pages", 5, "with --depth 1, most pages fetched per site, the home page included (at most 10)")
	c.Flags().IntVar(&limit, "limit", 0, "scan at most this many sites in this run (0: all)")
	c.Flags().BoolVar(&retry, "retry-failed", false, "scan again the sites that failed")
	c.Flags().BoolVar(&noDNS, "no-dns", false, "do not look up DNS records")
	c.Flags().BoolVar(&noFavicon, "no-favicon", false, "do not fetch the favicon")
	ex.add(c)
	c.Flags().BoolVar(&doChecks, "checks", false, "also review headers, connection and mail records of each site, and read robots.txt and /.well-known/security.txt (up to two more GETs per site; robots.txt honoured); the statistics then include them")
	c.Flags().StringVar(&lifecycleFile, "lifecycle", "", "lifecycle file (`owf lifecycle build`): store the support status of each detected version (a lookup; `stats --lifecycle` can also add it later)")
	c.Flags().BoolVar(&useBrowser, "browser", false, "also open the home page of each site in headless Chrome (one browser per scan at a time, so --workers browsers at once: slow and heavy; runs the sites' JavaScript through the scanner's guarded proxy; see docs/owfscan.md)")
	c.Flags().StringVar(&chrome, "chrome", envOr("OWFSCAN_CHROME", ""), "Chrome or Chromium executable for --browser (env OWFSCAN_CHROME; default: the usual places)")
	c.Flags().IntVar(&browserPages, "browser-pages", 1, "with --browser and --depth 1, how many pages (the home page included) are opened in the browser (1 to 5)")
	c.Flags().StringVar(&vulnsFile, "vulns", "", "vulnerabilities file (`owf vuln build`): store the advisories that name each detected version as affected (a lookup in your feeds; not a verdict on the site)")
	c.Flags().StringArrayVar(&extract, "extract", nil, "read the text of the elements a CSS selector matches on every page (repeatable, at most 10), e.g. h1; kept in the stored results, never in the statistics")
	c.Flags().StringArrayVar(&lists, "list", nil, "mark third-party domains with a list of your own, category=format:path (repeatable); the project ships no list")
	c.Flags().BoolVar(&quiet, "quiet", false, "do not print each site")
	c.Flags().BoolVar(&keepInfra, "keep-infra", false, "also scan the infrastructure domains (CDNs, DNS servers, update hosts), which are left out by default")
	c.Flags().BoolVar(&skipNXDomain, "skip-nxdomain", false, "leave out the sites whose name does not exist in DNS (the domain and its www. name): one lookup each, before the scan; other DNS errors keep the site")
	return c
}

func newBatchStatusCmd() *cobra.Command {
	var db string
	c := &cobra.Command{
		Use:   "status",
		Short: "Show how far a batch is, with the reasons of the failures",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := os.Stat(db); err != nil {
				return err
			}
			st, err := batch.Open(cmd.Context(), db)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			c, err := st.Counts(cmd.Context())
			if err != nil {
				return err
			}
			meta, _ := st.Meta(cmd.Context())
			out := cmd.OutOrStdout()
			fmt.Fprintln(out, c.Describe())
			for _, k := range []string{"list", "registry_sha256", "scanner", "updated"} {
				if meta[k] != "" {
					fmt.Fprintf(out, "  %s: %s\n", k, meta[k])
				}
			}
			if len(c.ByStatus) > 0 {
				fmt.Fprintln(out, "HTTP status of the sites scanned:")
				keys := make([]int, 0, len(c.ByStatus))
				for k := range c.ByStatus {
					keys = append(keys, k)
				}
				sort.Ints(keys)
				for _, k := range keys {
					fmt.Fprintf(out, "  %d  %d\n", k, c.ByStatus[k])
				}
			}
			if len(c.ByError) > 0 {
				fmt.Fprintln(out, "Failures:")
				keys := make([]string, 0, len(c.ByError))
				for k := range c.ByError {
					keys = append(keys, k)
				}
				sort.Slice(keys, func(i, j int) bool { return c.ByError[keys[i]] > c.ByError[keys[j]] })
				for _, k := range keys {
					fmt.Fprintf(out, "  %3d  %s\n", c.ByError[k], k)
				}
			}
			return nil
		},
	}
	c.Flags().StringVar(&db, "db", "batch.db", "SQLite file of the batch")
	return c
}
