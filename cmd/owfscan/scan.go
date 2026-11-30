// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/matteoredaelli/open-web-fingerprints/scan"
	"github.com/matteoredaelli/open-web-fingerprints/scan/client"
)

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				return s.Value[:12]
			}
		}
	}
	return "dev"
}

func newScanCmd() *cobra.Command {
	n := &netFlags{}
	var registry, minHealth, verifyCache, lifecycleFile, vulnsFile string
	var lists, extract []string
	var friends, related, useBrowser, active, doChecks bool
	var screenshot string
	var browserPages int
	var tf tldFlags
	var activeMax, relatedMax int
	var chrome string
	var browserTimeout time.Duration
	var friendsMax int
	var noDNS, noFavicon, verbose, allHeaders bool
	var htmlOut string
	var ex extraFlags
	var fromSitemap, languages bool
	var languagesMax int
	c := &cobra.Command{
		Use:   "scan <url>",
		Short: "Scan a site: technologies with their evidence, links, domains, social profiles, contacts",
		Long: "scan fetches a page and applies the rules of a registry export (written by\n" +
			"`owf export`) to it, and also lists its links, linked domains, social profiles and\n" +
			"contact details. Each technology comes with the rules that matched, the health of\n" +
			"each rule (most are 'unknown': they have no tests) and their sources. The result also\n" +
			"says how many rules could not be applied and why (a browser would be needed, probes\n" +
			"are not run, ...). Nothing is executed: only what a plain request shows is seen.\n\n" +
			"The export is checked against its manifest before use. If it contains data whose\n" +
			"redistribution is unreviewed, the result repeats the export's notice." + netNotice,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if registry == "" {
				return fmt.Errorf("--registry is required: the export written by `owf export` (or env OWFSCAN_REGISTRY)")
			}
			if minHealth != "" && !client.ValidHealth(minHealth) {
				return fmt.Errorf("--min-health must be broken, degraded, unknown or ok")
			}
			reg, err := client.LoadRegistryCached(registry, stampDir(verifyCache))
			if err != nil {
				return err
			}
			var opt client.Options
			if lifecycleFile != "" {
				if opt.Lifecycle, err = client.LoadLifecycle(lifecycleFile); err != nil {
					return err
				}
			}
			if vulnsFile != "" {
				if opt.Vulns, err = client.LoadVulns(vulnsFile); err != nil {
					return err
				}
			}
			if len(lists) > 0 {
				if opt.ThirdPartyLists, err = client.LoadThirdPartyLists(lists); err != nil {
					return err
				}
			}
			if err := client.ValidateSelectors(extract); err != nil {
				return fmt.Errorf("--extract: %w", err)
			}
			opt.Extract = extract
			cfg.Apply(&opt) // the limits without a flag; the flags below override the rest
			opt.NoFavicon, opt.MinHealth, opt.Version = noFavicon, minHealth, version()
			opt.Depth, opt.MaxPages, opt.Delay, opt.IgnoreRobots = n.depth, n.maxPages, n.delay, n.ignoreRobots
			opt.Friends, opt.FriendsMax = friends, friendsMax
			tlds, err := tf.tlds()
			if err != nil {
				return err
			}
			opt.Related, opt.RelatedMax, opt.RelatedTLDs = related, relatedMax, tlds
			opt.Active, opt.ActiveMax = active, activeMax
			opt.Checks = doChecks
			opt.FromSitemap, opt.Languages, opt.LanguagesMax = fromSitemap, languages, languagesMax
			if (fromSitemap || languages) && n.depth < 1 {
				return fmt.Errorf("--from-sitemap and --languages choose pages to read beyond the first: they need --depth 1 or more")
			}
			if err := ex.applyTo(&opt); err != nil {
				return err
			}
			opt.Browser, opt.BrowserPath, opt.BrowserTimeout = useBrowser, chrome, browserTimeout
			if screenshot != "" && !useBrowser {
				return fmt.Errorf("--screenshot needs --browser")
			}
			if browserPages < 1 || browserPages > client.MaxBrowserPages {
				return fmt.Errorf("--browser-pages must be between 1 and %d", client.MaxBrowserPages)
			}
			if browserPages > 1 && (!useBrowser || n.depth < 1) {
				return fmt.Errorf("--browser-pages above 1 needs --browser and --depth 1 or more (there must be pages beyond the first)")
			}
			opt.BrowserPages = browserPages
			opt.ScreenshotFile = screenshot
			n.applyTo(&opt)
			opt.DropHeaders = dropList(allHeaders)
			opt.DNS = !noDNS
			if len(tlds) > 0 && !related {
				return fmt.Errorf("--related-tlds needs --related")
			}
			if len(tlds) > 0 && noDNS {
				return fmt.Errorf("--related-tlds looks names up in DNS: it cannot be used with --no-dns")
			}
			res, err := client.Scan(cmd.Context(), reg, opt, args[0])
			if err != nil {
				return err
			}
			if err := client.Validate(res); err != nil {
				return fmt.Errorf("internal error: the result does not satisfy its schema: %w", err)
			}
			if htmlOut == "-" {
				return fmt.Errorf("--html needs a file name; use `owfscan report result.json -o -` to print the page")
			}
			if htmlOut != "" {
				if err := writeReport(cmd, res, htmlOut, ""); err != nil {
					return err
				}
			}
			if n.asJSON {
				return printJSON(cmd, res)
			}
			printScan(cmd, res, verbose)
			return nil
		},
	}
	n.add(c)
	n.addCrawl(c)
	c.Flags().BoolVar(&friends, "friends", false, "also look for friend domains: linked from the home page and linking back to it (contacts other sites; see `owfscan friends --help`)")
	c.Flags().BoolVar(&related, "related", false, "also look for domains that may belong to the same owner, with the evidence (contacts other sites; see `owfscan related --help`)")
	tf.add(c)
	c.Flags().IntVar(&relatedMax, "related-max", cfg.Related.Max, "most candidate domains to read with --related")
	c.Flags().BoolVar(&doChecks, "checks", false, "also review the security headers and cookies of the first page and, with DNS, the mail records of the domain (SPF, DMARC, DKIM, MX, NS; no extra HTTP request; see docs/owfscan.md)")
	ex.add(c)
	c.Flags().BoolVar(&fromSitemap, "from-sitemap", false, "take part of the pages of --depth from the sitemap, spread over the sections of the site (up to three requests for sitemap files)")
	c.Flags().BoolVar(&languages, "languages", false, "also read the other language versions of the first page (hreflang, same site) and compare them with it")
	c.Flags().IntVar(&languagesMax, "languages-max", 10, "most language versions to read with --languages (they count in --max-pages)")
	c.Flags().BoolVar(&active, "active", false, "also send the probes a reviewer approved (GET to fixed paths of the site, robots.txt honoured; see `owf probe --help`)")
	c.Flags().IntVar(&activeMax, "active-max", cfg.Active.Max, "most probe requests to send with --active")
	c.Flags().BoolVar(&useBrowser, "browser", false, "also open the first page in headless Chrome, to see global variables, XHR calls and the DOM after scripts ran (runs the page's JavaScript; see docs/owfscan.md)")
	c.Flags().IntVar(&browserPages, "browser-pages", 1, "with --browser and --depth, how many pages (the first included) are opened in the browser (1 to 5; each page costs a browser run)")
	c.Flags().StringVar(&chrome, "chrome", envOr("OWFSCAN_CHROME", cfg.Browser.ChromePath), "Chrome or Chromium executable for --browser (env OWFSCAN_CHROME; default: the usual places)")
	c.Flags().StringVar(&screenshot, "screenshot", "", "with --browser, write a PNG of the first page (1280x800) to this file; it shows what the site showed, so keep it as private as the page needs")
	c.Flags().DurationVar(&browserTimeout, "browser-timeout", cfg.Browser.Timeout.D(), "time allowed to the browser for the page")
	c.Flags().IntVar(&friendsMax, "friends-max", cfg.Friends.Max, "most candidate domains to look at with --friends")
	c.Flags().StringVar(&verifyCache, "verify-cache", "", "where to remember that a registry file was verified (default: the user cache directory; \"off\" verifies every time)")
	c.Flags().StringVar(&registry, "registry", os.Getenv("OWFSCAN_REGISTRY"), "registry export to apply (env OWFSCAN_REGISTRY)")
	c.Flags().StringArrayVar(&extract, "extract", nil, "read the text of the elements a CSS selector matches on every page (repeatable, at most 10), e.g. h1, h2::text, 'a.cta::attr(href)', 'meta[name=keywords]::attr(content)'; a selector only reads, nothing is executed")
	c.Flags().StringArrayVar(&lists, "list", nil, "mark the third-party domains with a list of your own, category=format:path (repeatable), e.g. tracking=adblock:easyprivacy.txt; formats hosts, domains, adblock; the project ships no list (check the licence of yours)")
	c.Flags().StringVar(&lifecycleFile, "lifecycle", os.Getenv("OWFSCAN_LIFECYCLE"), "lifecycle file written by `owf lifecycle build` (env OWFSCAN_LIFECYCLE): adds the support status of the release line of each detected version (a lookup; the dates are the maintainers' calendar, not a verdict on the site)")
	c.Flags().StringVar(&vulnsFile, "vulns", os.Getenv("OWFSCAN_VULNS"), "vulnerabilities file written by `owf vuln build` (env OWFSCAN_VULNS): lists the published advisories (CVE) that name each detected version as affected (a lookup in your feeds; not a verdict on the site: see the notice in the result)")
	c.Flags().StringVar(&minHealth, "min-health", "", "use only rules at least this healthy: broken (all, default), degraded, unknown, ok")
	c.Flags().BoolVar(&noDNS, "no-dns", false, "do not look up DNS records")
	c.Flags().BoolVar(&noFavicon, "no-favicon", false, "do not fetch the favicon")
	c.Flags().StringVar(&htmlOut, "html", "", "also write an HTML report to this file (\"-\" is not allowed here; see `owfscan report`)")
	c.Flags().BoolVar(&allHeaders, "all-headers", false, "keep the response headers that change on every call (date, request ids, cache state, ...) in the pages of the result")
	c.Flags().BoolVarP(&verbose, "evidence", "e", false, "list the matching rules of each technology")
	return c
}

var healthOrder = map[string]int{"broken": 0, "degraded": 1, "unknown": 2, "ok": 3}

func printScan(cmd *cobra.Command, r *scan.Result, verbose bool) {
	out := cmd.OutOrStdout()
	p := r.Pages[0]
	fmt.Fprintf(out, "%s  (%d, %d ms%s)", r.Target.URL, p.Status, p.DurationMS, map[bool]string{true: ", cached"}[p.Cached])
	if len(r.Pages) > 1 {
		fmt.Fprintf(out, " + %d more page(s)", len(r.Pages)-1)
	}
	fmt.Fprintln(out)
	short := r.Registry.ContentSHA256
	if len(short) > 19 {
		short = short[:19]
	}
	fmt.Fprintf(out, "registry %s: %s\n", short, strings.Join(r.Registry.Sources, ", "))
	if r.Registry.Notice != "" {
		fmt.Fprintf(out, "NOTICE: %s\n", r.Registry.Notice)
	}
	printFacts(out, p.Facts)

	if len(r.Pages) > 1 {
		fmt.Fprintln(out, "pages read:")
		for _, pg := range r.Pages {
			fmt.Fprintf(out, "  %d  %s\n", pg.Status, pg.FinalURL)
		}
	}
	if len(r.DomainSignals) > 0 {
		names := make([]string, len(r.DomainSignals))
		for i, t := range r.DomainSignals {
			names[i] = t.Name
		}
		fmt.Fprintf(out, "\nDOMAIN SIGNALS (%d, DNS records only): %s\n", len(names), strings.Join(names, ", "))
	}
	fmt.Fprintf(out, "\nTECHNOLOGIES (%d)\n", len(r.Technologies))
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	multi := len(r.Pages) > 1
	if multi {
		fmt.Fprintln(w, "NAME\tVERSION\tCONFIDENCE\tBEST HEALTH\tRULES\tPAGES\tSOURCES")
	} else {
		fmt.Fprintln(w, "NAME\tVERSION\tCONFIDENCE\tBEST HEALTH\tRULES\tSOURCES")
	}
	for _, t := range r.Technologies {
		best := "broken"
		for _, e := range t.Evidence {
			if healthOrder[e.Health] >= healthOrder[best] {
				best = e.Health
			}
		}
		if multi {
			fmt.Fprintf(w, "%s\t%s\t%.2f\t%s\t%d\t%d/%d\t%s\n", t.Name, t.Version, t.Confidence, best, len(t.Evidence), t.Pages, len(r.Pages), strings.Join(t.Sources, ","))
		} else {
			fmt.Fprintf(w, "%s\t%s\t%.2f\t%s\t%d\t%s\n", t.Name, t.Version, t.Confidence, best, len(t.Evidence), strings.Join(t.Sources, ","))
		}
		if verbose {
			for _, e := range t.Evidence {
				g := ""
				if e.Group != "" {
					g = " [group]"
				}
				fmt.Fprintf(w, "  %s %s\t%s\t\t%s\t\t%q%s\n", e.Observation, e.Target, e.Version, e.Health, e.Matched, g)
			}
		}
	}
	_ = w.Flush()
	printLifecycle(out, r)
	printAdvisories(out, r)
	printCrawl(out, r)
	printThirdParties(out, r, verbose)
	printPageExtras(out, r)
	printExtracts(out, r)

	fmt.Fprintf(out, "\nLINKS: %d to %d domains", len(r.Links), len(r.Domains))
	for i, d := range r.Domains {
		if i == 0 {
			fmt.Fprint(out, " (")
		}
		if i >= 6 {
			fmt.Fprintf(out, ", ... %d more", len(r.Domains)-6)
			break
		}
		if i > 0 {
			fmt.Fprint(out, ", ")
		}
		fmt.Fprintf(out, "%s %d", d.Domain, d.Links)
	}
	if len(r.Domains) > 0 {
		fmt.Fprint(out, ")")
	}
	fmt.Fprintln(out)
	w = tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "\nSOCIAL\tKIND\tHANDLE")
	for _, s := range r.Socials {
		fmt.Fprintf(w, "%s\t%s\t%s\n", s.Platform, s.Kind, s.Handle)
	}
	fmt.Fprintln(w, "\nCONTACT\tVALUE")
	for _, c := range r.Contacts {
		fmt.Fprintf(w, "%s\t%s\n", c.Kind, c.Value)
	}
	_ = w.Flush()
	if len(r.Implied) > 0 {
		fmt.Fprintf(out, "\nIMPLIED (%d): not matched on this site, but they follow from what was found\n", len(r.Implied))
		for _, im := range r.Implied {
			fmt.Fprintf(out, "  %s (confidence %.2f): implied by %s\n", im.Name, im.Confidence, strings.Join(im.ImpliedBy, ", "))
		}
	}
	if len(r.Suppressed) > 0 {
		fmt.Fprintf(out, "\nNOT REPORTED (%d): matched, but the registry says otherwise\n", len(r.Suppressed))
		for _, s := range r.Suppressed {
			why := "excluded by "
			if s.Reason == scan.SuppressedRequirement {
				why = "needs one of "
			}
			fmt.Fprintf(out, "  %s (confidence %.2f): %s%s\n", s.Name, s.Confidence, why, strings.Join(s.By, ", "))
		}
	}
	if r.Related != nil {
		printRelated(cmd, r.Related)
	}
	if r.Checks != nil {
		printChecks(cmd, r.Checks)
		printSiteChecks(cmd.OutOrStdout(), r.Checks)
	}
	if a := r.Active; a != nil {
		fmt.Fprintf(out, "\nPROBES: %d approved, %d sent, %d failed, %d not sent (%d disallowed by robots.txt, %d refused)\n", a.Approved, a.Sent, a.Failed, a.NotSent, a.Disallowed, a.Refused)
	}
	if r.Browser != nil {
		b := r.Browser
		fmt.Fprintf(out, "\nBROWSER: %s, %d requests (%d refused), %d global variables found%s%s\n", b.Version, b.Requests, b.Blocked, b.Globals,
			map[bool]string{true: fmt.Sprintf(", %d pages opened", b.Pages)}[b.Pages > 1], map[bool]string{true: ", timed out"}[b.TimedOut])
	}
	if r.Friends != nil {
		printFriends(cmd, r.Friends)
	}

	c := r.Coverage
	fmt.Fprintf(out, "\nCOVERAGE: %d of %d rules evaluated, %d could not be", c.RulesEvaluated, c.RulesTotal, c.RulesUnsupported)
	keys := make([]string, 0, len(c.Skipped))
	for k := range c.Skipped {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return c.Skipped[keys[i]] > c.Skipped[keys[j]] })
	for i, k := range keys {
		sep := ": "
		if i > 0 {
			sep = ", "
		}
		fmt.Fprintf(out, "%s%s %d", sep, k, c.Skipped[k])
	}
	fmt.Fprintln(out)
	printWarnings(cmd, r.Warnings)
}

// stampDir is where verification stamps go: the flag, else the user cache directory.
func stampDir(flag string) string {
	switch flag {
	case "off":
		return ""
	case "":
		d, err := os.UserCacheDir()
		if err != nil {
			return ""
		}
		return filepath.Join(d, "owfscan", "verified")
	}
	return flag
}

func printChecks(cmd *cobra.Command, c *scan.Checks) {
	out := cmd.OutOrStdout()
	if h := c.Headers; h != nil {
		fmt.Fprintf(out, "\nHEADERS (%s): %d ok, %d weak, %d missing\n", h.Page, h.OK, h.Weak, h.Missing)
		for _, x := range h.Headers {
			if x.Status == scan.CheckInfo && !x.Present {
				continue
			}
			fmt.Fprintf(out, "  %-8s %s", x.Status, x.Name)
			if x.Note != "" {
				fmt.Fprintf(out, ": %s", x.Note)
			}
			fmt.Fprintln(out)
		}
		for _, k := range h.Cookies {
			if len(k.Issues) > 0 {
				fmt.Fprintf(out, "  cookie   %s: %s\n", k.Name, strings.Join(k.Issues, ", "))
			}
		}
	}
	if t := c.Transport; t != nil {
		fmt.Fprintf(out, "\nCONNECTION: %s", strings.TrimSpace(t.Proto+" "+t.TLSVersion))
		if t.HTTP3Advertised {
			fmt.Fprint(out, ", HTTP/3 advertised")
		}
		if t.CertDaysLeft != nil {
			fmt.Fprintf(out, ", certificate %d days left", *t.CertDaysLeft)
		}
		if t.Note != "" {
			fmt.Fprintf(out, " (%s: %s)", t.TLSStatus, t.Note)
		}
		fmt.Fprintln(out)
	}
	if p := c.Policies; p != nil {
		if r := p.Robots; r != nil {
			fmt.Fprintf(out, "ROBOTS.TXT: present=%t, %d sitemaps, AI crawlers banned from the whole site: %d of %d (%d named)\n", r.Present, r.SitemapCount, r.AIBlocked, len(r.AIBots), r.AINamed)
		}
		if s := p.SecurityTxt; s != nil {
			fmt.Fprintf(out, "SECURITY.TXT: %s", s.Status)
			if s.Note != "" {
				fmt.Fprintf(out, ": %s", s.Note)
			}
			fmt.Fprintln(out)
		}
	}
	if m := c.Mail; m != nil {
		fmt.Fprintf(out, "\nMAIL AND DNS (%s)\n", m.Domain)
		line := func(label, status, text string) {
			fmt.Fprintf(out, "  %-6s %-8s %s\n", label, status, text)
		}
		if m.SPF != nil {
			tree := ""
			if m.SPF.TotalLookups > 0 {
				tree = fmt.Sprintf("%d lookups in the tree ", m.SPF.TotalLookups)
			}
			line("SPF", m.SPF.Status, strings.TrimSpace(m.SPF.All+" "+tree+m.SPF.Note))
		}
		if d := m.DMARC; d != nil {
			pol := ""
			if d.Policy != "" {
				pol = "p=" + d.Policy
			}
			line("DMARC", d.Status, strings.TrimSpace(pol+" "+d.Note))
		}
		var sel []string
		for _, k := range m.DKIM {
			sel = append(sel, k.Selector)
		}
		if m.DKIMSelTried > 0 {
			line("DKIM", "", fmt.Sprintf("%d of %d common selectors found %s", len(m.DKIM), m.DKIMSelTried, strings.Join(sel, ", ")))
		}
		for _, t := range []struct {
			n string
			v *scan.Tag
		}{{"MTA-STS", m.MTASTS}, {"TLSRPT", m.TLSRPT}, {"BIMI", m.BIMI}} {
			if t.v != nil && t.v.Present {
				line(t.n, "", "present")
			}
		}
		if c := m.CAA; c != nil {
			line("CAA", c.Status, strings.TrimSpace(strings.Join(c.Issuers, ", ")+" "+c.Note))
		}
		if d := m.DNSSEC; d != nil {
			line("DNSSEC", d.Status, d.Note)
		}
		for _, p := range m.Providers {
			line(p.Role, "", p.Name+" (via "+p.Via+")")
		}
	}
}

// printLifecycle lists the support status of the detected versions, when a lifecycle file was given.
func printLifecycle(out io.Writer, r *scan.Result) {
	if r.LifecycleSource == nil {
		return
	}
	var lines []string
	for _, t := range r.Technologies {
		if t.Lifecycle != nil {
			lines = append(lines, fmt.Sprintf("  %s %s: line %s, %s", t.Name, t.Version, t.Lifecycle.Cycle, lifecycleText(t.Lifecycle)))
		}
	}
	fmt.Fprintf(out, "\nLIFECYCLE (%s @ %.12s, %d of the versions found; the maintainers' calendar, not a verdict on this site)\n", r.LifecycleSource.Source, r.LifecycleSource.Revision, len(lines))
	for _, l := range lines {
		fmt.Fprintln(out, l)
	}
}

// advisoryLines is how many advisories of a technology the text output names; the JSON has all.
const advisoryLines = 5

// printAdvisories lists the advisories that name the detected versions as affected, when a
// vulnerabilities file was given. The JSON result has the complete list.
func printAdvisories(out io.Writer, r *scan.Result) {
	if r.AdvisorySource == nil {
		return
	}
	var names []string
	for _, s := range r.AdvisorySource.Sources {
		names = append(names, fmt.Sprintf("%s @ %.12s", s.Source, s.Revision))
	}
	fmt.Fprintf(out, "\nADVISORIES (%s; published CVEs that list the version found as affected, not a verdict on this site)\n", strings.Join(names, ", "))
	found := false
	for _, t := range r.Technologies {
		a := t.Advisories
		if a == nil {
			continue
		}
		found = true
		kev := 0
		for _, x := range a.Listed {
			if x.KnownExploited {
				kev++
			}
		}
		line := fmt.Sprintf("  %s %s: %d listed", t.Name, t.Version, len(a.Listed))
		if kev > 0 {
			line += fmt.Sprintf(", %d in CISA KEV", kev)
		}
		if a.Unclear > 0 {
			line += fmt.Sprintf(", %d that could not be judged (version too short or another scheme)", a.Unclear)
		}
		fmt.Fprintln(out, line)
		for i, x := range a.Listed {
			if i == advisoryLines {
				fmt.Fprintf(out, "    ... and %d more (see the JSON result)\n", len(a.Listed)-i)
				break
			}
			fmt.Fprintf(out, "    %s%s\n", x.ID, advisoryNote(x))
		}
	}
	if !found {
		fmt.Fprintln(out, "  no detected version is covered by the file")
	}
}

func advisoryNote(x scan.Advisory) string {
	var n []string
	if x.KnownExploited {
		n = append(n, "KEV")
	}
	if x.FixedIn != "" {
		n = append(n, "fixed in "+x.FixedIn)
	}
	for _, s := range x.Severity {
		n = append(n, fmt.Sprintf("CVSS %s %.1f (%s)", s.Version, s.BaseScore, s.Source))
	}
	if x.Conditional {
		n = append(n, "only with other components")
	}
	if len(n) == 0 {
		return ""
	}
	return "  " + strings.Join(n, "; ")
}

func lifecycleText(l *scan.Lifecycle) string {
	s := lifecycleStatus(l)
	if l.BehindLatest != nil && *l.BehindLatest && l.Latest != "" {
		s += "; the line has reached " + l.Latest
	}
	return s
}

func lifecycleStatus(l *scan.Lifecycle) string {
	switch l.Status {
	case "eol":
		if l.EOL != "" {
			return "END OF LIFE since " + l.EOL
		}
		return "END OF LIFE"
	case "security_only":
		s := "security fixes only (active support ended"
		if l.EOAS != "" {
			s += " " + l.EOAS
		}
		s += ")"
		if l.EOL != "" {
			s += ", ends " + l.EOL
		}
		return s
	}
	if l.EOL != "" {
		return "supported until " + l.EOL
	}
	return "supported"
}

// printThirdParties lists the other domains the pages load resources from, those that can run
// code in the page first. All of them with --verbose, otherwise the first ten.
func printThirdParties(out io.Writer, r *scan.Result, verbose bool) {
	if len(r.ThirdParties) == 0 {
		return
	}
	active := 0
	for _, t := range r.ThirdParties {
		if t.Active {
			active++
		}
	}
	fmt.Fprintf(out, "\nTHIRD PARTIES (%d domains, %d can run code in the page: script or frame; read from the HTML)\n", len(r.ThirdParties), active)
	tps := append([]scan.ThirdParty(nil), r.ThirdParties...)
	sort.SliceStable(tps, func(i, j int) bool { return tps[i].Active && !tps[j].Active })
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	for i, t := range tps {
		if i >= 10 && !verbose {
			fmt.Fprintf(w, "  ... %d more (--verbose lists all)\n", len(tps)-i)
			break
		}
		kinds := make([]string, 0, len(t.Resources))
		for k, n := range t.Resources {
			kinds = append(kinds, fmt.Sprintf("%s %d", k, n))
		}
		sort.Strings(kinds)
		extra := ""
		if len(t.Technologies) > 0 {
			extra += "  " + strings.Join(t.Technologies, ", ")
		}
		if t.Listed != nil {
			extra += fmt.Sprintf("  [%s: %s]", t.Listed.Category, t.Listed.List)
		}
		fmt.Fprintf(w, "  %s\t%s%s\n", t.Domain, strings.Join(kinds, ", "), extra)
	}
	_ = w.Flush()
}

// printFacts shows what the first page says about itself. The text is the site's: it has no
// control characters (see web.PageFacts), and nothing here treats it as anything but text.
func printFacts(out io.Writer, f *scan.PageFacts) {
	if f == nil {
		return
	}
	if f.Title != "" {
		fmt.Fprintf(out, "title: %s\n", f.Title)
	}
	if len(f.H1) > 0 {
		fmt.Fprintf(out, "h1: %s\n", strings.Join(f.H1, " | "))
	}
	var more []string
	if f.Lang != "" {
		more = append(more, "lang "+f.Lang)
	}
	if f.Canonical != "" {
		more = append(more, "canonical "+f.Canonical)
	}
	if len(f.Hreflang) > 0 {
		more = append(more, fmt.Sprintf("%d languages", len(f.Hreflang)))
	}
	if len(f.JSONLDTypes) > 0 {
		more = append(more, "json-ld "+strings.Join(f.JSONLDTypes, ", "))
	}
	if len(f.Feeds) > 0 {
		more = append(more, fmt.Sprintf("%d feed(s)", len(f.Feeds)))
	}
	if len(more) > 0 {
		fmt.Fprintf(out, "page: %s\n", strings.Join(more, "; "))
	}
}

// printExtracts lists what the --extract selectors found.
func printExtracts(out io.Writer, r *scan.Result) {
	if len(r.Extracts) == 0 {
		return
	}
	fmt.Fprintf(out, "\nEXTRACTED (%d selector hits; the text is the site's)\n", len(r.Extracts))
	for _, e := range r.Extracts {
		more := ""
		if e.Total > len(e.Values) {
			more = fmt.Sprintf(" (+%d more)", e.Total-len(e.Values))
		}
		fmt.Fprintf(out, "  %s  [%s]%s\n", e.Selector, e.Page, more)
		for _, v := range e.Values {
			fmt.Fprintf(out, "    %s\n", v)
		}
	}
}
