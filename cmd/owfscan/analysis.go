// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/batch"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/cluster"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/diff"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/rulesuse"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
)

// maxResultFile bounds a result file read by diff.
const maxResultFile = 64 << 20

func readResultFile(path string) (*scan.Result, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxResultFile {
		return nil, fmt.Errorf("%s: larger than %d MiB, not a scan result", path, maxResultFile>>20)
	}
	b, err := os.ReadFile(path) //nolint:gosec // the path is an argument of the command
	if err != nil {
		return nil, err
	}
	var r scan.Result
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if r.SchemaVersion == "" || len(r.Pages) == 0 {
		return nil, fmt.Errorf("%s: not a scan result (written by `owfscan scan --json`)", path)
	}
	return &r, nil
}

func newDiffCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "diff <before.json> <after.json>",
		Short: "Compare two scan results of a site: what appeared, went away or changed",
		Long: "diff reads two results written by `owfscan scan --json` and lists the differences:\n" +
			"technologies and versions (and their support status), identifiers, third parties, linked\n" +
			"domains, what the page says about itself, the host and certificate, and the checks. Nothing\n" +
			"is fetched. A difference is a fact about two observations: a new version can be an\n" +
			"upgrade, a downgrade or another server answering. The exit status is 0 whether or not they differ.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := readResultFile(args[0])
			if err != nil {
				return err
			}
			b, err := readResultFile(args[1])
			if err != nil {
				return err
			}
			d := diff.Compare(a, b)
			if asJSON {
				return printJSON(cmd, d)
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "%s  (%s)\n -> %s  (%s)\n", d.Before.URL, d.Before.ScannedAt, d.After.URL, d.After.ScannedAt)
			for _, n := range d.Notes {
				fmt.Fprintf(out, "NOTE: %s\n", n)
			}
			if d.Total == 0 {
				fmt.Fprintln(out, "\nno difference")
				return nil
			}
			for _, s := range d.Sections {
				fmt.Fprintf(out, "\n%s (%d)\n", strings.ToUpper(s.Title), len(s.Changes))
				for _, c := range s.Changes {
					switch c.Kind {
					case diff.Added:
						fmt.Fprintf(out, "  + %s %s\n", c.Name, c.After)
					case diff.Removed:
						fmt.Fprintf(out, "  - %s %s\n", c.Name, c.Before)
					default:
						fmt.Fprintf(out, "  ~ %s: %s -> %s\n", c.Name, c.Before, c.After)
					}
				}
			}
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	return c
}

func newClusterCmd() *cobra.Command {
	var db string
	var asJSON bool
	var maxKey, minSize int
	c := &cobra.Command{
		Use:   "cluster",
		Short: "Group the sites of a batch that share an analytics account or a certificate organization",
		Long: "cluster reads the SQLite file of `owfscan batch run` and links sites that have the same\n" +
			"analytics, advertising or tag identifier (Google Analytics, Tag Manager, AdSense, Facebook pixel,\n" +
			"Hotjar, Clarity, Matomo) or name the same organization in their certificate. Links chain:\n" +
			"if A shares with B and B with C, the three are one group. Each group lists what links it.\n" +
			"A key on more than --max-key-sites sites is ignored as too common (and listed), and a fixed\n" +
			"list of placeholder values (documentation examples that pages copy verbatim) never links\n" +
			"and is listed.\n\n" +
			"It is evidence, not proof of ownership. The output names sites: it is site-level data, kept\n" +
			"apart from `owfscan stats`.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := os.Stat(db); err != nil {
				return err
			}
			if minSize < 2 || maxKey < 2 {
				return fmt.Errorf("--min-size and --max-key-sites are at least 2")
			}
			st, err := batch.Open(cmd.Context(), db)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			var sites []cluster.Site
			err = st.EachDone(cmd.Context(), func(domain string, status int, b []byte) error {
				if status < 200 || status >= 300 {
					return nil
				}
				var r scan.Result
				if err := json.Unmarshal(b, &r); err != nil {
					return fmt.Errorf("cluster: %s: %w", domain, err)
				}
				sites = append(sites, cluster.Site{Domain: domain, Keys: cluster.KeysOf(&r)})
				return nil
			})
			if err != nil {
				return err
			}
			res := cluster.Build(sites, maxKey, minSize)
			if asJSON {
				return printJSON(cmd, res)
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "%d sites reached, %d in %d groups\n", res.Sites, res.Linked, len(res.Clusters))
			for i, g := range res.Clusters {
				fmt.Fprintf(out, "\nGROUP %d (%d sites): %s\n", i+1, len(g.Sites), strings.Join(g.Sites, ", "))
				for _, s := range g.Shared {
					fmt.Fprintf(out, "  %d sites: %s\n", s.Sites, s.Key)
				}
			}
			if len(res.Ignored) > 0 {
				fmt.Fprintf(out, "\n%d keys on more than %d sites were ignored as too common:\n", len(res.Ignored), maxKey)
				for _, s := range res.Ignored {
					fmt.Fprintf(out, "  %d sites: %s\n", s.Sites, s.Key)
				}
			}
			if len(res.Placeholders) > 0 {
				fmt.Fprintf(out, "\n%d placeholder keys were ignored (documentation values, not accounts):\n", len(res.Placeholders))
				for _, s := range res.Placeholders {
					fmt.Fprintf(out, "  %d sites: %s\n", s.Sites, s.Key)
				}
			}
			return nil
		},
	}
	c.Flags().StringVar(&db, "db", "batch.db", "the SQLite file of `batch run`")
	c.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	c.Flags().IntVar(&maxKey, "max-key-sites", cluster.DefaultMaxKeySites, "ignore a key found on more sites than this")
	c.Flags().IntVar(&minSize, "min-size", 2, "smallest group to list")
	return c
}

func newBatchRulesCmd() *cobra.Command {
	var db string
	var asJSON bool
	var top, minSites int
	c := &cobra.Command{
		Use:   "rules",
		Short: "Count how many sites of a batch each registry rule matched",
		Long: "rules reads the results of a batch and lists the registry rules that matched most often, with\n" +
			"the technology, source and health of each. A rule matched on a large share of sites may be right\n" +
			"(a header every server sends) or a false positive: this says where to look, not which it is.\n" +
			"A scan is not a test: the counts do not change a rule's health. Evidence is capped per\n" +
			"technology when the scans are made (--max-evidence), so a rule with several siblings can be\n" +
			"undercounted; the counts are lower bounds.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := os.Stat(db); err != nil {
				return err
			}
			st, err := batch.Open(cmd.Context(), db)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			acc := rulesuse.New()
			err = st.EachDone(cmd.Context(), func(domain string, status int, b []byte) error {
				if status < 200 || status >= 300 {
					return nil
				}
				var r scan.Result
				if err := json.Unmarshal(b, &r); err != nil {
					return fmt.Errorf("rules: %s: %w", domain, err)
				}
				acc.Add(&r)
				return nil
			})
			if err != nil {
				return err
			}
			rep := acc.Report(top, minSites)
			if asJSON {
				return printJSON(cmd, rep)
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "%d sites reached; %d different rules matched (of %d rules in the registry); matched by health: %v\n\n", rep.Reached, rep.DistinctRules, rep.RulesTotal, rep.Health)
			w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "SITES\tSHARE\tTECHNOLOGY\tOBSERVATION\tTARGET\tSOURCE\tHEALTH\tRULE")
			for _, r := range rep.Rules {
				fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Sites, pct(r.Share), r.Technology, r.Observation, r.Target, r.Source, r.Health, r.RuleID)
			}
			return w.Flush()
		},
	}
	c.Flags().StringVar(&db, "db", "batch.db", "the SQLite file of `batch run`")
	c.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	c.Flags().IntVar(&top, "top", 40, "how many rules to list (0: all)")
	c.Flags().IntVar(&minSites, "min-sites", 1, "list only rules matched on at least this many sites")
	return c
}
