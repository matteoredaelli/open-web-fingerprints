// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/matteoredaelli/open-web-fingerprints/internal/export"
	"github.com/matteoredaelli/open-web-fingerprints/internal/fetch"
	"github.com/matteoredaelli/open-web-fingerprints/internal/lifecycle"
	"github.com/matteoredaelli/open-web-fingerprints/schemas"
)

func newLifecycleCmd(o *options) *cobra.Command {
	c := &cobra.Command{
		Use:   "lifecycle",
		Short: "Support dates of the versions of the technologies (endoflife.date)",
		Long: "The lifecycle is a dataset of its own, written next to a registry export: for each technology\n" +
			"that endoflife.date knows, the release lines with the dates on which they stop being supported.\n" +
			"It is not part of the registry and has its own schema. It says nothing about vulnerabilities.",
	}
	c.AddCommand(newLifecycleBuildCmd(o))
	return c
}

func newLifecycleBuildCmd(o *options) *cobra.Command {
	var registry, out, snapshot, revision, branch, cache, mapFile string
	var includeUnreviewed bool
	c := &cobra.Command{
		Use:   "build --registry registry.json [-o lifecycle.json]",
		Short: "Link the products of endoflife.date to a registry export and write lifecycle.json",
		Long: "build downloads one commit of endoflife.date (the tip of its branch, or --revision), reads the\n" +
			"products and links each one to a technology of the export: by CPE vendor and product, then by\n" +
			"name, and only when exactly one technology fits. A product with several candidates is reported and\n" +
			"left out; so is one with none. --map holds your decisions (a JSON object, product -> technology\n" +
			"slug, or \"\" to never link it); they win over the automatic link and survive refreshes.\n" +
			"With --snapshot DIR (a directory that has products/) nothing is downloaded; give its --revision.\n\n" +
			"The source is not reviewed for redistribution, so build refuses to write unless you pass\n" +
			"--include-unreviewed, as `owf export` does; the file says so.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if registry == "" {
				return fmt.Errorf("--registry is required: the export the products are linked to")
			}
			if !includeUnreviewed {
				return fmt.Errorf("the source %s is not reviewed for redistribution: pass --include-unreviewed for internal use", lifecycle.SourceSlug)
			}
			if snapshot != "" && !fetch.ValidSHA(revision) {
				return fmt.Errorf("--snapshot needs --revision with the full commit ID of the snapshot")
			}
			if revision != "" && !fetch.ValidSHA(revision) {
				return fmt.Errorf("--revision must be a full 40-character commit ID")
			}
			rb, err := os.ReadFile(registry) //nolint:gosec // the path is the user's --registry flag
			if err != nil {
				return err
			}
			reg, err := export.Verify(rb)
			if err != nil {
				return fmt.Errorf("%s: %w", registry, err)
			}
			dec, err := readDecisions(mapFile)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			dir := snapshot
			if dir == "" {
				if branch == "" {
					branch = lifecycle.SourceBranch
				}
				sha := revision
				if sha == "" {
					if sha, err = o.git.ResolveBranch(cmd.Context(), lifecycle.SourceURL, branch); err != nil {
						return err
					}
					fmt.Fprintf(w, "%s: branch %s is at %s\n", lifecycle.SourceSlug, branch, sha)
				}
				dest := filepath.Join(cache, lifecycle.SourceSlug, sha)
				res, err := o.git.Fetch(cmd.Context(), fetch.Request{
					URL: lifecycle.SourceURL, SHA: sha, Root: cache, Dest: dest, Sparse: []string{lifecycle.Root},
				})
				if err != nil {
					return err
				}
				dir, revision = res.Path, sha
			}
			ds, err := lifecycle.Read(cmd.Context(), os.DirFS(dir))
			if err != nil {
				return err
			}
			res, err := lifecycle.Link(ds, reg.Technologies, dec)
			if err != nil {
				return err
			}
			sha := ""
			if reg.Manifest != nil {
				sha = reg.Manifest.ContentSHA256
			}
			doc := lifecycle.Build(res, revision, "unreviewed", sha, nowFunc())
			b, err := doc.JSON()
			if err != nil {
				return err
			}
			if err := schemas.ValidateLifecycle(b); err != nil {
				return fmt.Errorf("the document does not satisfy its own schema (a bug): %w", err)
			}
			if err := writeFile(out, b); err != nil {
				return err
			}
			byHow := map[string]int{}
			cycles := 0
			for _, p := range res.Products {
				byHow[p.Match]++
				cycles += len(p.Cycles)
			}
			fmt.Fprintf(w, "wrote %s: %d of %d products linked (cpe %d, name %d, map %d), %d release lines\n",
				out, len(res.Products), len(ds.Products), byHow[lifecycle.MatchCPE], byHow[lifecycle.MatchName], byHow[lifecycle.MatchMap], cycles)
			fmt.Fprintf(w, "  not linked: %d without a technology, %d ambiguous, %d ignored by decision\n",
				len(res.Unmatched), len(res.Ambiguous), len(res.Ignored))
			for _, a := range res.Ambiguous {
				fmt.Fprintf(w, "  ambiguous: %s\n", a)
			}
			for _, x := range ds.Warnings {
				fmt.Fprintf(w, "  warning: %s\n", x)
			}
			fmt.Fprintf(w, "  NOTICE: %s\n", lifecycle.Notice)
			return nil
		},
	}
	c.Flags().StringVar(&registry, "registry", "", "registry export (owf export) to link the products to")
	c.Flags().StringVarP(&out, "output", "o", "lifecycle.json", "file to write")
	c.Flags().StringVar(&snapshot, "snapshot", "", "read a local snapshot (a directory with products/) instead of downloading one")
	c.Flags().StringVar(&revision, "revision", "", "pin a full commit ID (required with --snapshot, to say which one it is)")
	c.Flags().StringVar(&branch, "branch", "", "branch to follow (default: "+lifecycle.SourceBranch+")")
	c.Flags().StringVar(&cache, "cache", defaultCache(), "snapshot cache directory (env OWF_CACHE)")
	c.Flags().StringVar(&mapFile, "map", "", "JSON file of decisions: product -> technology slug (\"\" = never link)")
	c.Flags().BoolVar(&includeUnreviewed, "include-unreviewed", false, "write although the source is not reviewed for redistribution (internal use)")
	return c
}

func readDecisions(path string) (lifecycle.Decisions, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path) //nolint:gosec // the path is the user's --map flag
	if err != nil {
		return nil, err
	}
	dec := lifecycle.Decisions{}
	if err := json.Unmarshal(b, &dec); err != nil {
		return nil, fmt.Errorf("%s: a JSON object product -> technology slug was expected: %w", path, err)
	}
	for p := range dec {
		if strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("%s: an empty product name", path)
		}
	}
	return dec, nil
}
