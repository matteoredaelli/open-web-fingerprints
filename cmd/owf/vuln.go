// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/matteoredaelli/open-web-fingerprints/internal/export"
	"github.com/matteoredaelli/open-web-fingerprints/internal/vuln"
	"github.com/matteoredaelli/open-web-fingerprints/schemas"
)

func newVulnCmd(o *options) *cobra.Command {
	c := &cobra.Command{
		Use:   "vuln",
		Short: "Published advisories (CVE) for the versions of the technologies, from your own feeds",
		Long: "The vulnerabilities file is a dataset of its own, written next to a registry export: for each CPE\n" +
			"vendor and product of the registry, the advisories a feed lists, with the affected versions. The project\n" +
			"ships no feed: you download them. `owfscan scan --vulns` looks up the version it detected.\n" +
			"An advisory that lists a version does not mean that a site is vulnerable (see the notice in the file).",
	}
	c.AddCommand(newVulnBuildCmd(o))
	return c
}

func newVulnBuildCmd(_ *options) *cobra.Command {
	var registry, nvd, kev, out string
	var includeUnreviewed bool
	c := &cobra.Command{
		Use:   "build --registry registry.json --nvd DIR [--kev FILE] [-o vulnerabilities.json]",
		Short: "Read NVD (and CISA KEV) files and write vulnerabilities.json for the products of a registry export",
		Long: "build reads the NVD CVE API 2.0 files in --nvd (a directory of .json or .json.gz files: API pages\n" +
			"or the yearly feed files) and keeps the advisories of the CPE vendor and product pairs that the\n" +
			"registry's technologies have. With --kev (the CISA catalog, JSON) the CVEs it lists are flagged.\n" +
			"Nothing is downloaded. Rejected CVEs are dropped. An advisory with no usable version range is dropped\n" +
			"and counted.\n\n" +
			"The feeds are not reviewed for redistribution, so build refuses to write unless you pass\n" +
			"--include-unreviewed, as `owf export` does; the file says so.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if registry == "" || nvd == "" {
				return fmt.Errorf("--registry (the export the products come from) and --nvd (a directory of NVD files) are required")
			}
			if !includeUnreviewed {
				return fmt.Errorf("the feeds are not reviewed for redistribution: pass --include-unreviewed for internal use")
			}
			rb, err := os.ReadFile(registry) //nolint:gosec // the path is the user's --registry flag
			if err != nil {
				return err
			}
			reg, err := export.Verify(rb)
			if err != nil {
				return fmt.Errorf("%s: %w", registry, err)
			}
			wanted := vuln.WantedProducts(reg.Technologies)
			ds, err := vuln.ReadNVD(cmd.Context(), os.DirFS(nvd), wanted)
			if err != nil {
				return fmt.Errorf("%s: %w", nvd, err)
			}
			var k *vuln.KEVInput
			if kev != "" {
				kb, err := os.ReadFile(kev) //nolint:gosec // the path is the user's --kev flag
				if err != nil {
					return err
				}
				ids, date, err := vuln.ReadKEV(kb)
				if err != nil {
					return fmt.Errorf("%s: %w", kev, err)
				}
				sum := sha256.Sum256(kb)
				k = &vuln.KEVInput{IDs: ids, Date: date, SHA256: hex.EncodeToString(sum[:])}
			}
			sha := ""
			if reg.Manifest != nil {
				sha = reg.Manifest.ContentSHA256
			}
			doc := vuln.Build(ds, k, sha, "unreviewed", nowFunc())
			b, err := doc.JSON()
			if err != nil {
				return err
			}
			if err := schemas.ValidateVulnerabilities(b); err != nil {
				return fmt.Errorf("the document does not satisfy its own schema (a bug): %w", err)
			}
			if err := writeFile(out, b); err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			exploited := 0
			for _, p := range doc.Products {
				for _, a := range p.Advisories {
					if a.KnownExploited {
						exploited++
					}
				}
			}
			fmt.Fprintf(w, "wrote %s: %d advisories for %d of the registry's %d products (from %d CVEs in %d files)\n",
				out, ds.Kept, len(doc.Products), len(wanted), ds.CVEs, ds.Files)
			fmt.Fprintf(w, "  dropped: %d rejected, %d not about a product of the registry, or with no usable version range\n", ds.Rejected, ds.Skipped)
			if k != nil {
				fmt.Fprintf(w, "  KEV (%s): %d of the advisories are in the catalog\n", k.Date, exploited)
			}
			for _, x := range ds.Warnings {
				fmt.Fprintf(w, "  warning: %s\n", x)
			}
			fmt.Fprintf(w, "  NOTICE: %s\n", vuln.Notice)
			return nil
		},
	}
	c.Flags().StringVar(&registry, "registry", "", "registry export (owf export) whose products to keep")
	c.Flags().StringVar(&nvd, "nvd", "", "directory of NVD CVE API 2.0 files (.json, .json.gz)")
	c.Flags().StringVar(&kev, "kev", "", "CISA KEV catalog (JSON) to flag known exploited CVEs")
	c.Flags().StringVarP(&out, "output", "o", "vulnerabilities.json", "file to write")
	c.Flags().BoolVar(&includeUnreviewed, "include-unreviewed", false, "write although the feeds are not reviewed for redistribution (internal use)")
	return c
}
