// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/sbom"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
	"github.com/matteoredaelli/open-web-fingerprints/schemas"
)

func newSBOMCmd() *cobra.Command {
	var out string
	var generic bool
	c := &cobra.Command{
		Use:   "sbom <result.json | ->",
		Short: "Write the technologies of a scan result as a CycloneDX 1.5 document",
		Long: "sbom turns a scan result into a CycloneDX bill of materials: one component per detected\n" +
			"technology, with its vendor, version and CPE name, and the confidence and sources as properties.\n" +
			"It is made from the file alone; nothing is fetched. It lists what the scan saw from outside,\n" +
			"so it is not a complete inventory, and it says nothing about vulnerabilities: give the CPE\n" +
			"names to a tool that does. Generic signals (page features) are left out unless --generic.\n\n" +
			"  owfscan scan example.com --registry registry.json --json > example.json\n" +
			"  owfscan sbom example.json -o example.cdx.json",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			in := io.Reader(cmd.InOrStdin())
			if args[0] != "-" {
				f, err := os.Open(args[0]) //nolint:gosec // the user names the file
				if err != nil {
					return err
				}
				defer func() { _ = f.Close() }()
				in = f
			}
			b, err := io.ReadAll(io.LimitReader(in, 64<<20))
			if err != nil {
				return err
			}
			if err := schemas.ValidateScanResult(b); err != nil {
				return fmt.Errorf("%s is not a scan result: %w", args[0], err)
			}
			var res scan.Result
			if err := json.Unmarshal(b, &res); err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if out != "" && out != "-" {
				f, err := os.Create(out) //nolint:gosec // the user names the file
				if err != nil {
					return err
				}
				defer func() { _ = f.Close() }()
				w = f
			}
			return sbom.Write(w, &res, sbom.Options{IncludeGeneric: generic})
		},
	}
	c.Flags().StringVarP(&out, "output", "o", "", "file to write (default: the standard output)")
	c.Flags().BoolVar(&generic, "generic", false, "include generic signals (HTML5, Open Graph, ...)")
	return c
}
