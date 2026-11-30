// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/batch"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/formats"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
	"github.com/matteoredaelli/open-web-fingerprints/schemas"
)

const exportLong = "Formats: csv (one row per detected technology: domain, technology, version, CPE, categories,\n" +
	"confidence, sources, lifecycle status), sarif (SARIF 2.1.0: weak or missing headers, cookie issues,\n" +
	"http:// that does not lead to https, release lines past their end of life) and, for a batch, jsonl\n" +
	"(one scan result per line). The findings are observations with the usual recommendation, not\n" +
	"vulnerabilities, and the CSV and SARIF carry text that the sites wrote: spreadsheet formulas are\n" +
	"neutralised, but treat the files as untrusted data. Generic signals (page features) are left\n" +
	"out of the CSV unless --generic."

// exportFlags are the options that choose what an export keeps and how a CSV looks.
type exportFlags struct {
	fields, sortBy, minHealth, lifecycle string
	tech, category                       []string
	statuses                             []int
	hasVersion, withAdvisories, kev      bool
	minConfidence, minCVSS               float64
}

func (e *exportFlags) bind(c *cobra.Command, batch bool) {
	c.Flags().StringVar(&e.fields, "fields", "", "csv: columns to write, comma separated (default: "+strings.Join(formats.CSVHeader, ",")+"; also: "+strings.Join(extraFields(), ", ")+")")
	c.Flags().StringVar(&e.sortBy, "sort", "domain", "csv: order of the rows: domain, technology, cvss (highest feed CVSS first) or kev (most CVEs in CISA KEV first, then CVSS). An ordering by values in the columns, not a measure of security")
	c.Flags().StringArrayVar(&e.tech, "tech", nil, "keep only this technology (name or slug, repeatable)")
	c.Flags().StringArrayVar(&e.category, "category", nil, "keep only technologies in this category (repeatable)")
	c.Flags().BoolVar(&e.hasVersion, "has-version", false, "keep only technologies with a detected version")
	c.Flags().Float64Var(&e.minConfidence, "min-confidence", 0, "keep only technologies with at least this confidence (0 to 1)")
	c.Flags().StringVar(&e.minHealth, "min-health", "", "keep only technologies with a rule at least this healthy: broken, degraded, unknown, ok")
	c.Flags().StringVar(&e.lifecycle, "lifecycle-status", "", "keep only technologies whose release line is supported, security_only or eol (needs --lifecycle when scanned)")
	c.Flags().BoolVar(&e.withAdvisories, "with-advisories", false, "keep only technologies that have a listed advisory (needs --vulns when scanned)")
	c.Flags().BoolVar(&e.kev, "kev", false, "keep only technologies with an advisory that CISA KEV lists")
	c.Flags().Float64Var(&e.minCVSS, "min-cvss", 0, "keep only technologies with an advisory whose feed base score is at least this (0 to 10)")
	if batch {
		c.Flags().IntSliceVar(&e.statuses, "http-status", nil, "keep only sites whose first page had this HTTP status (repeatable)")
	}
}

func extraFields() []string {
	var out []string
	for _, f := range formats.FieldNames() {
		if len(f) > 0 && !sliceHas(formats.CSVHeader, f) {
			out = append(out, f)
		}
	}
	return out
}

func sliceHas(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (e *exportFlags) filter() (formats.Filter, error) {
	f := formats.Filter{
		Tech: e.tech, Category: e.category, HasVersion: e.hasVersion, MinConfidence: e.minConfidence,
		MinHealth: e.minHealth, Lifecycle: e.lifecycle, WithAdvisories: e.withAdvisories, KEV: e.kev, MinCVSS: e.minCVSS,
	}
	return f, f.Check()
}

func (e *exportFlags) status(code int) bool {
	if len(e.statuses) == 0 {
		return true
	}
	for _, s := range e.statuses {
		if s == code {
			return true
		}
	}
	return false
}

func newExportCmd() *cobra.Command {
	var out, format string
	var generic bool
	var ef exportFlags
	c := &cobra.Command{
		Use:   "export <result.json | ->",
		Short: "Write a scan result as CSV or SARIF",
		Long:  "export converts one scan result (owfscan scan --json) into a format other tools read. It is made from the file alone; nothing is fetched.\n\n" + exportLong,
		Args:  cobra.ExactArgs(1),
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
			flt, err := ef.filter()
			if err != nil {
				return err
			}
			fields, err := formats.ParseFields(ef.fields)
			if err != nil {
				return err
			}
			w, closeFn, err := openOut(cmd, out)
			if err != nil {
				return err
			}
			defer closeFn()
			switch format {
			case "csv":
				tb, err := formats.NewTable(csv.NewWriter(w), fields, flt, ef.sortBy, generic)
				if err != nil {
					return err
				}
				if err := tb.Add(res.Target.Host, firstStatus(&res), &res); err != nil {
					return err
				}
				return tb.Close()
			case "sarif":
				s := formats.NewSARIF(res.Scanner)
				if flt.Site(&res) {
					s.Add(&res)
				}
				return s.Write(w)
			}
			return fmt.Errorf("--format must be csv or sarif")
		},
	}
	c.Flags().StringVarP(&out, "output", "o", "", "file to write (default: the standard output)")
	c.Flags().StringVar(&format, "format", "csv", "csv or sarif")
	c.Flags().BoolVar(&generic, "generic", false, "csv: include generic signals")
	ef.bind(c, false)
	return c
}

func newBatchExportCmd() *cobra.Command {
	var db, out, format string
	var generic bool
	var ef exportFlags
	c := &cobra.Command{
		Use:   "export",
		Short: "Write the results of a batch as CSV, JSONL or SARIF",
		Long:  "export reads the sites of a batch that were scanned and writes them in one file.\n\n" + exportLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if format != "csv" && format != "jsonl" && format != "sarif" {
				return fmt.Errorf("--format must be csv, jsonl or sarif")
			}
			flt, err := ef.filter()
			if err != nil {
				return err
			}
			fields, err := formats.ParseFields(ef.fields)
			if err != nil {
				return err
			}
			st, err := batch.Open(cmd.Context(), db)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			w, closeFn, err := openOut(cmd, out)
			if err != nil {
				return err
			}
			defer closeFn()
			var table *formats.Table
			var sarif *formats.SARIF
			switch format {
			case "csv":
				if table, err = formats.NewTable(csv.NewWriter(w), fields, flt, ef.sortBy, generic); err != nil {
					return err
				}
			case "sarif":
				sarif = formats.NewSARIF(version())
			}
			n := 0
			err = st.EachDone(cmd.Context(), func(domain string, status int, b []byte) error {
				if !ef.status(status) {
					return nil
				}
				if format == "jsonl" && !flt.Active() {
					n++
					var buf bytes.Buffer
					if err := json.Compact(&buf, b); err != nil {
						return fmt.Errorf("%s: %w", domain, err)
					}
					buf.WriteByte('\n')
					_, err := w.Write(buf.Bytes())
					return err
				}
				var res scan.Result
				if err := json.Unmarshal(b, &res); err != nil {
					return fmt.Errorf("%s: %w", domain, err)
				}
				if !flt.Site(&res) {
					return nil
				}
				n++
				switch format {
				case "sarif":
					sarif.Add(&res)
					return nil
				case "jsonl":
					var buf bytes.Buffer
					if err := json.Compact(&buf, b); err != nil {
						return fmt.Errorf("%s: %w", domain, err)
					}
					buf.WriteByte('\n')
					_, err := w.Write(buf.Bytes())
					return err
				}
				return table.Add(domain, status, &res)
			})
			if err != nil {
				return err
			}
			switch format {
			case "csv":
				err = table.Close()
			case "sarif":
				err = sarif.Write(w)
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "%d sites\n", n)
			return err
		},
	}
	c.Flags().StringVar(&db, "db", "batch.db", "the SQLite file of batch run")
	c.Flags().StringVarP(&out, "output", "o", "", "file to write (default: the standard output)")
	c.Flags().StringVar(&format, "format", "csv", "csv, jsonl or sarif")
	c.Flags().BoolVar(&generic, "generic", false, "csv: include generic signals")
	ef.bind(c, true)
	return c
}

// openOut returns the writer for -o (the standard output when empty or "-") and its closer.
func openOut(cmd *cobra.Command, out string) (io.Writer, func(), error) {
	if out == "" || out == "-" {
		return cmd.OutOrStdout(), func() {}, nil
	}
	f, err := os.Create(out) //nolint:gosec // the user names the file
	if err != nil {
		return nil, nil, err
	}
	return f, func() { _ = f.Close() }, nil
}

func firstStatus(res *scan.Result) int {
	if len(res.Pages) > 0 {
		return res.Pages[0].Status
	}
	return 0
}
