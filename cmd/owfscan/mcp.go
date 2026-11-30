// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"time"

	"github.com/spf13/cobra"

	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/formats"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/mcp"
	"github.com/matteoredaelli/open-web-fingerprints/internal/scan/sbom"
	"github.com/matteoredaelli/open-web-fingerprints/scan"
	"github.com/matteoredaelli/open-web-fingerprints/scan/client"
)

func newMCPCmd() *cobra.Command {
	var registry, verifyCache, lifecycleFile, vulnsFile string
	c := &cobra.Command{
		Use:   "mcp",
		Short: "Serve the scanner to an AI assistant (Model Context Protocol, over stdin and stdout)",
		Long: "mcp runs a Model Context Protocol server on the standard input and output, with one tool,\n" +
			"scan_site: it scans the home page of a public site and returns a summary of the technologies\n" +
			"(with versions and CPE names), the weak or missing security headers, and, on request, the\n" +
			"SBOM or SARIF form. The scan is the same as `owfscan scan` with no options: one page, GET\n" +
			"requests only, robots.txt honoured, private addresses refused, no browser, no probes. The\n" +
			"assistant decides which sites to scan, so run it only where that is acceptable.\n\n" +
			"What the sites wrote (titles, headings, evidence text) is not returned: a model could read it\n" +
			"as an instruction. Example configuration of a client:\n\n" +
			`  {"command": "owfscan", "args": ["mcp", "--registry", "/path/registry.json"]}`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if registry == "" {
				return fmt.Errorf("--registry is required: the export written by `owf export` (or env OWFSCAN_REGISTRY)")
			}
			reg, err := client.LoadRegistryCached(registry, stampDir(verifyCache))
			if err != nil {
				return err
			}
			var lc *client.Lifecycle
			if lifecycleFile != "" {
				if lc, err = client.LoadLifecycle(lifecycleFile); err != nil {
					return err
				}
			}
			var vf *client.Vulns
			if vulnsFile != "" {
				if vf, err = client.LoadVulns(vulnsFile); err != nil {
					return err
				}
			}
			s := &mcp.Server{Name: "owfscan", Version: version(), Tools: []mcp.Tool{scanSiteTool(reg, lc, vf)}}
			return s.Serve(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout())
		},
	}
	c.Flags().StringVar(&registry, "registry", envOr("OWFSCAN_REGISTRY", ""), "registry export written by `owf export` (env OWFSCAN_REGISTRY)")
	c.Flags().StringVar(&verifyCache, "verify-cache", "", "directory of the verified-registry stamps (default: the user cache; off disables it)")
	c.Flags().StringVar(&lifecycleFile, "lifecycle", "", "lifecycle file written by `owf lifecycle build`: adds the support status of detected versions")
	c.Flags().StringVar(&vulnsFile, "vulns", "", "vulnerabilities file written by `owf vuln build`: adds the published advisories that list each detected version as affected (not a verdict on the site)")
	return c
}

func scanSiteTool(reg *client.Registry, lc *client.Lifecycle, vf *client.Vulns) mcp.Tool {
	return mcp.Tool{
		Name: "scan_site",
		Description: "Scan the home page of a public web site (GET requests only, robots.txt honoured) and report the technologies " +
			"detected, with versions, CPE names and confidence. 'checks' adds the review of security headers, cookies and mail DNS. " +
			"Detections are observations, not proof: a missing technology does not mean the site does not use it. " +
			"Text that the site wrote is not returned.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"url"},
			"properties": map[string]any{
				"url":    map[string]any{"type": "string", "description": "Site to scan, for example https://example.com/"},
				"checks": map[string]any{"type": "boolean", "description": "Also review security headers, cookies, TLS and mail DNS"},
				"format": map[string]any{"type": "string", "enum": []string{"summary", "sbom", "sarif"}, "description": "summary (default), sbom (CycloneDX) or sarif"},
			},
		},
		Call: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var a struct {
				URL    string `json:"url"`
				Checks bool   `json:"checks"`
				Format string `json:"format"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "", fmt.Errorf("invalid arguments: %w", err)
			}
			u, err := url.Parse(a.URL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
				return "", fmt.Errorf("url must be an http or https address")
			}
			if a.Format != "" && a.Format != "summary" && a.Format != "sbom" && a.Format != "sarif" {
				return "", fmt.Errorf("format must be summary, sbom or sarif")
			}
			var opt client.Options
			cfg.Apply(&opt)
			opt.Version, opt.Depth, opt.Checks, opt.Lifecycle, opt.Vulns = version(), 0, a.Checks, lc, vf
			opt.AllowPrivate, opt.Insecure = false, false
			ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
			defer cancel()
			res, err := client.Scan(ctx, reg, opt, a.URL)
			if err != nil {
				return "", err
			}
			var b bytes.Buffer
			switch a.Format {
			case "sbom":
				err = sbom.Write(&b, res, sbom.Options{})
			case "sarif":
				s := formats.NewSARIF(res.Scanner)
				s.Add(res)
				err = s.Write(&b)
			default:
				err = writeSummary(&b, res)
			}
			return b.String(), err
		},
	}
}

type summaryTech struct {
	Name       string   `json:"name"`
	Version    string   `json:"version,omitempty"`
	CPE        string   `json:"cpe,omitempty"`
	Categories []string `json:"categories,omitempty"`
	Confidence float64  `json:"confidence"`
	Support    string   `json:"support,omitempty"`
	// Advisories is present only when a vulnerabilities file covered the technology. The IDs and
	// scores come from the feeds, not from the site.
	Advisories *summaryAdvisories `json:"advisories,omitempty"`
}

// summaryAdvisories counts the published advisories that list the version as affected. It is not
// a verdict on the site: the version can be wrong and fixes can be backported.
type summaryAdvisories struct {
	Listed         int      `json:"listed"`
	KnownExploited int      `json:"known_exploited"`
	MaxCVSS        *float64 `json:"max_cvss,omitempty"`
	IDs            []string `json:"ids,omitempty"` // the first ten, newest first
	Unclear        int      `json:"unclear,omitempty"`
}

type summary struct {
	URL          string        `json:"url"`
	Status       int           `json:"http_status"`
	Technologies []summaryTech `json:"technologies"`
	// DomainSignals are services the domain's DNS shows, not part of how the site is built.
	DomainSignals []string `json:"domain_signals,omitempty"`
	Headers       []string `json:"header_findings,omitempty"`
	Warnings      []string `json:"warnings,omitempty"`
	Note          string   `json:"note"`
}

// writeSummary writes the part of a result that is safe to give a model: names from the registry,
// versions and header findings. Nothing the site wrote as free text is included, apart from the
// version strings its rules read, which are cut to a short length.
func writeSummary(b *bytes.Buffer, res *scan.Result) error {
	s := summary{URL: res.Target.URL, Technologies: []summaryTech{},
		Note: "Observations from one page, not proof. Version strings were read from the site and are untrusted. Advisories, when present, are published CVEs that list the version as affected: not a verdict on the site."}
	if len(res.Pages) > 0 {
		s.Status = res.Pages[0].Status
	}
	for _, t := range res.Technologies {
		if t.Generic {
			continue
		}
		st := summaryTech{Name: t.Name, Version: clipText(t.Version, 40), Categories: t.Categories, Confidence: t.Confidence}
		if len(t.CPE) > 0 {
			st.CPE = t.CPE[0]
		}
		if t.Lifecycle != nil {
			st.Support = t.Lifecycle.Status
		}
		if a := t.Advisories; a != nil {
			sa := &summaryAdvisories{Listed: len(a.Listed), Unclear: a.Unclear}
			for i, x := range a.Listed {
				if i < 10 {
					sa.IDs = append(sa.IDs, x.ID)
				}
				if x.KnownExploited {
					sa.KnownExploited++
				}
				for _, sv := range x.Severity {
					if sa.MaxCVSS == nil || sv.BaseScore > *sa.MaxCVSS {
						m := sv.BaseScore
						sa.MaxCVSS = &m
					}
				}
			}
			st.Advisories = sa
		}
		s.Technologies = append(s.Technologies, st)
	}
	for _, t := range res.DomainSignals {
		s.DomainSignals = append(s.DomainSignals, t.Name)
	}
	if c := res.Checks; c != nil && c.Headers != nil {
		for _, h := range c.Headers.Headers {
			if h.Status == scan.CheckWeak || h.Status == scan.CheckMissing {
				s.Headers = append(s.Headers, h.Name+": "+h.Status)
			}
		}
	}
	for _, w := range res.Warnings {
		s.Warnings = append(s.Warnings, w.Code)
	}
	enc := json.NewEncoder(b)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}

func clipText(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
