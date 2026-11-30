// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/matteoredaelli/open-web-fingerprints/internal/curate"
	"github.com/matteoredaelli/open-web-fingerprints/internal/domain"
)

func newFingerprintDeprecateCmd(o *options) *cobra.Command {
	var reason string
	var revert bool
	c := &cobra.Command{
		Use:   "deprecate <fingerprint-id>",
		Short: "Switch a rule off because it matches far more than its product (a reviewer decision)",
		Long: "deprecate sets the rule's status to deprecated and records your reason and the time. The matcher\n" +
			"and the scanner skip it; the rule stays in the registry with its provenance and a refresh keeps\n" +
			"the decision. Use it for a rule that cannot be corrected (a bare word, for instance), where\n" +
			"`owf fingerprint correct` would mean inventing a new rule. Use --revert to switch it on again.\n" +
			"Do not run it while an import is running.",
		Example: "  owf fingerprint deprecate fp_... --reason 'bare word \"webp\" matches any page that mentions WebP'",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := o.open(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = r.Close() }()
			id := domain.FingerprintID(args[0])
			if revert {
				if cmd.Flags().Changed("reason") {
					return fmt.Errorf("--revert takes no --reason")
				}
				f, err := curate.RestoreFingerprint(cmd.Context(), r, id)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s: active again\n", f.ID)
				return nil
			}
			f, err := curate.DeprecateFingerprint(cmd.Context(), r, id, reason, time.Now())
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s: deprecated (%s)\n", f.ID, f.Deprecation.Reason)
			return nil
		},
	}
	c.Flags().StringVar(&reason, "reason", "", "why (required)")
	c.Flags().BoolVar(&revert, "revert", false, "switch the rule on again")
	return c
}
