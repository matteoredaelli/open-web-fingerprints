// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package schemas

import (
	"bytes"
	_ "embed"
	"fmt"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed validation-cases.schema.json
var casesSchema []byte

const casesURL = "https://github.com/matteoredaelli/open-web-fingerprints/schemas/validation-cases.schema.json"

// CasesSchema returns the raw JSON Schema of validation case files.
func CasesSchema() []byte { return append([]byte(nil), casesSchema...) }

// ValidateCases validates a validation case file against its schema.
func ValidateCases(doc []byte) error {
	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(casesSchema))
	if err != nil {
		return fmt.Errorf("parse schema: %w", err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(casesURL, schemaDoc); err != nil {
		return fmt.Errorf("add schema: %w", err)
	}
	sch, err := c.Compile(casesURL)
	if err != nil {
		return fmt.Errorf("compile schema: %w", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return fmt.Errorf("parse document: %w", err)
	}
	if err := sch.Validate(inst); err != nil {
		return fmt.Errorf("validate: %w", err)
	}
	return nil
}

//go:embed scan-result.schema.json
var scanSchema []byte

const scanURL = "https://github.com/matteoredaelli/open-web-fingerprints/schemas/scan-result.schema.json"

// ScanResultSchema returns the raw JSON Schema of a scan result.
func ScanResultSchema() []byte { return append([]byte(nil), scanSchema...) }

// ValidateScanResult validates a scan result document against its schema.
func ValidateScanResult(doc []byte) error {
	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(scanSchema))
	if err != nil {
		return fmt.Errorf("parse schema: %w", err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(scanURL, schemaDoc); err != nil {
		return fmt.Errorf("add schema: %w", err)
	}
	sch, err := c.Compile(scanURL)
	if err != nil {
		return fmt.Errorf("compile schema: %w", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return fmt.Errorf("parse document: %w", err)
	}
	if err := sch.Validate(inst); err != nil {
		return fmt.Errorf("validate: %w", err)
	}
	return nil
}

//go:embed stats.schema.json
var statsSchema []byte

const statsURL = "https://github.com/matteoredaelli/open-web-fingerprints/schemas/stats.schema.json"

// StatsSchema returns the raw JSON Schema of the statistics document.
func StatsSchema() []byte { return append([]byte(nil), statsSchema...) }

// ValidateStats validates a statistics document against its schema.
func ValidateStats(doc []byte) error {
	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(statsSchema))
	if err != nil {
		return fmt.Errorf("parse schema: %w", err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(statsURL, schemaDoc); err != nil {
		return fmt.Errorf("add schema: %w", err)
	}
	sch, err := c.Compile(statsURL)
	if err != nil {
		return fmt.Errorf("compile schema: %w", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return fmt.Errorf("parse document: %w", err)
	}
	if err := sch.Validate(inst); err != nil {
		return fmt.Errorf("validate: %w", err)
	}
	return nil
}

//go:embed lifecycle.schema.json
var lifecycleSchema []byte

const lifecycleURL = "https://github.com/matteoredaelli/open-web-fingerprints/schemas/lifecycle.schema.json"

// LifecycleSchema returns the raw JSON Schema of a lifecycle document.
func LifecycleSchema() []byte { return append([]byte(nil), lifecycleSchema...) }

// ValidateLifecycle validates a lifecycle document (`owf lifecycle build`) against its schema.
func ValidateLifecycle(doc []byte) error {
	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(lifecycleSchema))
	if err != nil {
		return fmt.Errorf("parse schema: %w", err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(lifecycleURL, schemaDoc); err != nil {
		return fmt.Errorf("add schema: %w", err)
	}
	sch, err := c.Compile(lifecycleURL)
	if err != nil {
		return fmt.Errorf("compile schema: %w", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return fmt.Errorf("parse document: %w", err)
	}
	if err := sch.Validate(inst); err != nil {
		return fmt.Errorf("validate: %w", err)
	}
	return nil
}

//go:embed vulnerabilities.schema.json
var vulnerabilitiesSchema []byte

const vulnerabilitiesURL = "https://github.com/matteoredaelli/open-web-fingerprints/schemas/vulnerabilities.schema.json"

// VulnerabilitiesSchema returns the raw JSON Schema of a vulnerabilities document.
func VulnerabilitiesSchema() []byte { return append([]byte(nil), vulnerabilitiesSchema...) }

// ValidateVulnerabilities validates a vulnerabilities document (`owf vuln build`) against its schema.
func ValidateVulnerabilities(doc []byte) error {
	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(vulnerabilitiesSchema))
	if err != nil {
		return fmt.Errorf("parse schema: %w", err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(vulnerabilitiesURL, schemaDoc); err != nil {
		return fmt.Errorf("add schema: %w", err)
	}
	sch, err := c.Compile(vulnerabilitiesURL)
	if err != nil {
		return fmt.Errorf("compile schema: %w", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return fmt.Errorf("parse document: %w", err)
	}
	if err := sch.Validate(inst); err != nil {
		return fmt.Errorf("validate: %w", err)
	}
	return nil
}
