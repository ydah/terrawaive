package terrawaive

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func BuildReport(repository string, exceptions []ExceptionRecord, violations []PolicyViolation, diff DiffReport, config Config, failOn []string) Report {
	if diff.Added == nil {
		diff.Added = []ExceptionRecord{}
	}
	if diff.Removed == nil {
		diff.Removed = []ExceptionRecord{}
	}
	if diff.Modified == nil {
		diff.Modified = []ModifiedRecord{}
	}
	return Report{
		SchemaVersion: "1.0",
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Repository:    repository,
		Summary:       buildSummary(exceptions, violations, config, failOn),
		Exceptions:    exceptions,
		Violations:    violations,
		Diff:          diff,
	}
}

func buildSummary(exceptions []ExceptionRecord, violations []PolicyViolation, config Config, failOn []string) Summary {
	summary := Summary{ExceptionsTotal: len(exceptions)}
	for _, record := range exceptions {
		switch record.Status {
		case "active":
			summary.Active++
		case "expired":
			summary.Expired++
		case "invalid":
			summary.Invalid++
		case "stale":
			summary.Stale++
		}
	}
	for _, violation := range violations {
		if IsBlocking(violation, config, failOn) {
			summary.ViolationsBlock++
		} else {
			summary.ViolationsWarning++
		}
	}
	return summary
}

func RenderJSON(report Report) string {
	data, _ := json.MarshalIndent(report, "", "  ")
	return string(data) + "\n"
}

func RenderMarkdown(report Report, config Config) string {
	blocked := report.Summary.ViolationsBlock > 0
	status := "PASSED"
	if blocked {
		status = "BLOCKED"
	}
	lines := []string{
		"## Policy Exception Audit",
		"",
		fmt.Sprintf("Conclusion: **%s**", status),
		"",
		fmt.Sprintf("Exceptions: %d / Blocking violations: %d / Warnings: %d", report.Summary.ExceptionsTotal, report.Summary.ViolationsBlock, report.Summary.ViolationsWarning),
		"",
	}
	if len(report.FindingMatches) > 0 || report.ScannerResults.FindingsTotal > 0 {
		lines = append(lines, fmt.Sprintf("Scanner findings: %d / Matched exceptions: %d / Unmatched findings: %d", report.ScannerResults.FindingsTotal, report.ScannerResults.MatchedExceptions, report.ScannerResults.UnmatchedFindings), "")
	}
	if len(report.Violations) == 0 {
		lines = append(lines, "No policy violations found.")
		return strings.Join(lines, "\n") + "\n"
	}
	lines = append(lines, "| type | scanner | rule | file | owner | expires | action |")
	lines = append(lines, "|---|---|---|---|---|---|---|")
	maxRows := config.Report.MarkdownMaxRows
	if maxRows <= 0 {
		maxRows = 100
	}
	exceptions := map[string]ExceptionRecord{}
	for _, record := range report.Exceptions {
		exceptions[record.ID] = record
	}
	for index, violation := range report.Violations {
		if index >= maxRows {
			break
		}
		record := exceptions[violation.ExceptionID]
		lines = append(lines, fmt.Sprintf("| %s | %s | %s | %s:%d | %s | %s | %s |",
			escapePipe(violation.Type), escapePipe(record.Scanner), escapePipe(record.RuleID),
			escapePipe(violation.FilePath), violation.Line, escapePipe(emptyDash(record.Owner)),
			escapePipe(emptyDash(record.ExpiresAt)), escapePipe(violation.Remediation)))
	}
	return strings.Join(lines, "\n") + "\n"
}

func emptyDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func escapePipe(value string) string {
	return strings.ReplaceAll(value, "|", "\\|")
}

func RenderCSV(report Report) string {
	lines := []string{csvLine([]string{"id", "scanner", "rule_id", "severity", "status", "scope", "file", "line", "terraform_address", "owner", "ticket", "expires_at", "reason", "fingerprint"})}
	for _, record := range report.Exceptions {
		lines = append(lines, csvLine([]string{
			record.ID, record.Scanner, record.RuleID, record.Severity, record.Status, record.Scope,
			record.FilePath, fmt.Sprint(record.StartLine), record.TerraformAddress, record.Owner,
			record.Ticket, record.ExpiresAt, record.Reason, record.Fingerprint,
		}))
	}
	return strings.Join(lines, "")
}

func RenderSARIF(report Report) string {
	type sarifResult struct {
		RuleID    string            `json:"ruleId"`
		Level     string            `json:"level"`
		Message   map[string]string `json:"message"`
		Locations []map[string]any  `json:"locations"`
	}
	results := []sarifResult{}
	for _, violation := range report.Violations {
		level := "warning"
		if violation.Severity == "critical" || violation.Severity == "high" {
			level = "error"
		}
		results = append(results, sarifResult{
			RuleID:  violation.Type,
			Level:   level,
			Message: map[string]string{"text": violation.Message + " " + violation.Remediation},
			Locations: []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]string{"uri": violation.FilePath},
					"region":           map[string]int{"startLine": violation.Line},
				},
			}},
		})
	}
	sarif := map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []map[string]any{{
			"tool":    map[string]any{"driver": map[string]any{"name": "terrawaive"}},
			"results": results,
		}},
	}
	data, _ := json.MarshalIndent(sarif, "", "  ")
	return string(data) + "\n"
}

func RenderReport(report Report, format string, config Config) (string, error) {
	switch format {
	case "json":
		return RenderJSON(report), nil
	case "markdown", "md":
		return RenderMarkdown(report, config), nil
	case "csv":
		return RenderCSV(report), nil
	case "sarif":
		return RenderSARIF(report), nil
	default:
		return "", fmt.Errorf("unsupported format: %s", format)
	}
}

func formatExtension(format string) string {
	if format == "markdown" {
		return "md"
	}
	return format
}

func WriteReports(report Report, formats []string, outPath string, config Config) ([]string, error) {
	if len(formats) == 0 {
		formats = []string{"json"}
	}
	if outPath == "" {
		rendered, err := RenderReport(report, formats[0], config)
		if err != nil {
			return nil, err
		}
		fmt.Print(rendered)
		return nil, nil
	}
	written := []string{}
	ext := strings.TrimPrefix(filepath.Ext(outPath), ".")
	if len(formats) == 1 && ext != "" {
		rendered, err := RenderReport(report, formats[0], config)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(outPath, []byte(rendered), 0o644); err != nil {
			return nil, err
		}
		return []string{outPath}, nil
	}
	directory := outPath
	baseName := "report"
	if ext != "" {
		directory = filepath.Dir(outPath)
		baseName = strings.TrimSuffix(filepath.Base(outPath), filepath.Ext(outPath))
	}
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return nil, err
	}
	for _, format := range formats {
		rendered, err := RenderReport(report, format, config)
		if err != nil {
			return nil, err
		}
		path := filepath.Join(directory, baseName+"."+formatExtension(format))
		if err := os.WriteFile(path, []byte(rendered), 0o644); err != nil {
			return nil, err
		}
		written = append(written, path)
	}
	return written, nil
}
