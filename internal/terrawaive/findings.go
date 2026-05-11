package terrawaive

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

func severityFromLevel(level string) string {
	normalized := strings.ToLower(level)
	switch normalized {
	case "error":
		return "high"
	case "warning":
		return "medium"
	case "note":
		return "low"
	case "critical", "high", "medium", "low", "info":
		return normalized
	default:
		return "unknown"
	}
}

func inferScanner(sourcePath string, parsed map[string]any) string {
	name := filepath.Base(sourcePath)
	if runs, ok := parsed["runs"].([]any); ok && len(runs) > 0 {
		run, _ := runs[0].(map[string]any)
		tool, _ := run["tool"].(map[string]any)
		driver, _ := tool["driver"].(map[string]any)
		if driverName, ok := driver["name"].(string); ok {
			name = driverName
		}
	}
	normalized := strings.ToLower(name)
	switch {
	case strings.Contains(normalized, "checkov"):
		return "checkov"
	case strings.Contains(normalized, "trivy"):
		return "trivy"
	case strings.Contains(normalized, "tfsec"):
		return "tfsec"
	case strings.Contains(normalized, "tflint"):
		return "tflint"
	case strings.Contains(normalized, "conftest"), strings.Contains(normalized, "opa"):
		return "opa"
	default:
		return "custom"
	}
}

func findingPath(value any) string {
	return normalizePath(strings.TrimPrefix(strings.TrimPrefix(asString(value), "file://"), "./"))
}

func asString(value any) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	return strings.TrimSpace(strings.Trim(strings.ReplaceAll(strings.TrimSpace(strings.TrimSpace(strings.TrimSpace(""))), "\n", " "), "\""))
}

func asInt(value any) int {
	if number, ok := value.(float64); ok {
		return int(number)
	}
	if number, ok := value.(int); ok {
		return number
	}
	return 0
}

func parseSarif(sourcePath string, parsed map[string]any) []Finding {
	findings := []Finding{}
	runs, _ := parsed["runs"].([]any)
	for _, runValue := range runs {
		run, _ := runValue.(map[string]any)
		scanner := inferScanner(sourcePath, map[string]any{"runs": []any{run}})
		results, _ := run["results"].([]any)
		for _, resultValue := range results {
			result, _ := resultValue.(map[string]any)
			ruleID := asString(result["ruleId"])
			locations, _ := result["locations"].([]any)
			for _, locationValue := range locations {
				location, _ := locationValue.(map[string]any)
				physical, _ := location["physicalLocation"].(map[string]any)
				artifact, _ := physical["artifactLocation"].(map[string]any)
				region, _ := physical["region"].(map[string]any)
				properties, _ := result["properties"].(map[string]any)
				findings = append(findings, Finding{
					Scanner:         scanner,
					FindingID:       ruleID,
					RuleID:          scannerRule(scanner, ruleID),
					FilePath:        findingPath(artifact["uri"]),
					Line:            asInt(region["startLine"]),
					ResourceAddress: asString(properties["resource"]),
					Severity:        severityFromLevel(asString(result["level"])),
					Source:          sourcePath,
				})
			}
		}
	}
	return findings
}

func parseGenericFindings(sourcePath string, parsed map[string]any) []Finding {
	rawFindings, _ := parsed["findings"].([]any)
	findings := []Finding{}
	for _, value := range rawFindings {
		item, _ := value.(map[string]any)
		scanner := asString(item["scanner"])
		ruleID := asString(item["ruleId"])
		if ruleID == "" {
			ruleID = asString(item["rule_id"])
		}
		findings = append(findings, Finding{
			Scanner:         scanner,
			FindingID:       asString(item["findingId"]),
			RuleID:          scannerRule(scanner, ruleID),
			FilePath:        findingPath(item["filePath"]),
			Line:            asInt(item["line"]),
			ResourceAddress: asString(item["resourceAddress"]),
			Severity:        severityFromLevel(asString(item["severity"])),
			Message:         asString(item["message"]),
			Source:          sourcePath,
		})
	}
	return findings
}

func ParseScannerResults(paths []string) ([]Finding, []Diagnostic) {
	findings := []Finding{}
	diagnostics := []Diagnostic{}
	for _, resultPath := range paths {
		if resultPath == "" {
			continue
		}
		source, err := os.ReadFile(resultPath)
		if err != nil {
			diagnostics = append(diagnostics, Diagnostic{Type: "scanner_result_parse_failed", FilePath: resultPath, Message: err.Error()})
			continue
		}
		var parsed map[string]any
		if err := json.Unmarshal(source, &parsed); err != nil {
			diagnostics = append(diagnostics, Diagnostic{Type: "scanner_result_parse_failed", FilePath: resultPath, Message: err.Error()})
			continue
		}
		if _, ok := parsed["runs"]; ok {
			findings = append(findings, parseSarif(resultPath, parsed)...)
			continue
		}
		findings = append(findings, parseGenericFindings(resultPath, parsed)...)
	}
	return findings, diagnostics
}

func matchConfidence(record ExceptionRecord, finding Finding) string {
	if record.Scanner != finding.Scanner || scannerRule(record.Scanner, record.RuleID) != scannerRule(finding.Scanner, finding.RuleID) || record.FilePath != finding.FilePath {
		return ""
	}
	if record.TerraformAddress != "" && finding.ResourceAddress != "" && record.TerraformAddress == finding.ResourceAddress {
		return "high"
	}
	if record.StartLine > 0 && finding.Line > 0 && abs(record.StartLine-finding.Line) <= 5 {
		return "medium"
	}
	return "low"
}

func abs(value int) int {
	if value < 0 {
		return -value
	}
	return value
}

func ApplyFindingMatches(records []ExceptionRecord, findings []Finding, strictStale bool) ([]ExceptionRecord, []FindingMatch, []Finding) {
	if len(findings) == 0 {
		return records, nil, nil
	}
	providedScanners := map[string]bool{}
	for _, finding := range findings {
		providedScanners[finding.Scanner] = true
	}
	matches := []FindingMatch{}
	matchedFinding := map[int]bool{}
	for index, record := range records {
		bestIndex := -1
		bestConfidence := ""
		for findingIndex, finding := range findings {
			confidence := matchConfidence(record, finding)
			if confidence == "" {
				continue
			}
			if bestIndex < 0 || confidenceScore(confidence) > confidenceScore(bestConfidence) {
				bestIndex = findingIndex
				bestConfidence = confidence
			}
		}
		if bestIndex < 0 {
			if providedScanners[record.Scanner] {
				records[index].StaleCandidate = true
				records[index].Stale = strictStale
			}
			continue
		}
		finding := findings[bestIndex]
		match := FindingMatch{
			ID:              stableID(record.ID, finding.FindingID, bestConfidence),
			ExceptionID:     record.ID,
			Scanner:         record.Scanner,
			FindingID:       finding.FindingID,
			RuleID:          record.RuleID,
			FilePath:        record.FilePath,
			Line:            finding.Line,
			ResourceAddress: finding.ResourceAddress,
			Matched:         true,
			Confidence:      bestConfidence,
		}
		records[index].FindingMatch = &match
		if records[index].Severity == "unknown" && finding.Severity != "unknown" {
			records[index].Severity = finding.Severity
		}
		matches = append(matches, match)
		matchedFinding[bestIndex] = true
	}
	unmatched := []Finding{}
	for index, finding := range findings {
		if !matchedFinding[index] {
			unmatched = append(unmatched, finding)
		}
	}
	return records, matches, unmatched
}

func confidenceScore(value string) int {
	switch value {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
