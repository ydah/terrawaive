package terrawaive

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type ParseResult struct {
	Records     []ExceptionRecord
	Diagnostics []Diagnostic
}

func scannerRule(scanner, ruleID string) string {
	value := strings.TrimSpace(ruleID)
	switch scanner {
	case "checkov", "trivy":
		return strings.ToUpper(value)
	case "tfsec", "tflint":
		return strings.ToLower(value)
	default:
		return value
	}
}

func normalizeMetaKey(key string) string {
	normalized := strings.ReplaceAll(strings.ToLower(key), "-", "_")
	switch normalized {
	case "expires", "expiration", "expired_at", "expire":
		return "expiresAt"
	case "rule", "rule_id":
		return "ruleId"
	case "id":
		return "waiverId"
	case "approved_by":
		return "approvedBy"
	case "created_at":
		return "createdAt"
	default:
		return normalized
	}
}

func parseMetadata(text string) map[string]string {
	metadata := map[string]string{}
	pattern := regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_-]*)=("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s|]+)`)
	for _, match := range pattern.FindAllStringSubmatch(text, -1) {
		metadata[normalizeMetaKey(match[1])] = stripQuotes(match[2])
	}
	return metadata
}

func splitReasonAndMetadata(text string) (string, map[string]string) {
	if text == "" {
		return "", map[string]string{}
	}
	parts := strings.Split(text, "|")
	return strings.TrimSpace(parts[0]), parseMetadata(strings.Join(parts[1:], "|"))
}

func mergeMetadata(sources ...map[string]string) map[string]string {
	merged := map[string]string{}
	for _, source := range sources {
		for key, value := range source {
			if value != "" {
				merged[key] = value
			}
		}
	}
	return merged
}

func recordFromParts(parts ExceptionRecord) ExceptionRecord {
	if parts.Metadata == nil {
		parts.Metadata = map[string]string{}
	}
	if scanner := parts.Metadata["scanner"]; scanner != "" {
		parts.Scanner = scanner
	}
	if parts.Scanner == "" {
		parts.Scanner = "custom"
	}
	if ruleID := parts.Metadata["ruleId"]; ruleID != "" {
		parts.RuleID = ruleID
	}
	parts.RuleID = scannerRule(parts.Scanner, parts.RuleID)
	if parts.Scope == "" {
		parts.Scope = "line"
	}
	if parts.Source == "" {
		parts.Source = "inline_comment"
	}
	if parts.Status == "" {
		parts.Status = "unknown"
	}
	if parts.Severity == "" {
		parts.Severity = "unknown"
	}
	if parts.Reason == "" {
		parts.Reason = parts.Metadata["reason"]
	}
	if parts.Owner == "" {
		parts.Owner = parts.Metadata["owner"]
	}
	if parts.Ticket == "" {
		parts.Ticket = parts.Metadata["ticket"]
	}
	if parts.ExpiresAt == "" {
		parts.ExpiresAt = parts.Metadata["expiresAt"]
	}
	if parts.CreatedAt == "" {
		parts.CreatedAt = parts.Metadata["createdAt"]
	}
	if parts.ApprovedBy == "" {
		parts.ApprovedBy = parts.Metadata["approvedBy"]
	}
	parts.Fingerprint = sha256Hex(strings.Join([]string{parts.Scanner, parts.RuleID, parts.Scope, parts.TerraformAddress, parts.FilePath}, "\n"))
	if waiverID := parts.Metadata["waiverId"]; waiverID != "" {
		parts.ID = waiverID
	}
	if parts.ID == "" {
		parts.ID = stableID(parts.Scanner, parts.RuleID, parts.Scope, parts.TerraformAddress, parts.FilePath, parts.Fingerprint)
	}
	return parts
}

func parseTfsecAttrs(attrs string) map[string]string {
	metadata := map[string]string{}
	pattern := regexp.MustCompile(`:([A-Za-z]+):([^:\s#|]+)`)
	for _, match := range pattern.FindAllStringSubmatch(attrs, -1) {
		key := strings.ToLower(match[1])
		if key == "exp" {
			metadata["expiresAt"] = match[2]
		} else if key == "ws" {
			metadata["workspace"] = match[2]
		} else {
			metadata[key] = match[2]
		}
	}
	return metadata
}

func parseDateHeuristic(text string) string {
	match := regexp.MustCompile(`\b(\d{4}-\d{2}-\d{2})\b`).FindStringSubmatch(text)
	if len(match) > 1 && validDate(match[1]) {
		return match[1]
	}
	return ""
}

func parseInlineFile(file FileRef, source string, config Config) ParseResult {
	lines := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n")
	blocks, heredocLines, diagnostics := ParseHCLMap(source, file.RelativePath)
	nearbyLines := config.Metadata.NearbyCommentLines
	records := []ExceptionRecord{}
	metadataComments := []struct {
		line     int
		raw      string
		metadata map[string]string
		used     bool
	}{}
	for index, line := range lines {
		lineNumber := index + 1
		if heredocLines[lineNumber] {
			continue
		}
		comment := commentText(line)
		if comment == "" {
			continue
		}
		waiverIndex := strings.Index(strings.ToLower(comment), "waiver:")
		if waiverIndex >= 0 {
			metadata := parseMetadata(comment[waiverIndex+len("waiver:"):])
			if len(metadata) > 0 {
				metadataComments = append(metadataComments, struct {
					line     int
					raw      string
					metadata map[string]string
					used     bool
				}{line: lineNumber, raw: line, metadata: metadata})
			}
		}
	}
	add := func(lineNumber int, raw string, record ExceptionRecord) {
		scope := ScopeForLine(blocks, lineNumber, nearbyLines)
		record.FilePath = file.RelativePath
		record.StartLine = lineNumber
		record.RawText = raw
		record.Source = "inline_comment"
		record.Scope = scope.Scope
		record.TerraformAddress = scope.TerraformAddress
		record.TerraformBlockType = scope.TerraformBlockType
		record.ModuleAddress = scope.ModuleAddress
		records = append(records, recordFromParts(record))
	}
	for index, line := range lines {
		lineNumber := index + 1
		if heredocLines[lineNumber] {
			continue
		}
		comment := commentText(line)
		if comment == "" {
			continue
		}
		for _, match := range regexp.MustCompile(`(?i)\bcheckov:skip=([A-Z0-9_-]+)(?::([^#\n]*))?`).FindAllStringSubmatch(comment, -1) {
			reason, metadata := splitReasonAndMetadata(match[2])
			add(lineNumber, line, ExceptionRecord{Scanner: "checkov", RuleID: match[1], Reason: reason, Metadata: metadata})
		}
		for _, match := range regexp.MustCompile(`\btfsec:ignore:([A-Za-z0-9_-]+)((?::[A-Za-z]+:[^\s#|]+)*)`).FindAllStringSubmatch(comment, -1) {
			add(lineNumber, line, ExceptionRecord{Scanner: "tfsec", RuleID: match[1], Metadata: parseTfsecAttrs(match[2])})
		}
		for _, match := range regexp.MustCompile(`\btrivy:ignore:([A-Za-z0-9_-]+)`).FindAllStringSubmatch(comment, -1) {
			add(lineNumber, line, ExceptionRecord{Scanner: "trivy", RuleID: match[1], Metadata: map[string]string{}})
		}
		for _, match := range regexp.MustCompile(`(?i)\b(?:opa|conftest):ignore[:=]([A-Za-z0-9_.\-/]+)(?::([^#\n|]*))?`).FindAllStringSubmatch(comment, -1) {
			reason, metadata := splitReasonAndMetadata(match[2])
			add(lineNumber, line, ExceptionRecord{Scanner: "opa", RuleID: match[1], Reason: reason, Metadata: metadata})
		}
		if match := regexp.MustCompile(`(?i)\btflint-ignore(?P<file>-file)?:\s*([A-Za-z0-9_.,\-\s]+)(.*)$`).FindStringSubmatch(comment); len(match) > 0 {
			_, metadata := splitReasonAndMetadata(match[3])
			rules := unique(strings.Split(match[2], ","))
			for _, ruleID := range rules {
				scope := ScopeForLine(blocks, lineNumber, nearbyLines)
				if match[1] != "" {
					scope = ScopeInfo{Scope: "file"}
				}
				metadata["ruleCount"] = strconv.Itoa(len(rules))
				records = append(records, recordFromParts(ExceptionRecord{
					FilePath: file.RelativePath, StartLine: lineNumber, RawText: line, Source: "inline_comment",
					Scanner: "tflint", RuleID: ruleID, Metadata: metadata, Scope: scope.Scope,
					TerraformAddress: scope.TerraformAddress, TerraformBlockType: scope.TerraformBlockType,
					ModuleAddress: scope.ModuleAddress,
				}))
			}
		}
	}
	for recordIndex := range records {
		for commentIndex := range metadataComments {
			entry := &metadataComments[commentIndex]
			if entry.used || entry.line > records[recordIndex].StartLine || records[recordIndex].StartLine-entry.line > nearbyLines {
				continue
			}
			if scanner := entry.metadata["scanner"]; scanner != "" && scanner != records[recordIndex].Scanner {
				continue
			}
			if ruleID := entry.metadata["ruleId"]; ruleID != "" && scannerRule(records[recordIndex].Scanner, ruleID) != records[recordIndex].RuleID {
				continue
			}
			records[recordIndex].Metadata = mergeMetadata(entry.metadata, records[recordIndex].Metadata)
			records[recordIndex] = recordFromParts(records[recordIndex])
			entry.used = true
			break
		}
	}
	for _, entry := range metadataComments {
		if entry.used || entry.metadata["ruleId"] == "" {
			continue
		}
		scope := ScopeForLine(blocks, entry.line, nearbyLines)
		records = append(records, recordFromParts(ExceptionRecord{
			FilePath: file.RelativePath, StartLine: entry.line, RawText: entry.raw, Source: "custom_metadata",
			Scanner: entry.metadata["scanner"], RuleID: entry.metadata["ruleId"], Metadata: entry.metadata,
			Scope: scope.Scope, TerraformAddress: scope.TerraformAddress, TerraformBlockType: scope.TerraformBlockType,
			ModuleAddress: scope.ModuleAddress,
		}))
	}
	return ParseResult{Records: records, Diagnostics: diagnostics}
}

func parseTrivyIgnore(file FileRef, source string) ParseResult {
	records := []ExceptionRecord{}
	precedingComment := ""
	for index, line := range strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			precedingComment = ""
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			precedingComment = strings.TrimSpace(strings.TrimPrefix(trimmed, "#"))
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		tail := strings.Join(fields[1:], " ")
		metadata := parseMetadata(strings.ReplaceAll(tail, "exp:", "expires="))
		expires := metadata["expiresAt"]
		if expires == "" {
			expires = parseDateHeuristic(tail)
		}
		if expires == "" {
			expires = parseDateHeuristic(precedingComment)
		}
		scope := "global"
		paths := []string{}
		for _, field := range fields[1:] {
			if strings.Contains(field, "/") && !strings.Contains(field, ":") {
				paths = append(paths, field)
			}
		}
		if len(paths) > 0 {
			scope = "file"
		}
		metadata["paths"] = strings.Join(paths, ",")
		records = append(records, recordFromParts(ExceptionRecord{
			Scanner: "trivy", RuleID: fields[0], FilePath: file.RelativePath, StartLine: index + 1,
			RawText: line, Source: "ignore_file", Scope: scope, Reason: precedingComment, ExpiresAt: expires,
			Metadata: metadata,
		}))
		precedingComment = ""
	}
	return ParseResult{Records: records}
}

func parseTrivyYAML(file FileRef, source string) ParseResult {
	parsed := parseYAML(source)
	records := []ExceptionRecord{}
	for _, section := range []string{"misconfigurations", "vulnerabilities", "secrets", "licenses"} {
		entries, _ := parsed[section].([]any)
		for index, entry := range entries {
			item, _ := entry.(map[string]any)
			ruleID, _ := item["id"].(string)
			if ruleID == "" {
				continue
			}
			paths := stringList(item["paths"])
			scope := "global"
			if len(paths) > 0 {
				scope = "file"
			}
			records = append(records, recordFromParts(ExceptionRecord{
				Scanner: "trivy", RuleID: ruleID, FilePath: file.RelativePath, StartLine: index + 1,
				RawText: ruleID, Source: "ignore_file", Scope: scope,
				Reason: stringValue(item, "statement"), ExpiresAt: stringValue(item, "expired_at"),
				Owner: stringValue(item, "owner"), Ticket: stringValue(item, "ticket"),
				Metadata: map[string]string{"section": section, "paths": strings.Join(paths, ",")},
			}))
		}
	}
	return ParseResult{Records: records}
}

func parseCheckovConfig(file FileRef, source string) ParseResult {
	parsed := parseYAML(source)
	checks := unique(stringList(parsed["skip-check"]))
	records := []ExceptionRecord{}
	for index, ruleID := range checks {
		records = append(records, recordFromParts(ExceptionRecord{
			Scanner: "checkov", RuleID: ruleID, FilePath: file.RelativePath, StartLine: index + 1,
			RawText: ruleID, Source: "config_file", Scope: "global",
			Reason: stringValue(parsed, "reason"), Metadata: map[string]string{"configKey": "skip-check"},
		}))
	}
	return ParseResult{Records: records}
}

func ParseFile(file FileRef, config Config) ParseResult {
	sourceBytes, err := os.ReadFile(file.AbsolutePath)
	if err != nil {
		return ParseResult{Diagnostics: []Diagnostic{{Type: "parse_failed", FilePath: file.RelativePath, Message: err.Error()}}}
	}
	source := string(sourceBytes)
	base := filepath.Base(file.RelativePath)
	switch base {
	case ".trivyignore":
		return parseTrivyIgnore(file, source)
	case ".trivyignore.yaml", ".trivyignore.yml":
		return parseTrivyYAML(file, source)
	case ".checkov.yaml", "checkov.yaml":
		return parseCheckovConfig(file, source)
	default:
		return parseInlineFile(file, source, config)
	}
}

func marshalRaw(value any) string {
	data, _ := json.Marshal(value)
	return string(data)
}
