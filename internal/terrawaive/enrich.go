package terrawaive

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

func normalizeSeverity(value string) string {
	normalized := strings.ToLower(value)
	for _, allowed := range []string{"critical", "high", "medium", "low", "info"} {
		if normalized == allowed {
			return normalized
		}
	}
	return "unknown"
}

func loadRuleMetadata(repoRoot string, config Config) map[string]map[string]map[string]string {
	result := map[string]map[string]map[string]string{}
	for _, configuredPath := range config.RuleMetadataFiles {
		path := configuredPath
		if !filepath.IsAbs(path) {
			path = filepath.Join(repoRoot, path)
		}
		source, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		parsed := parseYAML(string(source))
		for scanner, value := range parsed {
			rules, ok := value.(map[string]any)
			if !ok {
				continue
			}
			if result[scanner] == nil {
				result[scanner] = map[string]map[string]string{}
			}
			for ruleID, metadataValue := range rules {
				metadataMap, _ := metadataValue.(map[string]any)
				result[scanner][ruleID] = map[string]string{}
				for key, value := range metadataMap {
					result[scanner][ruleID][key] = fmt.Sprint(value)
				}
			}
		}
	}
	return result
}

func ownerFromRules(filePath string, rules []OwnershipRule) string {
	for _, rule := range rules {
		if rule.Path != "" && rule.Owner != "" && matchesAny(filePath, []string{rule.Path}) {
			return rule.Owner
		}
	}
	return ""
}

func readCodeowners(repoRoot, configuredPath string) []OwnershipRule {
	if configuredPath == "" {
		configuredPath = ".github/CODEOWNERS"
	}
	path := configuredPath
	if !filepath.IsAbs(path) {
		path = filepath.Join(repoRoot, path)
	}
	source, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	rules := []OwnershipRule{}
	for _, line := range strings.Split(string(source), "\n") {
		withoutComment := strings.TrimSpace(strings.Split(line, "#")[0])
		if withoutComment == "" {
			continue
		}
		parts := strings.Fields(withoutComment)
		if len(parts) < 2 {
			continue
		}
		rules = append(rules, OwnershipRule{
			Path:  strings.TrimPrefix(parts[0], "/"),
			Owner: strings.TrimPrefix(parts[1], "@"),
		})
	}
	return rules
}

func ownerFromCodeowners(filePath string, rules []OwnershipRule) string {
	owner := ""
	for _, rule := range rules {
		pattern := rule.Path
		if strings.HasSuffix(pattern, "/") {
			pattern += "**"
		}
		if matchesAny(filePath, []string{pattern, "**/" + pattern}) {
			owner = rule.Owner
		}
	}
	return owner
}

func ticketFromReason(reason string, patterns []string) string {
	for _, pattern := range patterns {
		if match := regexp.MustCompile(pattern).FindString(reason); match != "" {
			return match
		}
	}
	if match := regexp.MustCompile(`https?://[^\s/]+/browse/([A-Z][A-Z0-9]+-\d+)`).FindStringSubmatch(reason); len(match) > 1 {
		return match[1]
	}
	if match := regexp.MustCompile(`https?://github\.com/([^/\s]+/[^/\s]+)/issues/(\d+)`).FindStringSubmatch(reason); len(match) > 2 {
		return match[1] + "#" + match[2]
	}
	return regexp.MustCompile(`\b[A-Z][A-Z0-9]+-\d+\b`).FindString(reason)
}

func ownerFromGitBlame(repoRoot string, record ExceptionRecord, config GitBlameConfig) string {
	if !config.Enabled {
		return ""
	}
	lineRange := strconv.Itoa(record.StartLine) + "," + strconv.Itoa(record.StartLine)
	output, err := exec.Command("git", "-C", repoRoot, "blame", "-L", lineRange, "--porcelain", "--", record.FilePath).Output()
	if err != nil {
		return ""
	}
	text := string(output)
	author := regexp.MustCompile(`(?m)^author (.+)$`).FindStringSubmatch(text)
	email := regexp.MustCompile(`(?m)^author-mail <(.+)>$`).FindStringSubmatch(text)
	authorValue, emailValue := "", ""
	if len(author) > 1 {
		authorValue = author[1]
	}
	if len(email) > 1 {
		emailValue = email[1]
	}
	if mapped := config.AuthorMap[emailValue]; mapped != "" {
		return mapped
	}
	if mapped := config.AuthorMap[authorValue]; mapped != "" {
		return mapped
	}
	if config.RedactPersonalInfo {
		return ""
	}
	return "user-" + sanitizeOwner(emailValue+authorValue)
}

func sanitizeOwner(value string) string {
	normalized := strings.ToLower(value)
	if at := strings.Index(normalized, "@"); at >= 0 {
		normalized = normalized[:at]
	}
	normalized = regexp.MustCompile(`[^a-z0-9_-]+`).ReplaceAllString(normalized, "-")
	return strings.Trim(normalized, "-")
}

func EnrichRecords(records []ExceptionRecord, repoRoot string, config Config) []ExceptionRecord {
	ruleMetadata := loadRuleMetadata(repoRoot, config)
	codeowners := readCodeowners(repoRoot, config.Ownership.CodeownersFile)
	enriched := make([]ExceptionRecord, 0, len(records))
	for _, record := range records {
		rule := ruleMetadata[record.Scanner][record.RuleID]
		owner := record.Owner
		if owner == "" {
			owner = ownerFromRules(record.FilePath, config.Ownership.Rules)
		}
		if owner == "" {
			owner = ownerFromCodeowners(record.FilePath, codeowners)
		}
		if owner == "" {
			owner = ownerFromGitBlame(repoRoot, record, config.Ownership.GitBlame)
		}
		if owner == "" {
			owner = config.Ownership.DefaultOwner
		}
		record.Owner = owner
		if record.Ticket == "" {
			record.Ticket = ticketFromReason(record.Reason, config.Policy.TicketPatterns)
		}
		if record.Severity == "" || record.Severity == "unknown" {
			record.Severity = normalizeSeverity(rule["severity"])
		}
		if record.RuleName == "" {
			record.RuleName = rule["title"]
		}
		enriched = append(enriched, record)
	}
	return enriched
}
