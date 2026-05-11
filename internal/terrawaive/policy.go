package terrawaive

import (
	"strconv"
	"strings"
)

type violationInfo struct {
	severity    string
	message     string
	remediation string
}

var violationCatalog = map[string]violationInfo{
	"missing_reason":        {"high", "Exception is missing a specific risk acceptance reason.", "Add reason=\"...\" with a concrete risk acceptance explanation."},
	"missing_owner":         {"high", "Exception is missing an accountable owner.", "Add owner=team-name or configure ownership rules."},
	"missing_ticket":        {"medium", "Exception is missing a tracking ticket.", "Add ticket=SEC-1234 or another configured ticket identifier."},
	"missing_expiration":    {"high", "Exception is missing an expiration date.", "Add expires=YYYY-MM-DD within the policy TTL."},
	"expired":               {"critical", "Exception has expired.", "Remove the exception or renew it through the approval process."},
	"expiration_too_long":   {"medium", "Exception expiration exceeds the maximum TTL for its severity.", "Shorten expires=YYYY-MM-DD or move permanent acceptance into a registry."},
	"scope_too_broad":       {"high", "Exception scope is broader than policy allows.", "Constrain the waiver to a resource/block/path-specific scope."},
	"duplicate":             {"low", "Duplicate exception detected for the same rule and scope.", "Keep one exception and remove the duplicate."},
	"stale":                 {"medium", "Exception did not match any current scanner finding.", "Remove the exception if the finding no longer exists, or verify scanner output coverage."},
	"disallowed_scanner":    {"medium", "Exception uses a scanner that is disabled or disallowed by policy.", "Remove the stale scanner waiver or enable the scanner in policy."},
	"invalid_owner":         {"medium", "Exception owner is not allowed by policy.", "Use an allowed team owner."},
	"invalid_ticket_format": {"medium", "Exception ticket does not match configured patterns.", "Use a ticket identifier matching policy.ticket.patterns."},
	"invalid_rule_id":       {"medium", "Exception rule id is missing or invalid.", "Use the scanner's canonical rule identifier."},
}

func hasUsefulReason(reason string, forbidden []string) bool {
	normalized := strings.Trim(strings.ToLower(strings.TrimSpace(reason)), ".。!！ ")
	if normalized == "" {
		return false
	}
	for _, value := range forbidden {
		if normalized == strings.Trim(strings.ToLower(strings.TrimSpace(value)), ".。!！ ") {
			return false
		}
	}
	return true
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func ownerAllowed(owner string, config Config) bool {
	if owner == "" {
		return true
	}
	allowed := append([]string{}, config.Ownership.AllowedOwners...)
	allowed = append(allowed, config.Policy.AllowedOwners...)
	if len(allowed) > 0 && !contains(allowed, owner) {
		return false
	}
	return !config.Policy.RequireGroupPrefix || strings.HasPrefix(owner, "team-")
}

func ttlTooLong(record ExceptionRecord, today string, config Config) bool {
	if record.ExpiresAt == "" || !validDate(record.ExpiresAt) {
		return false
	}
	ttl := config.Policy.MaxTTLDays[record.Severity]
	if ttl == 0 {
		ttl = config.Policy.MaxTTLDays["unknown"]
	}
	start := today
	if validDate(record.CreatedAt) {
		start = record.CreatedAt
	}
	return compareDate(record.ExpiresAt, addDays(start, ttl)) > 0
}

func scopeTooBroad(record ExceptionRecord, config Config) bool {
	rules := config.Policy.ScopeRules
	if record.Scope == "global" && rules.DisallowGlobal {
		return true
	}
	if record.Scope == "file" && contains(rules.DisallowFileScopeFor, record.Severity) {
		return true
	}
	if record.Scope == "module" && contains(rules.DisallowModuleScopeFor, record.Severity) {
		return true
	}
	if record.Scanner == "tflint" && record.Scope == "file" {
		count, _ := strconv.Atoi(record.Metadata["ruleCount"])
		return count > rules.MaxTFLintFileIgnoreRules
	}
	return false
}

func scannerAllowed(record ExceptionRecord, config Config) bool {
	if len(config.Policy.ScannersEnabled) > 0 && !contains(config.Policy.ScannersEnabled, record.Scanner) {
		return false
	}
	return !contains(config.Policy.ScannersDisabled, record.Scanner)
}

func makeViolation(record ExceptionRecord, kind string) PolicyViolation {
	info := violationCatalog[kind]
	return PolicyViolation{
		ID:          stableID(record.ID, kind, record.FilePath, strconv.Itoa(record.StartLine)),
		ExceptionID: record.ID,
		Type:        kind,
		Severity:    info.severity,
		Message:     info.message,
		FilePath:    record.FilePath,
		Line:        record.StartLine,
		Remediation: info.remediation,
	}
}

func evaluateRecord(record ExceptionRecord, today string, config Config) []PolicyViolation {
	violations := []PolicyViolation{}
	if record.RuleID == "" {
		violations = append(violations, makeViolation(record, "invalid_rule_id"))
	}
	if !scannerAllowed(record, config) {
		violations = append(violations, makeViolation(record, "disallowed_scanner"))
	}
	if config.Policy.RequiredFields["reason"] && !hasUsefulReason(record.Reason, config.Policy.ForbiddenReasons) {
		violations = append(violations, makeViolation(record, "missing_reason"))
	}
	if config.Policy.RequiredFields["owner"] && record.Owner == "" {
		violations = append(violations, makeViolation(record, "missing_owner"))
	}
	if record.Owner != "" && !ownerAllowed(record.Owner, config) {
		violations = append(violations, makeViolation(record, "invalid_owner"))
	}
	if config.Policy.RequiredFields["ticket"] && record.Ticket == "" {
		violations = append(violations, makeViolation(record, "missing_ticket"))
	}
	if config.Policy.RequiredFields["expires_at"] && record.ExpiresAt == "" {
		violations = append(violations, makeViolation(record, "missing_expiration"))
	}
	if record.ExpiresAt != "" && (!validDate(record.ExpiresAt) || compareDate(record.ExpiresAt, today) < 0) {
		violations = append(violations, makeViolation(record, "expired"))
	}
	if ttlTooLong(record, today, config) {
		violations = append(violations, makeViolation(record, "expiration_too_long"))
	}
	if scopeTooBroad(record, config) {
		violations = append(violations, makeViolation(record, "scope_too_broad"))
	}
	if record.Stale && config.Policy.StaleDetection.Enabled {
		violations = append(violations, makeViolation(record, "stale"))
	}
	return violations
}

func duplicateViolations(records []ExceptionRecord) []PolicyViolation {
	seen := map[string]bool{}
	violations := []PolicyViolation{}
	for _, record := range records {
		key := strings.Join([]string{record.Scanner, record.RuleID, record.Scope, record.TerraformAddress, record.FilePath}, "\n")
		if seen[key] {
			violations = append(violations, makeViolation(record, "duplicate"))
		}
		seen[key] = true
	}
	return violations
}

func statusForRecord(record ExceptionRecord, violations []PolicyViolation, today string) string {
	if validDate(record.ExpiresAt) && compareDate(record.ExpiresAt, today) < 0 {
		return "expired"
	}
	for _, violation := range violations {
		if violation.ExceptionID == record.ID && violation.Type == "stale" {
			return "stale"
		}
		if violation.ExceptionID == record.ID && violation.Type != "duplicate" {
			return "invalid"
		}
	}
	return "active"
}

func EvaluatePolicy(records []ExceptionRecord, config Config, today string) ([]ExceptionRecord, []PolicyViolation) {
	if today == "" {
		today = nowDate()
	}
	violations := []PolicyViolation{}
	for _, record := range records {
		violations = append(violations, evaluateRecord(record, today, config)...)
	}
	violations = append(violations, duplicateViolations(records)...)
	exceptions := make([]ExceptionRecord, 0, len(records))
	for _, record := range records {
		record.Status = statusForRecord(record, violations, today)
		exceptions = append(exceptions, record)
	}
	return exceptions, violations
}

func IsBlocking(violation PolicyViolation, config Config, failOn []string) bool {
	if failOn == nil {
		failOn = config.Policy.FailOn
	}
	return contains(failOn, violation.Type)
}
