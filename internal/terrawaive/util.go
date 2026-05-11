package terrawaive

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func normalizePath(value string) string {
	return filepath.ToSlash(value)
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func stableID(parts ...string) string {
	hash := sha256Hex(strings.Join(parts, "\n"))
	if len(hash) > 16 {
		return hash[:16]
	}
	return hash
}

func stripQuotes(value string) string {
	trimmed := strings.TrimSpace(value)
	if len(trimmed) >= 2 {
		first := trimmed[0]
		last := trimmed[len(trimmed)-1]
		if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
			return strings.ReplaceAll(strings.ReplaceAll(trimmed[1:len(trimmed)-1], `\"`, `"`), `\'`, `'`)
		}
	}
	return trimmed
}

func validDate(value string) bool {
	if !regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`).MatchString(value) {
		return false
	}
	parsed, err := time.Parse("2006-01-02", value)
	return err == nil && parsed.Format("2006-01-02") == value
}

func compareDate(left, right string) int {
	leftDate, leftErr := time.Parse("2006-01-02", left)
	rightDate, rightErr := time.Parse("2006-01-02", right)
	if leftErr != nil || rightErr != nil {
		return 0
	}
	if leftDate.Before(rightDate) {
		return -1
	}
	if leftDate.After(rightDate) {
		return 1
	}
	return 0
}

func addDays(date string, days int) string {
	parsed, err := time.Parse("2006-01-02", date)
	if err != nil {
		return date
	}
	return parsed.AddDate(0, 0, days).Format("2006-01-02")
}

func nowDate() string {
	return time.Now().UTC().Format("2006-01-02")
}

func csvLine(values []string) string {
	var builder strings.Builder
	writer := csv.NewWriter(&builder)
	_ = writer.Write(values)
	writer.Flush()
	return builder.String()
}

func unique(values []string) []string {
	seen := map[string]bool{}
	result := []string{}
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		result = append(result, trimmed)
	}
	return result
}
