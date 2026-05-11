package terrawaive

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	Version           int
	Repository        string
	Scan              ScanConfig
	Metadata          MetadataConfig
	Ownership         OwnershipConfig
	Policy            PolicyConfig
	RuleMetadataFiles []string
	Report            ReportConfig
	Security          SecurityConfig
}

type ScanConfig struct {
	Include              []string
	Exclude              []string
	GeneratedFileMarkers []string
	GeneratedFileAction  string
}

type MetadataConfig struct {
	ParseNearbyComments bool
	NearbyCommentLines  int
}

type OwnershipConfig struct {
	DefaultOwner   string
	Rules          []OwnershipRule
	CodeownersFile string
	AllowedOwners  []string
	GitBlame       GitBlameConfig
}

type OwnershipRule struct {
	Path  string
	Owner string
}

type GitBlameConfig struct {
	Enabled            bool
	RedactPersonalInfo bool
	AuthorMap          map[string]string
}

type PolicyConfig struct {
	RequiredFields     map[string]bool
	TicketPatterns     []string
	MaxTTLDays         map[string]int
	ForbiddenReasons   []string
	ScopeRules         ScopeRules
	StaleDetection     StaleDetectionConfig
	ParseErrors        ParseErrorConfig
	AllowedOwners      []string
	RequireGroupPrefix bool
	FailOn             []string
	ScannersEnabled    []string
	ScannersDisabled   []string
}

type ScopeRules struct {
	DisallowGlobal           bool
	DisallowFileScopeFor     []string
	DisallowModuleScopeFor   []string
	MaxTFLintFileIgnoreRules int
}

type StaleDetectionConfig struct {
	Enabled bool
	Strict  bool
}

type ParseErrorConfig struct {
	Blocking bool
}

type ReportConfig struct {
	MarkdownMaxRows int
	SecretPatterns  []string
}

type SecurityConfig struct {
	SecretPatterns []string
}

func defaultConfig() Config {
	return Config{
		Version: 1,
		Scan: ScanConfig{
			Include:             []string{"**/*.tf", "**/*.tf.json", ".trivyignore", ".trivyignore.yaml", ".trivyignore.yml", ".tflint.hcl"},
			Exclude:             []string{".terraform/**", ".git/**", "vendor/**", "node_modules/**", "**/.terragrunt-cache/**"},
			GeneratedFileAction: "skip",
		},
		Metadata: MetadataConfig{ParseNearbyComments: true, NearbyCommentLines: 2},
		Ownership: OwnershipConfig{
			CodeownersFile: ".github/CODEOWNERS",
			GitBlame:       GitBlameConfig{RedactPersonalInfo: true, AuthorMap: map[string]string{}},
		},
		Policy: PolicyConfig{
			RequiredFields:   map[string]bool{"reason": true, "owner": true, "ticket": true, "expires_at": true},
			MaxTTLDays:       map[string]int{"critical": 30, "high": 60, "medium": 180, "low": 365, "info": 365, "unknown": 90},
			ForbiddenReasons: []string{"todo", "temporary", "ignore", "n/a", "fix later"},
			ScopeRules: ScopeRules{
				DisallowGlobal:           true,
				DisallowFileScopeFor:     []string{"critical", "high"},
				DisallowModuleScopeFor:   []string{"critical"},
				MaxTFLintFileIgnoreRules: 3,
			},
			StaleDetection: StaleDetectionConfig{Enabled: true},
			FailOn:         []string{"expired", "missing_reason", "missing_owner", "missing_ticket", "missing_expiration", "scope_too_broad", "stale"},
		},
		Report: ReportConfig{MarkdownMaxRows: 100},
	}
}

type yamlLine struct {
	indent int
	text   string
}

func stripYAMLComment(line string) string {
	quote := rune(0)
	for index, char := range line {
		if quote != 0 {
			if char == quote && (index == 0 || line[index-1] != '\\') {
				quote = 0
			}
			continue
		}
		if char == '"' || char == '\'' {
			quote = char
			continue
		}
		if char == '#' {
			return line[:index]
		}
	}
	return line
}

func preprocessYAML(source string) []yamlLine {
	result := []yamlLine{}
	for _, raw := range strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n") {
		line := strings.TrimRight(stripYAMLComment(raw), " \t")
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		result = append(result, yamlLine{indent: indent, text: strings.TrimSpace(line)})
	}
	return result
}

func splitKeyValue(text string) (string, string) {
	quote := rune(0)
	for index, char := range text {
		if quote != 0 {
			if char == quote && (index == 0 || text[index-1] != '\\') {
				quote = 0
			}
			continue
		}
		if char == '"' || char == '\'' {
			quote = char
			continue
		}
		if char == ':' {
			return strings.TrimSpace(text[:index]), strings.TrimSpace(text[index+1:])
		}
	}
	return strings.TrimSpace(text), ""
}

func parseScalar(value string) any {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return ""
	}
	if trimmed == "true" {
		return true
	}
	if trimmed == "false" {
		return false
	}
	if number, err := strconv.Atoi(trimmed); err == nil {
		return number
	}
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
		if inner == "" {
			return []any{}
		}
		items := []any{}
		for _, item := range strings.Split(inner, ",") {
			items = append(items, parseScalar(strings.TrimSpace(item)))
		}
		return items
	}
	return stripQuotes(trimmed)
}

func parseYAMLBlock(lines []yamlLine, start int, indent int) (any, int) {
	if start >= len(lines) || lines[start].indent < indent {
		return map[string]any{}, start
	}
	if strings.HasPrefix(lines[start].text, "- ") {
		list := []any{}
		index := start
		for index < len(lines) && lines[index].indent == indent && strings.HasPrefix(lines[index].text, "- ") {
			itemText := strings.TrimSpace(strings.TrimPrefix(lines[index].text, "- "))
			index++
			if itemText == "" {
				var nested any
				nested, index = parseYAMLBlock(lines, index, indent+2)
				list = append(list, nested)
				continue
			}
			if strings.Contains(itemText, ":") {
				key, value := splitKeyValue(itemText)
				object := map[string]any{}
				if value != "" {
					object[key] = parseScalar(value)
				} else if index < len(lines) && lines[index].indent > indent {
					var nested any
					nested, index = parseYAMLBlock(lines, index, lines[index].indent)
					object[key] = nested
				}
				for index < len(lines) && lines[index].indent > indent {
					nested, next := parseYAMLBlock(lines, index, lines[index].indent)
					if nestedMap, ok := nested.(map[string]any); ok {
						for nestedKey, nestedValue := range nestedMap {
							object[nestedKey] = nestedValue
						}
					}
					index = next
				}
				list = append(list, object)
				continue
			}
			list = append(list, parseScalar(itemText))
		}
		return list, index
	}
	object := map[string]any{}
	index := start
	for index < len(lines) && lines[index].indent == indent && !strings.HasPrefix(lines[index].text, "- ") {
		key, value := splitKeyValue(lines[index].text)
		index++
		if value != "" {
			object[key] = parseScalar(value)
			continue
		}
		if index < len(lines) && lines[index].indent > indent {
			var nested any
			nested, index = parseYAMLBlock(lines, index, lines[index].indent)
			object[key] = nested
		} else {
			object[key] = map[string]any{}
		}
	}
	return object, index
}

func parseYAML(source string) map[string]any {
	lines := preprocessYAML(source)
	if len(lines) == 0 {
		return map[string]any{}
	}
	value, _ := parseYAMLBlock(lines, 0, lines[0].indent)
	if object, ok := value.(map[string]any); ok {
		return object
	}
	return map[string]any{}
}

func stringValue(object map[string]any, key string) string {
	if value, ok := object[key].(string); ok {
		return value
	}
	return ""
}

func boolValue(object map[string]any, key string, fallback bool) bool {
	if value, ok := object[key].(bool); ok {
		return value
	}
	return fallback
}

func intValue(object map[string]any, key string, fallback int) int {
	if value, ok := object[key].(int); ok {
		return value
	}
	return fallback
}

func mapValue(object map[string]any, key string) map[string]any {
	if value, ok := object[key].(map[string]any); ok {
		return value
	}
	return map[string]any{}
}

func stringList(value any) []string {
	switch typed := value.(type) {
	case []any:
		result := []string{}
		for _, item := range typed {
			result = append(result, fmt.Sprint(item))
		}
		return result
	case []string:
		return typed
	case string:
		if typed == "" {
			return nil
		}
		return []string{typed}
	default:
		return nil
	}
}

func applyConfigMap(config *Config, data map[string]any) {
	if value, ok := data["version"].(int); ok {
		config.Version = value
	}
	if value := stringValue(data, "repository"); value != "" {
		config.Repository = value
	}
	applyScanConfig(&config.Scan, mapValue(data, "scan"))
	applyMetadataConfig(&config.Metadata, mapValue(data, "metadata"))
	applyOwnershipConfig(&config.Ownership, mapValue(data, "ownership"))
	applyPolicyConfig(&config.Policy, mapValue(data, "policy"))
	if value := stringList(data["rule_metadata_files"]); value != nil {
		config.RuleMetadataFiles = value
	}
	applyReportConfig(&config.Report, mapValue(data, "report"))
	applySecurityConfig(&config.Security, mapValue(data, "security"))
}

func applyScanConfig(config *ScanConfig, data map[string]any) {
	if value := stringList(data["include"]); value != nil {
		config.Include = value
	}
	if value := stringList(data["exclude"]); value != nil {
		config.Exclude = value
	}
	if value := stringList(data["generated_file_markers"]); value != nil {
		config.GeneratedFileMarkers = value
	}
	if value := stringValue(data, "generated_file_action"); value != "" {
		config.GeneratedFileAction = value
	}
}

func applyMetadataConfig(config *MetadataConfig, data map[string]any) {
	config.ParseNearbyComments = boolValue(data, "parse_nearby_comments", config.ParseNearbyComments)
	config.NearbyCommentLines = intValue(data, "nearby_comment_lines", config.NearbyCommentLines)
}

func applyOwnershipConfig(config *OwnershipConfig, data map[string]any) {
	if value := stringValue(data, "default_owner"); value != "" {
		config.DefaultOwner = value
	}
	if value := stringValue(data, "codeowners_file"); value != "" {
		config.CodeownersFile = value
	}
	if value := stringList(data["allowed_owners"]); value != nil {
		config.AllowedOwners = value
	}
	if rules, ok := data["rules"].([]any); ok {
		config.Rules = []OwnershipRule{}
		for _, rule := range rules {
			ruleMap, _ := rule.(map[string]any)
			config.Rules = append(config.Rules, OwnershipRule{Path: stringValue(ruleMap, "path"), Owner: stringValue(ruleMap, "owner")})
		}
	}
	gitBlame := mapValue(data, "git_blame")
	config.GitBlame.Enabled = boolValue(gitBlame, "enabled", config.GitBlame.Enabled)
	config.GitBlame.RedactPersonalInfo = boolValue(gitBlame, "redact_personal_info", config.GitBlame.RedactPersonalInfo)
	if authorMap := mapValue(gitBlame, "author_map"); len(authorMap) > 0 {
		config.GitBlame.AuthorMap = map[string]string{}
		for key, value := range authorMap {
			config.GitBlame.AuthorMap[key] = fmt.Sprint(value)
		}
	}
}

func applyPolicyConfig(config *PolicyConfig, data map[string]any) {
	for key, value := range mapValue(data, "required_fields") {
		if boolValue, ok := value.(bool); ok {
			config.RequiredFields[key] = boolValue
		}
	}
	if value := stringList(mapValue(data, "ticket")["patterns"]); value != nil {
		config.TicketPatterns = value
	}
	for key, value := range mapValue(data, "max_ttl_days") {
		if intValue, ok := value.(int); ok {
			config.MaxTTLDays[key] = intValue
		}
	}
	if value := stringList(data["forbidden_reasons"]); value != nil {
		config.ForbiddenReasons = value
	}
	scopeRules := mapValue(data, "scope_rules")
	config.ScopeRules.DisallowGlobal = boolValue(scopeRules, "disallow_global", config.ScopeRules.DisallowGlobal)
	if value := stringList(scopeRules["disallow_file_scope_for"]); value != nil {
		config.ScopeRules.DisallowFileScopeFor = value
	}
	if value := stringList(scopeRules["disallow_module_scope_for"]); value != nil {
		config.ScopeRules.DisallowModuleScopeFor = value
	}
	config.ScopeRules.MaxTFLintFileIgnoreRules = intValue(scopeRules, "max_tflint_file_ignore_rules", config.ScopeRules.MaxTFLintFileIgnoreRules)
	stale := mapValue(data, "stale_detection")
	config.StaleDetection.Enabled = boolValue(stale, "enabled", config.StaleDetection.Enabled)
	config.StaleDetection.Strict = boolValue(stale, "strict", config.StaleDetection.Strict)
	config.ParseErrors.Blocking = boolValue(mapValue(data, "parse_errors"), "blocking", config.ParseErrors.Blocking)
	owners := mapValue(data, "owners")
	if value := stringList(owners["allowed"]); value != nil {
		config.AllowedOwners = value
	}
	config.RequireGroupPrefix = boolValue(owners, "require_group_prefix", config.RequireGroupPrefix)
	if value := stringList(data["fail_on"]); value != nil {
		config.FailOn = value
	}
	scanners := mapValue(data, "scanners")
	if value := stringList(scanners["enabled"]); value != nil {
		config.ScannersEnabled = value
	}
	if value := stringList(scanners["disabled"]); value != nil {
		config.ScannersDisabled = value
	}
}

func applyReportConfig(config *ReportConfig, data map[string]any) {
	config.MarkdownMaxRows = intValue(mapValue(data, "markdown"), "max_rows", config.MarkdownMaxRows)
	if value := stringList(mapValue(data, "redaction")["secret_patterns"]); value != nil {
		config.SecretPatterns = value
	}
}

func applySecurityConfig(config *SecurityConfig, data map[string]any) {
	if value := stringList(data["secret_patterns"]); value != nil {
		config.SecretPatterns = value
	}
}

func LoadConfig(repoRoot string, explicitPath string) (Config, string, error) {
	config := defaultConfig()
	configPath := filepath.Join(repoRoot, ".terrawaive.yaml")
	if explicitPath != "" {
		configPath = explicitPath
		if !filepath.IsAbs(configPath) {
			configPath = filepath.Join(repoRoot, configPath)
		}
	}
	source, err := os.ReadFile(configPath)
	if err != nil {
		if explicitPath != "" {
			return config, "", fmt.Errorf("config file not found: %s", configPath)
		}
		return config, "", nil
	}
	trimmed := strings.TrimSpace(string(source))
	if strings.HasPrefix(trimmed, "{") {
		var data map[string]any
		if err := json.Unmarshal(source, &data); err != nil {
			return config, "", err
		}
		applyConfigMap(&config, data)
		return config, configPath, nil
	}
	applyConfigMap(&config, parseYAML(string(source)))
	return config, configPath, nil
}
