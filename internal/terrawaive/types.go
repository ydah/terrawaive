package terrawaive

type ExceptionRecord struct {
	ID                 string            `json:"id"`
	Scanner            string            `json:"scanner"`
	RuleID             string            `json:"ruleId"`
	RuleName           string            `json:"ruleName,omitempty"`
	Severity           string            `json:"severity,omitempty"`
	Repository         string            `json:"repository"`
	Branch             string            `json:"branch,omitempty"`
	CommitSHA          string            `json:"commitSha,omitempty"`
	FilePath           string            `json:"filePath"`
	StartLine          int               `json:"startLine"`
	EndLine            int               `json:"endLine,omitempty"`
	RawText            string            `json:"rawText"`
	Scope              string            `json:"scope"`
	TerraformAddress   string            `json:"terraformAddress,omitempty"`
	TerraformBlockType string            `json:"terraformBlockType,omitempty"`
	ModuleAddress      string            `json:"moduleAddress,omitempty"`
	Reason             string            `json:"reason,omitempty"`
	Owner              string            `json:"owner,omitempty"`
	Ticket             string            `json:"ticket,omitempty"`
	ExpiresAt          string            `json:"expiresAt,omitempty"`
	CreatedAt          string            `json:"createdAt,omitempty"`
	ApprovedBy         string            `json:"approvedBy,omitempty"`
	Source             string            `json:"source"`
	Status             string            `json:"status"`
	Fingerprint        string            `json:"fingerprint"`
	Metadata           map[string]string `json:"metadata"`
	StaleCandidate     bool              `json:"staleCandidate,omitempty"`
	Stale              bool              `json:"stale,omitempty"`
	FindingMatch       *FindingMatch     `json:"findingMatch,omitempty"`
}

type FindingMatch struct {
	ID              string `json:"id,omitempty"`
	ExceptionID     string `json:"exceptionId"`
	Scanner         string `json:"scanner"`
	FindingID       string `json:"findingId"`
	RuleID          string `json:"ruleId"`
	FilePath        string `json:"filePath"`
	Line            int    `json:"line"`
	ResourceAddress string `json:"resourceAddress,omitempty"`
	Matched         bool   `json:"matched"`
	Confidence      string `json:"confidence"`
}

type Finding struct {
	Scanner         string `json:"scanner"`
	FindingID       string `json:"findingId"`
	RuleID          string `json:"ruleId"`
	FilePath        string `json:"filePath"`
	Line            int    `json:"line"`
	ResourceAddress string `json:"resourceAddress,omitempty"`
	Severity        string `json:"severity,omitempty"`
	Message         string `json:"message,omitempty"`
	Source          string `json:"source,omitempty"`
}

type PolicyViolation struct {
	ID          string `json:"id"`
	ExceptionID string `json:"exceptionId"`
	Type        string `json:"type"`
	Severity    string `json:"severity"`
	Message     string `json:"message"`
	FilePath    string `json:"filePath"`
	Line        int    `json:"line"`
	Remediation string `json:"remediation"`
}

type Diagnostic struct {
	Type     string `json:"type"`
	FilePath string `json:"filePath,omitempty"`
	Line     int    `json:"line,omitempty"`
	Message  string `json:"message"`
}

type DiffReport struct {
	Added              []ExceptionRecord `json:"added"`
	Removed            []ExceptionRecord `json:"removed"`
	Modified           []ModifiedRecord  `json:"modified"`
	NewViolations      []PolicyViolation `json:"new_violations,omitempty"`
	ResolvedViolations []PolicyViolation `json:"resolved_violations,omitempty"`
}

type ModifiedRecord struct {
	Before ExceptionRecord `json:"before"`
	After  ExceptionRecord `json:"after"`
}

type Summary struct {
	ExceptionsTotal   int `json:"exceptions_total"`
	Active            int `json:"active"`
	Expired           int `json:"expired"`
	Invalid           int `json:"invalid"`
	Stale             int `json:"stale"`
	ViolationsBlock   int `json:"violations_blocking"`
	ViolationsWarning int `json:"violations_warning"`
}

type ScannerResultSummary struct {
	FindingsTotal     int `json:"findings_total"`
	MatchedExceptions int `json:"matched_exceptions"`
	UnmatchedFindings int `json:"unmatched_findings"`
}

type Report struct {
	SchemaVersion     string               `json:"schema_version"`
	GeneratedAt       string               `json:"generated_at"`
	Repository        string               `json:"repository"`
	Summary           Summary              `json:"summary"`
	Exceptions        []ExceptionRecord    `json:"exceptions"`
	Violations        []PolicyViolation    `json:"violations"`
	Diff              DiffReport           `json:"diff"`
	Diagnostics       []Diagnostic         `json:"diagnostics,omitempty"`
	FindingMatches    []FindingMatch       `json:"finding_matches,omitempty"`
	UnmatchedFindings []Finding            `json:"unmatched_findings,omitempty"`
	ScannerResults    ScannerResultSummary `json:"scanner_results,omitempty"`
	ConfigPath        string               `json:"config_path,omitempty"`
}

type FileRef struct {
	AbsolutePath string
	RelativePath string
}
