package terrawaive

import (
	"os/exec"
	"path/filepath"
	"strings"
)

type ScanOptions struct {
	Repo           string
	Config         string
	Today          string
	FailOn         []string
	ScannerResults []string
	StrictStale    bool
	Branch         string
	CommitSHA      string
}

func gitValue(repoRoot string, args ...string) string {
	fullArgs := append([]string{"-C", repoRoot}, args...)
	output, err := exec.Command("git", fullArgs...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(output))
}

func scanGitMetadata(repoRoot string, options ScanOptions) (string, string) {
	branch := options.Branch
	if branch == "" {
		branch = gitValue(repoRoot, "rev-parse", "--abbrev-ref", "HEAD")
	}
	commit := options.CommitSHA
	if commit == "" {
		commit = gitValue(repoRoot, "rev-parse", "HEAD")
	}
	return branch, commit
}

func applyScanMetadata(records []ExceptionRecord, branch, commitSHA string) []ExceptionRecord {
	for index := range records {
		if records[index].Branch == "" {
			records[index].Branch = branch
		}
		if records[index].CommitSHA == "" {
			records[index].CommitSHA = commitSHA
		}
	}
	return records
}

func ScanRepository(options ScanOptions) (Report, Config, error) {
	repoRoot := options.Repo
	if repoRoot == "" {
		repoRoot = "."
	}
	absoluteRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return Report{}, Config{}, err
	}
	config, configPath, err := LoadConfig(absoluteRoot, options.Config)
	if err != nil {
		return Report{}, Config{}, err
	}
	if options.FailOn != nil {
		config.Policy.FailOn = options.FailOn
	}
	files, diagnostics, err := DiscoverRepository(absoluteRoot, config)
	if err != nil {
		return Report{}, Config{}, err
	}
	records := []ExceptionRecord{}
	for _, file := range files {
		result := ParseFile(file, config)
		records = append(records, result.Records...)
		diagnostics = append(diagnostics, result.Diagnostics...)
	}
	branch, commit := scanGitMetadata(absoluteRoot, options)
	records = applyScanMetadata(records, branch, commit)
	records = EnrichRecords(records, absoluteRoot, config)
	findings, findingDiagnostics := ParseScannerResults(options.ScannerResults)
	diagnostics = append(diagnostics, findingDiagnostics...)
	strictStale := options.StrictStale || config.Policy.StaleDetection.Strict
	records, matches, unmatched := ApplyFindingMatches(records, findings, strictStale)
	exceptions, violations := EvaluatePolicy(records, config, options.Today)
	repository := config.Repository
	if repository == "" {
		repository = filepath.Base(absoluteRoot)
	}
	report := BuildReport(repository, exceptions, violations, DiffReport{}, config, options.FailOn)
	report.Diagnostics = diagnostics
	report.FindingMatches = matches
	report.UnmatchedFindings = unmatched
	report.ScannerResults = ScannerResultSummary{
		FindingsTotal:     len(findings),
		MatchedExceptions: len(matches),
		UnmatchedFindings: len(unmatched),
	}
	report.ConfigPath = configPath
	return report, config, nil
}

func ParseFailOn(value string) []string {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	result := []string{}
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

func ExitCodeFor(report Report, config Config, failOn []string) int {
	parseBlocking := config.Policy.ParseErrors.Blocking || contains(failOn, "parse_failed")
	if parseBlocking {
		for _, diagnostic := range report.Diagnostics {
			if diagnostic.Type == "parse_failed" {
				return 3
			}
		}
	}
	for _, violation := range report.Violations {
		if IsBlocking(violation, config, failOn) {
			return 1
		}
	}
	return 0
}
