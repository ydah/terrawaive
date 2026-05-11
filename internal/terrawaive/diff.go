package terrawaive

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

type DiffOptions struct {
	Repo           string
	Config         string
	BaseRef        string
	HeadRef        string
	Today          string
	FailOn         []string
	ScannerResults []string
	StrictStale    bool
}

func gitOutput(repoRoot string, args ...string) (string, error) {
	fullArgs := append([]string{"-C", repoRoot}, args...)
	output, err := exec.Command("git", fullArgs...).Output()
	return string(output), err
}

func materializeRef(repoRoot, ref string) (string, error) {
	tempRoot, err := os.MkdirTemp("", "terrawaive-"+strings.NewReplacer("/", "_", ":", "_").Replace(ref)+"-")
	if err != nil {
		return "", err
	}
	output, err := gitOutput(repoRoot, "ls-tree", "-r", "--name-only", ref)
	if err != nil {
		os.RemoveAll(tempRoot)
		return "", err
	}
	for _, relative := range strings.Split(output, "\n") {
		relative = strings.TrimSpace(relative)
		if relative == "" || (!isCandidatePath(relative) && relative != ".terrawaive.yaml" && relative != ".terrawaive.yml") {
			continue
		}
		content, err := gitOutput(repoRoot, "show", ref+":"+relative)
		if err != nil {
			continue
		}
		destination := filepath.Join(tempRoot, relative)
		if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
			os.RemoveAll(tempRoot)
			return "", err
		}
		if err := os.WriteFile(destination, []byte(content), 0o644); err != nil {
			os.RemoveAll(tempRoot)
			return "", err
		}
	}
	return tempRoot, nil
}

func metadataSignature(record ExceptionRecord) string {
	return strings.Join([]string{
		record.Scanner, record.RuleID, record.Severity, record.Scope, record.TerraformAddress,
		record.Reason, record.Owner, record.Ticket, record.ExpiresAt,
	}, "\n")
}

func CompareExceptions(baseExceptions, headExceptions []ExceptionRecord) DiffReport {
	base := map[string]ExceptionRecord{}
	head := map[string]ExceptionRecord{}
	for _, record := range baseExceptions {
		base[record.Fingerprint] = record
	}
	for _, record := range headExceptions {
		head[record.Fingerprint] = record
	}
	diff := DiffReport{Added: []ExceptionRecord{}, Removed: []ExceptionRecord{}, Modified: []ModifiedRecord{}}
	for fingerprint, record := range head {
		before, ok := base[fingerprint]
		if !ok {
			diff.Added = append(diff.Added, record)
			continue
		}
		if metadataSignature(before) != metadataSignature(record) {
			diff.Modified = append(diff.Modified, ModifiedRecord{Before: before, After: record})
		}
	}
	for fingerprint, record := range base {
		if _, ok := head[fingerprint]; !ok {
			diff.Removed = append(diff.Removed, record)
		}
	}
	return diff
}

func violationSignature(violation PolicyViolation, exceptions []ExceptionRecord) string {
	fingerprint := violation.ExceptionID
	for _, record := range exceptions {
		if record.ID == violation.ExceptionID {
			fingerprint = record.Fingerprint
			break
		}
	}
	return strings.Join([]string{fingerprint, violation.Type, violation.FilePath, strconv.Itoa(violation.Line)}, "\n")
}

func compareViolations(baseReport, headReport Report) ([]PolicyViolation, []PolicyViolation) {
	base := map[string]PolicyViolation{}
	head := map[string]PolicyViolation{}
	for _, violation := range baseReport.Violations {
		base[violationSignature(violation, baseReport.Exceptions)] = violation
	}
	for _, violation := range headReport.Violations {
		head[violationSignature(violation, headReport.Exceptions)] = violation
	}
	newViolations := []PolicyViolation{}
	resolvedViolations := []PolicyViolation{}
	for signature, violation := range head {
		if _, ok := base[signature]; !ok {
			newViolations = append(newViolations, violation)
		}
	}
	for signature, violation := range base {
		if _, ok := head[signature]; !ok {
			resolvedViolations = append(resolvedViolations, violation)
		}
	}
	return newViolations, resolvedViolations
}

func DiffRepository(options DiffOptions) (Report, Config, error) {
	repoRoot := options.Repo
	if repoRoot == "" {
		repoRoot = "."
	}
	absoluteRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return Report{}, Config{}, err
	}
	if options.HeadRef == "" {
		options.HeadRef = "HEAD"
	}
	baseRoot, err := materializeRef(absoluteRoot, options.BaseRef)
	if err != nil {
		return Report{}, Config{}, err
	}
	defer os.RemoveAll(baseRoot)
	headRoot, err := materializeRef(absoluteRoot, options.HeadRef)
	if err != nil {
		return Report{}, Config{}, err
	}
	defer os.RemoveAll(headRoot)

	configPath := options.Config
	if configPath != "" && !filepath.IsAbs(configPath) {
		configPath = filepath.Join(absoluteRoot, configPath)
	}
	if configPath != "" {
		if source, err := os.ReadFile(configPath); err == nil {
			_ = os.WriteFile(filepath.Join(baseRoot, ".terrawaive.yaml"), source, 0o644)
			_ = os.WriteFile(filepath.Join(headRoot, ".terrawaive.yaml"), source, 0o644)
		}
	}
	baseReport, _, err := ScanRepository(ScanOptions{Repo: baseRoot, Config: ".terrawaive.yaml", Today: options.Today, FailOn: options.FailOn})
	if err != nil {
		return Report{}, Config{}, err
	}
	headReport, config, err := ScanRepository(ScanOptions{
		Repo: headRoot, Config: ".terrawaive.yaml", Today: options.Today, FailOn: options.FailOn,
		ScannerResults: options.ScannerResults, StrictStale: options.StrictStale,
	})
	if err != nil {
		return Report{}, Config{}, err
	}
	diff := CompareExceptions(baseReport.Exceptions, headReport.Exceptions)
	diff.NewViolations, diff.ResolvedViolations = compareViolations(baseReport, headReport)
	report := BuildReport(headReport.Repository, headReport.Exceptions, diff.NewViolations, diff, config, options.FailOn)
	report.Diagnostics = append(baseReport.Diagnostics, headReport.Diagnostics...)
	report.FindingMatches = headReport.FindingMatches
	report.UnmatchedFindings = headReport.UnmatchedFindings
	report.ScannerResults = headReport.ScannerResults
	return report, config, nil
}
