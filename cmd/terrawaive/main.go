package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ydah/terrawaive/internal/terrawaive"
)

const version = "0.1.0"

type stringList []string

func (values *stringList) String() string {
	return strings.Join(*values, ",")
}

func (values *stringList) Set(value string) error {
	*values = append(*values, value)
	return nil
}

func usage() {
	fmt.Print(`TerraWaive ` + version + `

Usage:
  terrawaive scan --repo . --format json,markdown --out out
  terrawaive diff --base-ref origin/main --head-ref HEAD --format markdown,json
  terrawaive inventory --repo . --format csv
  terrawaive validate-metadata --repo .
  terrawaive render-pr-comment --report out/report.json
  terrawaive comment-pr --report out/report.json --pr 123
  terrawaive serve --report out/report.json --port 3000

`)
}

func formatsFrom(value string, fallback []string) []string {
	if value == "" {
		return fallback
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

func scanOptions(flags *flag.FlagSet, scannerResults *stringList) terrawaive.ScanOptions {
	return terrawaive.ScanOptions{
		Repo:           flags.Lookup("repo").Value.String(),
		Config:         flags.Lookup("config").Value.String(),
		Today:          flags.Lookup("today").Value.String(),
		FailOn:         terrawaive.ParseFailOn(flags.Lookup("fail-on").Value.String()),
		ScannerResults: *scannerResults,
		StrictStale:    boolFlag(flags, "strict-stale"),
		Branch:         flags.Lookup("branch").Value.String(),
		CommitSHA:      flags.Lookup("commit-sha").Value.String(),
	}
}

func boolFlag(flags *flag.FlagSet, name string) bool {
	value, ok := flags.Lookup(name).Value.(flag.Getter)
	if !ok {
		return false
	}
	boolValue, _ := value.Get().(bool)
	return boolValue
}

func addCommonFlags(flags *flag.FlagSet, scannerResults *stringList) {
	flags.String("repo", ".", "repository root")
	flags.String("config", "", "config path")
	flags.String("format", "json", "output format")
	flags.String("out", "", "output path")
	flags.String("today", "", "fixed policy date")
	flags.String("fail-on", "", "blocking violation types")
	flags.Var(scannerResults, "scanner-result", "scanner result JSON/SARIF")
	flags.Bool("strict-stale", false, "treat stale candidates as violations")
	flags.String("branch", "", "branch metadata override")
	flags.String("commit-sha", "", "commit metadata override")
}

func runScan(args []string, forcedFormats []string) int {
	var scannerResults stringList
	flags := flag.NewFlagSet("scan", flag.ExitOnError)
	addCommonFlags(flags, &scannerResults)
	_ = flags.Parse(args)
	report, config, err := terrawaive.ScanRepository(scanOptions(flags, &scannerResults))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	formats := forcedFormats
	if len(formats) == 0 {
		formats = formatsFrom(flags.Lookup("format").Value.String(), []string{"json"})
	}
	if _, err := terrawaive.WriteReports(report, formats, flags.Lookup("out").Value.String(), config); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	if len(forcedFormats) > 0 && forcedFormats[0] == "csv" {
		return 0
	}
	return terrawaive.ExitCodeFor(report, config, terrawaive.ParseFailOn(flags.Lookup("fail-on").Value.String()))
}

func runValidate(args []string) int {
	var scannerResults stringList
	flags := flag.NewFlagSet("validate-metadata", flag.ExitOnError)
	addCommonFlags(flags, &scannerResults)
	quiet := flags.Bool("quiet", false, "quiet output")
	_ = flags.Parse(args)
	report, config, err := terrawaive.ScanRepository(scanOptions(flags, &scannerResults))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if !*quiet {
		fmt.Printf("%d blocking violations, %d warnings\n", report.Summary.ViolationsBlock, report.Summary.ViolationsWarning)
	}
	return terrawaive.ExitCodeFor(report, config, terrawaive.ParseFailOn(flags.Lookup("fail-on").Value.String()))
}

func runDiff(args []string) int {
	var scannerResults stringList
	flags := flag.NewFlagSet("diff", flag.ExitOnError)
	addCommonFlags(flags, &scannerResults)
	baseRef := flags.String("base-ref", "", "base git ref")
	headRef := flags.String("head-ref", "HEAD", "head git ref")
	_ = flags.Parse(args)
	if *baseRef == "" {
		fmt.Fprintln(os.Stderr, "--base-ref is required")
		return 2
	}
	options := terrawaive.DiffOptions{
		Repo:           flags.Lookup("repo").Value.String(),
		Config:         flags.Lookup("config").Value.String(),
		BaseRef:        *baseRef,
		HeadRef:        *headRef,
		Today:          flags.Lookup("today").Value.String(),
		FailOn:         terrawaive.ParseFailOn(flags.Lookup("fail-on").Value.String()),
		ScannerResults: scannerResults,
		StrictStale:    boolFlag(flags, "strict-stale"),
	}
	report, config, err := terrawaive.DiffRepository(options)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	formats := formatsFrom(flags.Lookup("format").Value.String(), []string{"markdown"})
	if _, err := terrawaive.WriteReports(report, formats, flags.Lookup("out").Value.String(), config); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	return terrawaive.ExitCodeFor(report, config, options.FailOn)
}

func runRenderPRComment(args []string) int {
	flags := flag.NewFlagSet("render-pr-comment", flag.ExitOnError)
	reportPath := flags.String("report", "", "report JSON")
	_ = flags.Parse(args)
	if *reportPath == "" {
		fmt.Fprintln(os.Stderr, "--report is required")
		return 2
	}
	body, err := renderPRBody(*reportPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	fmt.Print(body)
	return 0
}

func renderPRBody(reportPath string) (string, error) {
	source, err := os.ReadFile(reportPath)
	if err != nil {
		return "", err
	}
	var report terrawaive.Report
	if err := json.Unmarshal(source, &report); err != nil {
		return "", err
	}
	return terrawaive.RenderMarkdown(report, terrawaive.Config{Report: terrawaive.ReportConfig{MarkdownMaxRows: 100}}), nil
}

func runCommentPR(args []string) int {
	flags := flag.NewFlagSet("comment-pr", flag.ExitOnError)
	reportPath := flags.String("report", "", "report JSON")
	pr := flags.String("pr", "", "pull request number")
	repo := flags.String("github-repo", "", "GitHub repository")
	dryRun := flags.Bool("dry-run", false, "print body without posting")
	_ = flags.Parse(args)
	if *reportPath == "" {
		fmt.Fprintln(os.Stderr, "--report is required")
		return 2
	}
	bodyFile := filepath.Join(os.TempDir(), "terrawaive-pr-comment.md")
	output, err := renderPRBody(*reportPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if *dryRun {
		fmt.Print(output)
		return 0
	}
	if *pr == "" {
		fmt.Fprintln(os.Stderr, "--pr is required unless --dry-run is set")
		return 2
	}
	if err := os.WriteFile(bodyFile, []byte(output), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	defer os.Remove(bodyFile)
	cmdArgs := []string{"pr", "comment", *pr, "--body-file", bodyFile}
	if *repo != "" {
		cmdArgs = append(cmdArgs, "--repo", *repo)
	}
	cmd := exec.Command("gh", cmdArgs...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return 4
	}
	return 0
}

func runServe(args []string) int {
	flags := flag.NewFlagSet("serve", flag.ExitOnError)
	reportPath := flags.String("report", "", "report JSON")
	repo := flags.String("repo", ".", "repository root")
	configPath := flags.String("config", "", "config path")
	port := flags.String("port", "3000", "listen port")
	host := flags.String("host", "127.0.0.1", "listen host")
	_ = flags.Parse(args)
	var report terrawaive.Report
	if *reportPath != "" {
		source, err := os.ReadFile(*reportPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		if err := json.Unmarshal(source, &report); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	} else {
		scanned, _, err := terrawaive.ScanRepository(terrawaive.ScanOptions{Repo: *repo, Config: *configPath})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		report = scanned
	}
	if err := terrawaive.StartServer(report, *host, *port); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	return 0
}

func main() {
	if len(os.Args) < 2 || os.Args[1] == "help" || os.Args[1] == "--help" {
		usage()
		return
	}
	command := os.Args[1]
	code := 0
	switch command {
	case "version", "--version":
		fmt.Println(version)
	case "scan":
		code = runScan(os.Args[2:], nil)
	case "diff":
		code = runDiff(os.Args[2:])
	case "inventory":
		code = runScan(os.Args[2:], []string{"csv"})
	case "validate-metadata":
		code = runValidate(os.Args[2:])
	case "render-pr-comment":
		code = runRenderPRComment(os.Args[2:])
	case "comment-pr":
		code = runCommentPR(os.Args[2:])
	case "serve":
		code = runServe(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "unknown command:", command)
		code = 2
	}
	os.Exit(code)
}
