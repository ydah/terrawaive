package terrawaive

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeFixture(t *testing.T, root, relative, content string) {
	t.Helper()
	path := filepath.Join(root, relative)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fixtureRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFixture(t, root, ".terrawaive.yaml", `
version: 1
repository: acme/infra
policy:
  ticket:
    patterns:
      - "SEC-[0-9]+"
  max_ttl_days:
    unknown: 90
rule_metadata_files:
  - .terrawaive/rules.yaml
`)
	writeFixture(t, root, ".terrawaive/rules.yaml", `
checkov:
  CKV_AWS_18:
    severity: medium
    title: S3 access logging
trivy:
  AVD-AWS-0098:
    severity: high
`)
	writeFixture(t, root, "main.tf", `
# waiver:id=WAIVER-123 scanner=checkov rule=CKV_AWS_18 owner=team-platform ticket=SEC-1234 expires=2026-06-10 reason="centralized logging covers this bucket"
#checkov:skip=CKV_AWS_18:centralized logging covers this bucket
resource "aws_s3_bucket" "logs" {
  bucket = "logs"
}

resource "aws_security_group_rule" "open" {
  type = "ingress"
  cidr_blocks = ["0.0.0.0/0"] #tfsec:ignore:aws-vpc-no-public-ingress-sgr:exp:2026-01-01
}

# tflint-ignore-file: terraform_unused_declarations
`)
	writeFixture(t, root, ".trivyignore", `
# Accept risk until 2026-12-31
AVD-AWS-0098 exp:2026-12-31
`)
	writeFixture(t, root, ".trivyignore.yaml", `
misconfigurations:
  - id: AVD-AWS-0098
    paths:
      - modules/s3/main.tf
    expired_at: 2026-12-31
    statement: "Central encryption policy applies"
`)
	return root
}

func TestScanRepositoryExtractsWaivers(t *testing.T) {
	report, _, err := ScanRepository(ScanOptions{Repo: fixtureRepo(t), Today: "2026-05-11"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Repository != "acme/infra" {
		t.Fatalf("repository = %q", report.Repository)
	}
	if report.Summary.ExceptionsTotal != 5 {
		t.Fatalf("exceptions = %d", report.Summary.ExceptionsTotal)
	}
	found := false
	for _, record := range report.Exceptions {
		if record.ID == "WAIVER-123" && record.TerraformAddress == "aws_s3_bucket.logs" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected mapped checkov waiver")
	}
}

func TestScannerResultMatching(t *testing.T) {
	root := fixtureRepo(t)
	writeFixture(t, root, "extra.tf", `
# waiver:scanner=checkov rule=CKV_AWS_20 owner=team-platform ticket=SEC-456 expires=2026-06-10 reason="legacy bucket"
#checkov:skip=CKV_AWS_20:legacy bucket
resource "aws_s3_bucket" "legacy" {
  bucket = "legacy"
}
`)
	sarifPath := filepath.Join(root, "scanner.sarif")
	writeFixture(t, root, "scanner.sarif", `{
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {"name": "Checkov"}},
    "results": [{
      "ruleId": "CKV_AWS_18",
      "locations": [{"physicalLocation": {"artifactLocation": {"uri": "main.tf"}, "region": {"startLine": 3}}}],
      "properties": {"resource": "aws_s3_bucket.logs"}
    }]
  }]
}`)
	report, _, err := ScanRepository(ScanOptions{Repo: root, Today: "2026-05-11", ScannerResults: []string{sarifPath}, StrictStale: true})
	if err != nil {
		t.Fatal(err)
	}
	if report.ScannerResults.FindingsTotal != 1 || len(report.FindingMatches) != 1 {
		t.Fatalf("unexpected scanner result summary: %+v", report.ScannerResults)
	}
	hasStale := false
	for _, violation := range report.Violations {
		if violation.Type == "stale" {
			hasStale = true
		}
	}
	if !hasStale {
		t.Fatalf("expected stale violation")
	}
}

func TestParseDiagnosticsContinueExtraction(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "broken.tf", `
#checkov:skip=CKV_AWS_18:legacy
resource "aws_s3_bucket" "broken" {
  bucket = "broken"
`)
	report, _, err := ScanRepository(ScanOptions{Repo: root, Today: "2026-05-11"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Summary.ExceptionsTotal != 1 {
		t.Fatalf("exceptions = %d", report.Summary.ExceptionsTotal)
	}
	if len(report.Diagnostics) == 0 {
		t.Fatalf("expected parse diagnostic")
	}
}

func TestRenderJSONSchema(t *testing.T) {
	report, _, err := ScanRepository(ScanOptions{Repo: fixtureRepo(t), Today: "2026-05-11"})
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(RenderJSON(report)), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["schema_version"] != "1.0" {
		t.Fatalf("schema version missing")
	}
}
