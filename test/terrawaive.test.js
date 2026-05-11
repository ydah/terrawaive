const assert = require("node:assert/strict");
const childProcess = require("node:child_process");
const fs = require("node:fs");
const { EventEmitter } = require("node:events");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { exitCodeFor } = require("../src/cli");
const { parseYaml } = require("../src/config");
const { compareExceptions, compareViolations } = require("../src/diff");
const { enrichRecords } = require("../src/enrich");
const { writeReports } = require("../src/report");
const { applyScanMetadata, scanRepository } = require("../src/scan");
const { createRequestHandler, renderDashboard } = require("../src/server");

const write = (root, relative, content) => {
  const target = path.join(root, relative);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, content);
};

const fixtureRepo = () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "terrawaive-test-"));
  write(root, ".terrawaive.yaml", `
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
`);
  write(root, ".terrawaive/rules.yaml", `
checkov:
  CKV_AWS_18:
    severity: medium
    title: S3 access logging
trivy:
  AVD-AWS-0098:
    severity: high
`);
  write(root, "main.tf", `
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
`);
  write(root, ".trivyignore", `
# Accept risk until 2026-12-31
AVD-AWS-0098 exp:2026-12-31
`);
  write(root, ".trivyignore.yaml", `
misconfigurations:
  - id: AVD-AWS-0098
    paths:
      - modules/s3/main.tf
    expired_at: 2026-12-31
    statement: "Central encryption policy applies"
`);
  return root;
};

test("parseYaml supports nested lists and object list items", () => {
  const value = parseYaml(`
scan:
  include:
    - "**/*.tf"
ownership:
  rules:
    - path: "envs/prod/**"
      owner: team-sre
`);
  assert.deepEqual(value.scan.include, ["**/*.tf"]);
  assert.deepEqual(value.ownership.rules, [{ path: "envs/prod/**", owner: "team-sre" }]);
});

test("scanRepository extracts scanner waivers and evaluates policy", () => {
  const root = fixtureRepo();
  const { report } = scanRepository({ repo: root, today: "2026-05-11" });

  assert.equal(report.repository, "acme/infra");
  assert.equal(report.summary.exceptions_total, 5);
  assert.ok(report.exceptions.some((record) => record.id === "WAIVER-123" && record.terraformAddress === "aws_s3_bucket.logs"));
  assert.ok(report.exceptions.some((record) => record.scanner === "tfsec" && record.expiresAt === "2026-01-01"));
  assert.ok(report.violations.some((violation) => violation.type === "expired"));
  assert.ok(report.violations.some((violation) => violation.type === "scope_too_broad"));
});

test("scanRepository matches scanner SARIF results and flags strict stale exceptions", () => {
  const root = fixtureRepo();
  write(root, "extra.tf", `
# waiver:scanner=checkov rule=CKV_AWS_20 owner=team-platform ticket=SEC-456 expires=2026-06-10 reason="legacy bucket"
#checkov:skip=CKV_AWS_20:legacy bucket
resource "aws_s3_bucket" "legacy" {
  bucket = "legacy"
}
`);
  const sarifPath = path.join(root, "scanner.sarif");
  write(root, "scanner.sarif", JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Checkov",
            rules: [{ id: "CKV_AWS_18", defaultConfiguration: { level: "warning" } }]
          }
        },
        results: [
          {
            ruleId: "CKV_AWS_18",
            message: { text: "S3 access logging" },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "main.tf" },
                  region: { startLine: 3 }
                }
              }
            ],
            properties: { resource: "aws_s3_bucket.logs" }
          }
        ]
      }
    ]
  }));

  const { report } = scanRepository({
    repo: root,
    today: "2026-05-11",
    scannerResult: sarifPath,
    strictStale: true
  });

  assert.equal(report.scanner_results.findings_total, 1);
  assert.equal(report.finding_matches.length, 1);
  assert.ok(report.finding_matches.some((match) => match.confidence === "high"));
  assert.ok(report.violations.some((violation) => violation.type === "stale"));
});

test("scanRepository enriches severity from scanner results and reports unmatched findings", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "terrawaive-finding-enrich-"));
  write(root, ".terrawaive.yaml", `
policy:
  required_fields:
    reason: false
    owner: false
    ticket: false
    expires_at: false
`);
  write(root, "main.tf", `
#checkov:skip=CKV_AWS_20:accepted
resource "aws_s3_bucket" "legacy" {
  bucket = "legacy"
}
`);
  const sarifPath = path.join(root, "scanner.sarif");
  write(root, "scanner.sarif", JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Checkov",
            rules: [
              { id: "CKV_AWS_20", defaultConfiguration: { level: "error" } },
              { id: "CKV_AWS_21", defaultConfiguration: { level: "warning" } }
            ]
          }
        },
        results: [
          {
            ruleId: "CKV_AWS_20",
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "main.tf" },
                  region: { startLine: 2 }
                }
              }
            ],
            properties: { resource: "aws_s3_bucket.legacy" }
          },
          {
            ruleId: "CKV_AWS_21",
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "main.tf" },
                  region: { startLine: 3 }
                }
              }
            ]
          }
        ]
      }
    ]
  }));

  const { report } = scanRepository({ repo: root, scannerResult: sarifPath, today: "2026-05-11" });

  assert.equal(report.exceptions[0].severity, "high");
  assert.equal(report.scanner_results.unmatched_findings, 1);
  assert.equal(report.unmatched_findings[0].ruleId, "CKV_AWS_21");
});

test("scanRepository extracts Checkov config skip-check entries", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "terrawaive-checkov-"));
  write(root, ".checkov.yaml", `
skip-check:
  - CKV_AWS_18
  - id: CKV_AWS_20
reason: "legacy migration"
`);

  const { report } = scanRepository({ repo: root, today: "2026-05-11" });

  assert.equal(report.summary.exceptions_total, 2);
  assert.ok(report.exceptions.every((record) => record.source === "config_file"));
  assert.ok(report.exceptions.every((record) => record.scope === "global"));
});

test("scanRepository extracts OPA and Conftest inline ignores", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "terrawaive-opa-"));
  write(root, "policy.tf", `
# conftest:ignore:aws.s3.public:accepted until migration | owner=team-policy ticket=SEC-77 expires=2026-06-10
resource "aws_s3_bucket" "public" {
  bucket = "public"
}
# opa:ignore=data.terraform.deny.encryption:central policy | owner=team-policy ticket=SEC-78 expires=2026-06-10
resource "aws_s3_bucket" "logs" {
  bucket = "logs"
}
`);

  const { report } = scanRepository({ repo: root, today: "2026-05-11" });

  assert.equal(report.exceptions.filter((record) => record.scanner === "opa").length, 2);
  assert.ok(report.exceptions.some((record) => record.ruleId === "aws.s3.public"));
  assert.ok(report.exceptions.some((record) => record.ruleId === "data.terraform.deny.encryption"));
});

test("generated files can be skipped or reported as warnings", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "terrawaive-generated-"));
  write(root, "generated.tf", `
# Code generated by fixture
#checkov:skip=CKV_AWS_18:generated
resource "aws_s3_bucket" "generated" {}
`);
  write(root, ".terrawaive.yaml", `
scan:
  generated_file_markers:
    - "Code generated by"
`);
  const skipped = scanRepository({ repo: root, today: "2026-05-11" }).report;
  assert.equal(skipped.summary.exceptions_total, 0);
  assert.ok(skipped.diagnostics.some((diagnostic) => diagnostic.type === "generated_file"));

  write(root, ".terrawaive.yaml", `
scan:
  generated_file_action: warning
  generated_file_markers:
    - "Code generated by"
policy:
  required_fields:
    reason: false
    owner: false
    ticket: false
    expires_at: false
`);
  const warned = scanRepository({ repo: root, today: "2026-05-11" }).report;
  assert.equal(warned.summary.exceptions_total, 1);
  assert.ok(warned.diagnostics.some((diagnostic) => diagnostic.message.includes("action=warning")));
});

test("parse errors can map to exit code 3 when policy blocks them", () => {
  const report = {
    diagnostics: [{ type: "parse_failed", filePath: "main.tf", message: "broken" }],
    violations: []
  };
  const config = { policy: { parse_errors: { blocking: true }, fail_on: [] } };
  assert.equal(exitCodeFor(report, config), 3);
  assert.equal(exitCodeFor(report, { policy: { fail_on: [] } }, "parse_failed"), 3);
});

test("HCL parse diagnostics do not stop comment extraction", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "terrawaive-broken-hcl-"));
  write(root, "broken.tf", `
#checkov:skip=CKV_AWS_18:legacy
resource "aws_s3_bucket" "broken" {
  bucket = "broken"
`);

  const { report } = scanRepository({ repo: root, today: "2026-05-11" });

  assert.equal(report.summary.exceptions_total, 1);
  assert.ok(report.diagnostics.some((diagnostic) => diagnostic.type === "parse_failed"));
});

test("scanRepository attaches branch and commit metadata overrides", () => {
  const root = fixtureRepo();
  const { report } = scanRepository({
    repo: root,
    branch: "feature/waivers",
    commitSha: "abc123",
    today: "2026-05-11"
  });

  assert.ok(report.exceptions.every((record) => record.branch === "feature/waivers"));
  assert.ok(report.exceptions.every((record) => record.commitSha === "abc123"));
});

test("applyScanMetadata preserves explicit record metadata", () => {
  const [record] = applyScanMetadata([
    { id: "one", branch: "record-branch", commitSha: "record-sha" }
  ], { branch: "scan-branch", commitSha: "scan-sha" });

  assert.equal(record.branch, "record-branch");
  assert.equal(record.commitSha, "record-sha");
});

test("expiration TTL uses createdAt when present", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "terrawaive-created-at-"));
  write(root, ".terrawaive.yaml", `
policy:
  required_fields:
    reason: false
    owner: false
    ticket: false
    expires_at: false
  max_ttl_days:
    unknown: 30
`);
  write(root, "main.tf", `
# waiver:scanner=checkov rule=CKV_AWS_18 created_at=2026-01-01 expires=2026-03-01 reason="legacy"
#checkov:skip=CKV_AWS_18:legacy
resource "aws_s3_bucket" "legacy" {}
`);

  const { report } = scanRepository({ repo: root, today: "2026-02-15" });

  assert.ok(report.violations.some((violation) => violation.type === "expiration_too_long"));
});

test("enrichRecords can map git blame authors without storing personal email", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "terrawaive-blame-"));
  write(root, "main.tf", "#checkov:skip=CKV_AWS_18:legacy\nresource \"aws_s3_bucket\" \"x\" {}\n");
  childProcess.execFileSync("git", ["init"], { cwd: root, stdio: "ignore" });
  childProcess.execFileSync("git", ["add", "main.tf"], { cwd: root, stdio: "ignore" });
  childProcess.execFileSync("git", [
    "-c",
    "user.name=Alice Example",
    "-c",
    "user.email=alice@example.com",
    "commit",
    "-m",
    "fixture"
  ], { cwd: root, stdio: "ignore" });

  const [record] = enrichRecords([
    {
      id: "one",
      scanner: "checkov",
      ruleId: "CKV_AWS_18",
      severity: "unknown",
      filePath: "main.tf",
      startLine: 1,
      metadata: {}
    }
  ], root, {
    ownership: {
      git_blame: {
        enabled: true,
        redact_personal_info: true,
        author_map: {
          "alice@example.com": "team-platform"
        }
      }
    },
    policy: {}
  });

  assert.equal(record.owner, "team-platform");
  assert.doesNotMatch(JSON.stringify(record), /alice@example.com/u);
});

test("enrichRecords does not store unmapped git blame personal data by default", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "terrawaive-blame-redact-"));
  write(root, "main.tf", "#checkov:skip=CKV_AWS_18:legacy\nresource \"aws_s3_bucket\" \"x\" {}\n");
  childProcess.execFileSync("git", ["init"], { cwd: root, stdio: "ignore" });
  childProcess.execFileSync("git", ["add", "main.tf"], { cwd: root, stdio: "ignore" });
  childProcess.execFileSync("git", [
    "-c",
    "user.name=Alice Example",
    "-c",
    "user.email=alice@example.com",
    "commit",
    "-m",
    "fixture"
  ], { cwd: root, stdio: "ignore" });

  const [record] = enrichRecords([
    {
      id: "one",
      scanner: "checkov",
      ruleId: "CKV_AWS_18",
      severity: "unknown",
      filePath: "main.tf",
      startLine: 1,
      metadata: {}
    }
  ], root, {
    ownership: {
      git_blame: {
        enabled: true,
        redact_personal_info: true
      }
    },
    policy: {}
  });

  assert.equal(record.owner, undefined);
  assert.doesNotMatch(JSON.stringify(record), /alice|example.com/u);
});

test("CLI emits JSON and returns blocking exit code", () => {
  const root = fixtureRepo();
  const result = childProcess.spawnSync(process.execPath, [
    path.join(__dirname, "..", "bin", "terrawaive.js"),
    "scan",
    "--repo",
    root,
    "--format",
    "json",
    "--today",
    "2026-05-11"
  ], { encoding: "utf8" });

  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout);
  assert.equal(report.summary.exceptions_total, 5);
  assert.ok(report.summary.violations_blocking > 0);
});

test("CLI comment-pr can render a dry-run PR comment", () => {
  const root = fixtureRepo();
  const reportPath = path.join(root, "report.json");
  const { report } = scanRepository({ repo: root, today: "2026-05-11" });
  fs.writeFileSync(reportPath, JSON.stringify(report));

  const result = childProcess.spawnSync(process.execPath, [
    path.join(__dirname, "..", "bin", "terrawaive.js"),
    "comment-pr",
    "--report",
    reportPath,
    "--dry-run"
  ], { encoding: "utf8" });

  assert.equal(result.status, 0);
  assert.match(result.stdout, /Policy Exception Audit/u);
});

test("compareExceptions reports added, removed, and modified records by fingerprint", () => {
  const root = fixtureRepo();
  const { report } = scanRepository({ repo: root, today: "2026-05-11" });
  const before = report.exceptions.slice(0, 2);
  const modified = { ...before[0], owner: "team-security", reason: "updated acceptance reason" };
  const added = { ...before[1], fingerprint: "new-fingerprint", id: "new-id" };
  const diff = compareExceptions(before, [modified, added]);

  assert.equal(diff.added.length, 1);
  assert.equal(diff.removed.length, 1);
  assert.equal(diff.modified.length, 1);
});

test("compareViolations reports new and resolved violations by exception fingerprint", () => {
  const exception = { id: "one", fingerprint: "fp-one" };
  const baseViolation = {
    id: "old",
    exceptionId: "one",
    type: "missing_owner",
    filePath: "main.tf",
    line: 1
  };
  const headViolation = {
    id: "new",
    exceptionId: "one-renamed",
    type: "missing_ticket",
    filePath: "main.tf",
    line: 1
  };
  const diff = compareViolations(
    { exceptions: [exception], violations: [baseViolation] },
    { exceptions: [{ ...exception, id: "one-renamed" }], violations: [headViolation] }
  );

  assert.equal(diff.newViolations.length, 1);
  assert.equal(diff.resolvedViolations.length, 1);
});

test("writeReports expands multi-format file paths by extension", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "terrawaive-output-"));
  const { report, config } = scanRepository({ repo: fixtureRepo(), today: "2026-05-11" });
  const written = writeReports(report, ["json", "markdown", "csv"], path.join(root, "waivers.json"), config);

  assert.deepEqual(written.map((file) => path.basename(file)).sort(), ["waivers.csv", "waivers.json", "waivers.md"]);
  assert.ok(fs.existsSync(path.join(root, "waivers.md")));
});

test("writeReports redacts sensitive fields and secret-looking values", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "terrawaive-redact-"));
  const report = {
    summary: { violations_blocking: 0 },
    exceptions: [
      {
        id: "x",
        scanner: "checkov",
        ruleId: "CKV_AWS_18",
        severity: "medium",
        status: "active",
        scope: "line",
        filePath: "main.tf",
        startLine: 1,
        owner: "team-platform",
        ticket: "SEC-1",
        reason: "token=plain-secret",
        fingerprint: "fp"
      }
    ],
    violations: [],
    diff: { added: [], removed: [], modified: [] }
  };

  const written = writeReports(report, ["json", "csv"], path.join(root, "report.json"), {}, { redact: true });
  const json = fs.readFileSync(written.find((file) => file.endsWith(".json")), "utf8");
  const csv = fs.readFileSync(written.find((file) => file.endsWith(".csv")), "utf8");

  assert.match(json, /\[redacted\]/u);
  assert.doesNotMatch(json, /team-platform|plain-secret/u);
  assert.doesNotMatch(csv, /SEC-1|plain-secret/u);
});

test("dashboard renders report summary and serves API endpoints", async () => {
  const { report } = scanRepository({ repo: fixtureRepo(), today: "2026-05-11" });
  const markup = renderDashboard(report);
  assert.match(markup, /TerraWaive/u);
  assert.match(markup, /Blocking/u);

  const state = { report, scans: [report] };
  const handler = createRequestHandler(state);
  const request = new EventEmitter();
  request.method = "GET";
  request.url = "/api/v1/repositories/acme%2Finfra/exceptions";
  const response = {
    status: 0,
    body: "",
    writeHead(status) {
      this.status = status;
    },
    end(body) {
      this.body = body;
    }
  };

  await handler(request, response);
  const exceptions = JSON.parse(response.body);
  assert.equal(response.status, 200);
  assert.equal(exceptions.length, report.exceptions.length);
});
