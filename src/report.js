const fs = require("node:fs");
const path = require("node:path");
const { csvEscape } = require("./util");
const { isBlocking } = require("./policy");
const { maskSecrets, redactReport } = require("./redaction");

const formatFileLine = (item) => `${item.filePath}:${item.line || item.startLine || 1}`;

const buildSummary = (exceptions, violations, config, failOnOverride) => {
  const blocking = violations.filter((violation) => isBlocking(violation, config, failOnOverride)).length;
  return {
    exceptions_total: exceptions.length,
    active: exceptions.filter((record) => record.status === "active").length,
    expired: exceptions.filter((record) => record.status === "expired").length,
    invalid: exceptions.filter((record) => record.status === "invalid").length,
    stale: exceptions.filter((record) => record.status === "stale").length,
    violations_blocking: blocking,
    violations_warning: violations.length - blocking
  };
};

const buildReport = ({ repository, exceptions, violations, diff, config, failOnOverride }) => {
  return {
    schema_version: "1.0",
    generated_at: new Date().toISOString(),
    repository: repository || config.repository || "",
    summary: buildSummary(exceptions, violations, config, failOnOverride),
    exceptions,
    violations,
    diff: diff || { added: [], removed: [], modified: [] }
  };
};

const redact = (value, config, options) => {
  if (!options?.redact) return value || "-";
  if (!value) return "-";
  return "[redacted]";
};

const renderMarkdown = (report, config = {}, options = {}) => {
  const blocked = report.summary.violations_blocking > 0;
  const maxRows = config.report?.markdown?.max_rows || 100;
  const lines = [
    "## Policy Exception Audit",
    "",
    `Conclusion: **${blocked ? "BLOCKED" : "PASSED"}**`,
    "",
    `Exceptions: ${report.summary.exceptions_total} / Blocking violations: ${report.summary.violations_blocking} / Warnings: ${report.summary.violations_warning}`,
    ""
  ];

  if (report.diff && (report.diff.added?.length || report.diff.removed?.length || report.diff.modified?.length)) {
    lines.push("### Diff", "");
    lines.push(`Added: ${report.diff.added.length} / Removed: ${report.diff.removed.length} / Modified: ${report.diff.modified.length}`, "");
    if (report.diff.new_violations || report.diff.resolved_violations) {
      lines.push(`New violations: ${report.diff.new_violations?.length || 0} / Resolved violations: ${report.diff.resolved_violations?.length || 0}`, "");
    }
  }
  if (report.scanner_results?.findings_total) {
    lines.push(`Scanner findings: ${report.scanner_results.findings_total} / Matched exceptions: ${report.scanner_results.matched_exceptions} / Unmatched findings: ${report.scanner_results.unmatched_findings}`, "");
  }

  if (report.violations.length === 0) {
    lines.push("No policy violations found.");
    return `${lines.join("\n")}\n`;
  }

  lines.push("| type | scanner | rule | file | owner | expires | action |");
  lines.push("|---|---|---|---|---|---|---|");
  for (const violation of report.violations.slice(0, maxRows)) {
    const exception = report.exceptions.find((record) => record.id === violation.exceptionId) || {};
    lines.push([
      violation.type,
      exception.scanner || "-",
      exception.ruleId || "-",
      formatFileLine(violation),
      redact(exception.owner, config, options),
      exception.expiresAt || "-",
      maskSecrets(violation.remediation, config)
    ].map((value) => String(value).replace(/\|/gu, "\\|")).join(" | ").replace(/^/u, "| ").replace(/$/u, " |"));
  }
  if (report.violations.length > maxRows) {
    lines.push(`\n_${report.violations.length - maxRows} more violations omitted._`);
  }
  return `${lines.join("\n")}\n`;
};

const renderCSV = (report, config = {}, options = {}) => {
  const safeReport = redactReport(report, config, options);
  const columns = [
    "id",
    "scanner",
    "rule_id",
    "severity",
    "status",
    "scope",
    "file",
    "line",
    "terraform_address",
    "owner",
    "ticket",
    "expires_at",
    "reason",
    "fingerprint"
  ];
  const rows = safeReport.exceptions.map((record) => [
    record.id,
    record.scanner,
    record.ruleId,
    record.severity,
    record.status,
    record.scope,
    record.filePath,
    record.startLine,
    record.terraformAddress || "",
    record.owner || "",
    record.ticket || "",
    record.expiresAt || "",
    record.reason || "",
    record.fingerprint
  ]);
  return `${[columns, ...rows].map((row) => row.map(csvEscape).join(",")).join("\n")}\n`;
};

const renderSARIF = (report, config = {}, options = {}) => {
  const safeReport = redactReport(report, config, options);
  const rules = new Map();
  for (const violation of safeReport.violations) {
    if (!rules.has(violation.type)) {
      rules.set(violation.type, {
        id: violation.type,
        name: violation.type,
        shortDescription: { text: violation.message },
        help: { text: violation.remediation }
      });
    }
  }
  return JSON.stringify({
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "terrawaive",
            informationUri: "https://github.com/ydah/terrawaive",
            rules: [...rules.values()]
          }
        },
        results: safeReport.violations.map((violation) => ({
          ruleId: violation.type,
          level: violation.severity === "critical" || violation.severity === "high" ? "error" : "warning",
          message: { text: `${violation.message} ${violation.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: violation.filePath },
                region: { startLine: violation.line || 1 }
              }
            }
          ]
        }))
      }
    ]
  }, null, 2);
};

const renderReport = (report, format, config, options = {}) => {
  const safeReport = redactReport(report, config, options);
  if (format === "json") return `${JSON.stringify(safeReport, null, 2)}\n`;
  if (format === "markdown" || format === "md") return renderMarkdown(report, config, options);
  if (format === "csv") return renderCSV(report, config, options);
  if (format === "sarif") return renderSARIF(report, config, options);
  throw new Error(`unsupported format: ${format}`);
};

const extensionForFormat = (format) => {
  if (format === "markdown" || format === "md") return "md";
  return format;
};

const writeReports = (report, formats, outPath, config, options = {}) => {
  const normalized = formats.length > 0 ? formats : ["json"];
  if (!outPath) {
    process.stdout.write(renderReport(report, normalized[0], config, options));
    return [];
  }

  const ext = path.extname(outPath).replace(/^\./u, "");
  const singleFile = normalized.length === 1 && ["json", "md", "markdown", "csv", "sarif"].includes(ext);
  const written = [];
  if (singleFile) {
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, renderReport(report, normalized[0], config, options));
    written.push(outPath);
    return written;
  }

  if (ext && normalized.length > 1) {
    const directory = path.dirname(outPath);
    const baseName = path.basename(outPath, path.extname(outPath));
    fs.mkdirSync(directory, { recursive: true });
    for (const format of normalized) {
      const filePath = path.join(directory, `${baseName}.${extensionForFormat(format)}`);
      fs.writeFileSync(filePath, renderReport(report, format, config, options));
      written.push(filePath);
    }
    return written;
  }

  fs.mkdirSync(outPath, { recursive: true });
  for (const format of normalized) {
    const filePath = path.join(outPath, `report.${extensionForFormat(format)}`);
    fs.writeFileSync(filePath, renderReport(report, format, config, options));
    written.push(filePath);
  }
  return written;
};

module.exports = {
  buildReport,
  renderCSV,
  renderMarkdown,
  renderReport,
  renderSARIF,
  writeReports
};
