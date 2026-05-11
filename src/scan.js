const path = require("node:path");
const childProcess = require("node:child_process");
const { loadConfig } = require("./config");
const { discoverRepository } = require("./discover");
const { enrichRecords } = require("./enrich");
const { applyFindingMatches, parseScannerResults } = require("./findings");
const { parseFileDetailed } = require("./parsers");
const { evaluatePolicy } = require("./policy");
const { buildReport } = require("./report");

const parseFailOn = (value) => {
  if (!value) return undefined;
  if (Array.isArray(value)) return value.flatMap(parseFailOn).filter(Boolean);
  return String(value).split(",").map((item) => item.trim()).filter(Boolean);
};

const gitValue = (repoRoot, args) => {
  try {
    return childProcess.execFileSync("git", ["-C", repoRoot, ...args], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"]
    }).trim();
  } catch {
    return "";
  }
};

const scanGitMetadata = (repoRoot, options = {}) => {
  return {
    branch: options.branch || gitValue(repoRoot, ["rev-parse", "--abbrev-ref", "HEAD"]) || undefined,
    commitSha: options.commitSha || options.commit || gitValue(repoRoot, ["rev-parse", "HEAD"]) || undefined
  };
};

const applyScanMetadata = (records, metadata) => {
  return records.map((record) => ({
    ...record,
    branch: record.branch || metadata.branch,
    commitSha: record.commitSha || metadata.commitSha
  }));
};

const scanRepository = (options = {}) => {
  const repoRoot = path.resolve(options.repo || ".");
  const { config, path: configPath } = loadConfig(repoRoot, options.config);
  if (options.failOn) {
    config.policy.fail_on = parseFailOn(options.failOn);
  }
  const discovery = discoverRepository(repoRoot, config);
  const files = discovery.files;
  const parsed = [];
  const diagnostics = [...discovery.diagnostics];

  for (const file of files) {
    try {
      const result = parseFileDetailed(file, config);
      parsed.push(...result.records);
      diagnostics.push(...result.diagnostics);
    } catch (error) {
      diagnostics.push({
        type: "parse_failed",
        filePath: file.relativePath,
        message: error.message
      });
    }
  }

  const scanMetadata = scanGitMetadata(repoRoot, options);
  const enriched = enrichRecords(applyScanMetadata(parsed, scanMetadata), repoRoot, config);
  const scannerResultPaths = options.scannerResult || options.scannerResults || [];
  const scannerResults = parseScannerResults(scannerResultPaths);
  diagnostics.push(...scannerResults.diagnostics);
  const strictStale = Boolean(options.strictStale) || Boolean(config.policy?.stale_detection?.strict);
  const matched = applyFindingMatches(enriched, scannerResults.findings, { strictStale });
  const { exceptions, violations } = evaluatePolicy(matched.records, config, { today: options.today });
  const report = buildReport({
    repository: config.repository || path.basename(repoRoot),
    exceptions,
    violations,
    config,
    failOnOverride: parseFailOn(options.failOn)
  });
  report.diagnostics = diagnostics;
  report.finding_matches = matched.findingMatches;
  report.unmatched_findings = matched.unmatchedFindings || [];
  report.scanner_results = {
    findings_total: scannerResults.findings.length,
    matched_exceptions: matched.findingMatches.length,
    unmatched_findings: matched.unmatchedFindings?.length || 0
  };
  report.config_path = configPath || undefined;
  return { report, config };
};

module.exports = {
  applyScanMetadata,
  parseFailOn,
  scanGitMetadata,
  scanRepository
};
