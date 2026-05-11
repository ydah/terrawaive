const path = require("node:path");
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

  const enriched = enrichRecords(parsed, repoRoot, config);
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
  parseFailOn,
  scanRepository
};
