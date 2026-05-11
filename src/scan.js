const path = require("node:path");
const { loadConfig } = require("./config");
const { discoverFiles } = require("./discover");
const { enrichRecords } = require("./enrich");
const { parseFile } = require("./parsers");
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
  const files = discoverFiles(repoRoot, config);
  const parsed = [];
  const diagnostics = [];

  for (const file of files) {
    try {
      parsed.push(...parseFile(file, config));
    } catch (error) {
      diagnostics.push({
        type: "parse_failed",
        filePath: file.relativePath,
        message: error.message
      });
    }
  }

  const enriched = enrichRecords(parsed, repoRoot, config);
  const { exceptions, violations } = evaluatePolicy(enriched, config, { today: options.today });
  const report = buildReport({
    repository: config.repository || path.basename(repoRoot),
    exceptions,
    violations,
    config,
    failOnOverride: parseFailOn(options.failOn)
  });
  report.diagnostics = diagnostics;
  report.config_path = configPath || undefined;
  return { report, config };
};

module.exports = {
  parseFailOn,
  scanRepository
};
