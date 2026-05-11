const childProcess = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { loadConfig } = require("./config");
const { isCandidatePath } = require("./discover");
const { scanRepository } = require("./scan");
const { buildReport } = require("./report");
const { parseFailOn } = require("./scan");

class DiffError extends Error {
  constructor(message) {
    super(message);
    this.exitCode = 2;
  }
}

const git = (repoRoot, args, options = {}) => {
  try {
    return childProcess.execFileSync("git", ["-C", repoRoot, ...args], {
      encoding: options.encoding || "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 64 * 1024 * 1024
    });
  } catch (error) {
    const stderr = error.stderr ? String(error.stderr).trim() : error.message;
    throw new DiffError(`git ${args.join(" ")} failed: ${stderr}`);
  }
};

const materializeRef = (repoRoot, ref) => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), `terrawaive-${ref.replace(/[^A-Za-z0-9_.-]/gu, "_")}-`));
  const files = git(repoRoot, ["ls-tree", "-r", "--name-only", ref])
    .split(/\r?\n/u)
    .filter(Boolean)
    .filter((relative) => isCandidatePath(relative) || relative === ".terrawaive.yaml" || relative === ".terrawaive.yml");
  for (const relative of files) {
    const destination = path.join(tempRoot, relative);
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    const content = git(repoRoot, ["show", `${ref}:${relative}`]);
    fs.writeFileSync(destination, content);
  }
  return tempRoot;
};

const metadataSignature = (record) => {
  return JSON.stringify({
    scanner: record.scanner,
    ruleId: record.ruleId,
    severity: record.severity,
    scope: record.scope,
    terraformAddress: record.terraformAddress || "",
    reason: record.reason || "",
    owner: record.owner || "",
    ticket: record.ticket || "",
    expiresAt: record.expiresAt || ""
  });
};

const compareExceptions = (baseExceptions, headExceptions) => {
  const base = new Map(baseExceptions.map((record) => [record.fingerprint, record]));
  const head = new Map(headExceptions.map((record) => [record.fingerprint, record]));
  const added = [];
  const removed = [];
  const modified = [];

  for (const [fingerprint, record] of head.entries()) {
    if (!base.has(fingerprint)) {
      added.push(record);
      continue;
    }
    const before = base.get(fingerprint);
    if (metadataSignature(before) !== metadataSignature(record)) {
      modified.push({ before, after: record });
    }
  }
  for (const [fingerprint, record] of base.entries()) {
    if (!head.has(fingerprint)) removed.push(record);
  }

  return { added, removed, modified };
};

const exceptionFingerprintById = (exceptions) => {
  return new Map(exceptions.map((record) => [record.id, record.fingerprint]));
};

const violationSignature = (violation, exceptionFingerprints) => {
  return [
    exceptionFingerprints.get(violation.exceptionId) || violation.exceptionId,
    violation.type,
    violation.filePath,
    violation.line || 1
  ].join("\n");
};

const compareViolations = (baseReport, headReport) => {
  const baseFingerprints = exceptionFingerprintById(baseReport.exceptions);
  const headFingerprints = exceptionFingerprintById(headReport.exceptions);
  const base = new Map(baseReport.violations.map((violation) => [
    violationSignature(violation, baseFingerprints),
    violation
  ]));
  const head = new Map(headReport.violations.map((violation) => [
    violationSignature(violation, headFingerprints),
    violation
  ]));
  const newViolations = [];
  const resolvedViolations = [];

  for (const [signature, violation] of head.entries()) {
    if (!base.has(signature)) newViolations.push(violation);
  }
  for (const [signature, violation] of base.entries()) {
    if (!head.has(signature)) resolvedViolations.push(violation);
  }

  return { newViolations, resolvedViolations };
};

const changedExceptionViolationIds = (diff) => {
  return new Set([
    ...diff.added.map((record) => record.id),
    ...diff.modified.map((entry) => entry.after.id)
  ]);
};

const prViolations = (diff, headViolations, violationDiff) => {
  const changedIds = changedExceptionViolationIds(diff);
  const changed = headViolations.filter((violation) => changedIds.has(violation.exceptionId));
  const byId = new Map([...violationDiff.newViolations, ...changed].map((violation) => [violation.id, violation]));
  return [...byId.values()];
};

const diffRepository = (options = {}) => {
  const repoRoot = path.resolve(options.repo || ".");
  const baseRef = options.baseRef || options.base_ref;
  const headRef = options.headRef || options.head_ref || "HEAD";
  if (!baseRef) throw new DiffError("--base-ref is required for diff");

  const baseRoot = materializeRef(repoRoot, baseRef);
  const headRoot = materializeRef(repoRoot, headRef);
  try {
    const configPath = options.config ? path.resolve(repoRoot, options.config) : "";
    const hasExternalConfig = configPath && fs.existsSync(configPath);
    if (hasExternalConfig) {
      fs.copyFileSync(configPath, path.join(baseRoot, ".terrawaive.yaml"));
      fs.copyFileSync(configPath, path.join(headRoot, ".terrawaive.yaml"));
    }

    const baseScan = scanRepository({
      repo: baseRoot,
      config: hasExternalConfig ? ".terrawaive.yaml" : undefined,
      today: options.today,
      failOn: options.failOn
    });
    const headScan = scanRepository({
      repo: headRoot,
      config: hasExternalConfig ? ".terrawaive.yaml" : undefined,
      today: options.today,
      failOn: options.failOn,
      scannerResult: options.scannerResult || options.scannerResults,
      strictStale: options.strictStale
    });
    const diff = compareExceptions(baseScan.report.exceptions, headScan.report.exceptions);
    const violationDiff = compareViolations(baseScan.report, headScan.report);
    const violations = prViolations(diff, headScan.report.violations, violationDiff);
    diff.new_violations = violationDiff.newViolations;
    diff.resolved_violations = violationDiff.resolvedViolations;
    const { config } = loadConfig(repoRoot, options.config);
    const report = buildReport({
      repository: config.repository || path.basename(repoRoot),
      exceptions: headScan.report.exceptions,
      violations,
      diff,
      config,
      failOnOverride: parseFailOn(options.failOn)
    });
    report.finding_matches = headScan.report.finding_matches || [];
    report.unmatched_findings = headScan.report.unmatched_findings || [];
    report.scanner_results = headScan.report.scanner_results;
    report.diagnostics = [
      ...(baseScan.report.diagnostics || []),
      ...(headScan.report.diagnostics || [])
    ];
    return { report, config };
  } finally {
    fs.rmSync(baseRoot, { recursive: true, force: true });
    fs.rmSync(headRoot, { recursive: true, force: true });
  }
};

module.exports = {
  DiffError,
  compareExceptions,
  compareViolations,
  diffRepository
};
