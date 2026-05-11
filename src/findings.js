const fs = require("node:fs");
const path = require("node:path");
const { scannerRule } = require("./parsers");
const { normalizePath, stableId } = require("./util");

const severityFromLevel = (level) => {
  const normalized = String(level || "unknown").toLowerCase();
  if (normalized === "error") return "high";
  if (normalized === "warning") return "medium";
  if (normalized === "note") return "low";
  if (["critical", "high", "medium", "low", "info"].includes(normalized)) return normalized;
  return "unknown";
};

const normalizeFindingPath = (filePath) => {
  return normalizePath(String(filePath || "").replace(/^file:\/\//u, "").replace(/^\.\//u, ""));
};

const inferScanner = (sourcePath, parsed) => {
  const name =
    parsed?.runs?.[0]?.tool?.driver?.name ||
    parsed?.SchemaVersion ||
    path.basename(sourcePath);
  const normalized = String(name).toLowerCase();
  if (normalized.includes("checkov")) return "checkov";
  if (normalized.includes("trivy")) return "trivy";
  if (normalized.includes("tfsec")) return "tfsec";
  if (normalized.includes("tflint")) return "tflint";
  if (normalized.includes("conftest") || normalized.includes("opa")) return "opa";
  return "custom";
};

const makeFinding = (parts) => {
  const scanner = parts.scanner || "custom";
  const ruleId = scannerRule(scanner, parts.ruleId || parts.findingId || "");
  return {
    exceptionId: "",
    scanner,
    findingId: parts.findingId || ruleId,
    ruleId,
    filePath: normalizeFindingPath(parts.filePath),
    line: Number(parts.line || 1),
    resourceAddress: parts.resourceAddress || undefined,
    matched: false,
    confidence: "low",
    severity: severityFromLevel(parts.severity),
    message: parts.message || "",
    source: parts.source || ""
  };
};

const parseSarif = (sourcePath, parsed) => {
  const scanner = inferScanner(sourcePath, parsed);
  const findings = [];
  for (const run of parsed.runs || []) {
    const runScanner = inferScanner(sourcePath, { runs: [run] });
    const ruleSeverity = new Map();
    for (const rule of run.tool?.driver?.rules || []) {
      ruleSeverity.set(rule.id, rule.defaultConfiguration?.level || rule.properties?.severity);
    }
    for (const result of run.results || []) {
      const ruleId = result.ruleId || result.rule?.id;
      const severity = result.level || ruleSeverity.get(ruleId);
      for (const location of result.locations || []) {
        const physical = location.physicalLocation || {};
        findings.push(makeFinding({
          scanner: runScanner || scanner,
          ruleId,
          findingId: result.guid || result.fingerprints?.guid || ruleId,
          filePath: physical.artifactLocation?.uri,
          line: physical.region?.startLine,
          resourceAddress: result.properties?.resource || result.properties?.resourceAddress,
          severity,
          message: result.message?.text,
          source: sourcePath
        }));
      }
    }
  }
  return findings;
};

const parseCheckov = (sourcePath, parsed) => {
  const failed = parsed?.results?.failed_checks || parsed?.failed_checks || [];
  return failed.map((finding) => makeFinding({
    scanner: "checkov",
    ruleId: finding.check_id,
    findingId: finding.bc_check_id || finding.check_id,
    filePath: finding.file_path || finding.file_abs_path,
    line: Array.isArray(finding.file_line_range) ? finding.file_line_range[0] : finding.line,
    resourceAddress: finding.resource,
    severity: finding.severity,
    message: finding.check_name,
    source: sourcePath
  }));
};

const parseTrivy = (sourcePath, parsed) => {
  const findings = [];
  for (const result of parsed.Results || parsed.results || []) {
    const target = result.Target || result.target || result.Class || "";
    for (const misconfiguration of result.Misconfigurations || result.misconfigurations || []) {
      findings.push(makeFinding({
        scanner: "trivy",
        ruleId: misconfiguration.ID || misconfiguration.AVDID,
        findingId: misconfiguration.AVDID || misconfiguration.ID,
        filePath: misconfiguration.CauseMetadata?.Provider ? target : misconfiguration.CauseMetadata?.Filename || target,
        line: misconfiguration.CauseMetadata?.StartLine || misconfiguration.StartLine,
        resourceAddress: misconfiguration.CauseMetadata?.Resource || misconfiguration.Resource,
        severity: misconfiguration.Severity,
        message: misconfiguration.Title || misconfiguration.Message,
        source: sourcePath
      }));
    }
    for (const vulnerability of result.Vulnerabilities || result.vulnerabilities || []) {
      findings.push(makeFinding({
        scanner: "trivy",
        ruleId: vulnerability.VulnerabilityID,
        findingId: vulnerability.VulnerabilityID,
        filePath: target,
        line: 1,
        severity: vulnerability.Severity,
        message: vulnerability.Title,
        source: sourcePath
      }));
    }
  }
  return findings;
};

const parseTflint = (sourcePath, parsed) => {
  const issues = parsed.issues || parsed.Issues || [];
  return issues.map((issue) => makeFinding({
    scanner: "tflint",
    ruleId: issue.rule?.name || issue.rule_name,
    findingId: issue.rule?.name || issue.rule_name,
    filePath: issue.range?.filename || issue.filename,
    line: issue.range?.start?.line || issue.line,
    severity: issue.rule?.severity || issue.severity,
    message: issue.message,
    source: sourcePath
  }));
};

const parseGeneric = (sourcePath, parsed) => {
  if (Array.isArray(parsed.findings)) {
    return parsed.findings.map((finding) => makeFinding({
      scanner: finding.scanner,
      ruleId: finding.ruleId || finding.rule_id,
      findingId: finding.findingId || finding.finding_id,
      filePath: finding.filePath || finding.file_path,
      line: finding.line,
      resourceAddress: finding.resourceAddress || finding.resource_address,
      severity: finding.severity,
      message: finding.message,
      source: sourcePath
    }));
  }
  return [];
};

const parseScannerResultFile = (sourcePath) => {
  const parsed = JSON.parse(fs.readFileSync(sourcePath, "utf8"));
  if (parsed.runs) return parseSarif(sourcePath, parsed);
  if (parsed.results?.failed_checks || parsed.failed_checks) return parseCheckov(sourcePath, parsed);
  if (parsed.Results || parsed.results?.some?.((item) => item.Misconfigurations || item.Vulnerabilities)) {
    return parseTrivy(sourcePath, parsed);
  }
  if (parsed.issues || parsed.Issues) return parseTflint(sourcePath, parsed);
  return parseGeneric(sourcePath, parsed);
};

const parseScannerResults = (scannerResults = []) => {
  const files = Array.isArray(scannerResults) ? scannerResults : [scannerResults];
  const findings = [];
  const diagnostics = [];
  for (const file of files.filter(Boolean)) {
    try {
      findings.push(...parseScannerResultFile(path.resolve(file)));
    } catch (error) {
      diagnostics.push({
        type: "scanner_result_parse_failed",
        filePath: file,
        message: error.message
      });
    }
  }
  return { findings, diagnostics };
};

const lineNear = (left, right) => {
  if (!left || !right) return false;
  return Math.abs(Number(left) - Number(right)) <= 5;
};

const matchConfidence = (record, finding) => {
  if (record.scanner !== finding.scanner) return "";
  if (scannerRule(record.scanner, record.ruleId) !== scannerRule(finding.scanner, finding.ruleId)) return "";
  if (record.filePath !== finding.filePath) return "";
  if (record.terraformAddress && finding.resourceAddress && record.terraformAddress === finding.resourceAddress) return "high";
  if (lineNear(record.startLine, finding.line)) return "medium";
  return "low";
};

const applyFindingMatches = (records, findings, options = {}) => {
  if (!findings.length) return { records, findingMatches: [] };
  const providedScanners = new Set(findings.map((finding) => finding.scanner));
  const findingMatches = [];
  const matchedFindingIds = new Set();

  const matchedRecords = records.map((record) => {
    const candidates = findings
      .map((finding) => ({ finding, confidence: matchConfidence(record, finding) }))
      .filter((candidate) => candidate.confidence)
      .sort((left, right) => {
        const score = { high: 3, medium: 2, low: 1 };
        return score[right.confidence] - score[left.confidence];
      });
    const best = candidates[0];
    if (!best) {
      const staleCandidate = providedScanners.has(record.scanner);
      return {
        ...record,
        staleCandidate,
        stale: Boolean(staleCandidate && options.strictStale),
        metadata: {
          ...record.metadata,
          ...(staleCandidate ? { staleCandidate: "true" } : {})
        }
      };
    }

    const match = {
      id: stableId(record.id, best.finding.findingId, best.confidence),
      exceptionId: record.id,
      scanner: record.scanner,
      findingId: best.finding.findingId,
      ruleId: record.ruleId,
      filePath: record.filePath,
      line: best.finding.line,
      resourceAddress: best.finding.resourceAddress,
      matched: true,
      confidence: best.confidence
    };
    findingMatches.push(match);
    matchedFindingIds.add(`${best.finding.scanner}\n${best.finding.findingId}\n${best.finding.filePath}\n${best.finding.line}`);
    return {
      ...record,
      severity: record.severity === "unknown" && best.finding.severity !== "unknown" ? best.finding.severity : record.severity,
      findingMatch: match,
      staleCandidate: false,
      stale: false
    };
  });

  const unmatchedFindings = findings.filter((finding) => {
    const key = `${finding.scanner}\n${finding.findingId}\n${finding.filePath}\n${finding.line}`;
    return !matchedFindingIds.has(key);
  });

  return { records: matchedRecords, findingMatches, unmatchedFindings };
};

module.exports = {
  applyFindingMatches,
  inferScanner,
  matchConfidence,
  parseScannerResultFile,
  parseScannerResults
};
