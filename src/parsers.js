const fs = require("node:fs");
const path = require("node:path");
const { parseYaml } = require("./config");
const { commentText, parseHclBlocks, scopeForLine } = require("./hclmap");
const { isValidDate, sha256, stableId, stripQuotes, unique } = require("./util");

const scannerRule = (scanner, ruleId) => {
  const value = String(ruleId || "").trim();
  if (scanner === "checkov" || scanner === "trivy") return value.toUpperCase();
  if (scanner === "tfsec" || scanner === "tflint") return value.toLowerCase();
  return value;
};

const normalizeMetaKey = (key) => {
  const normalized = key.toLowerCase().replace(/-/gu, "_");
  if (normalized === "expires" || normalized === "expiration" || normalized === "expired_at" || normalized === "expire") {
    return "expiresAt";
  }
  if (normalized === "rule" || normalized === "rule_id") return "ruleId";
  if (normalized === "id") return "waiverId";
  if (normalized === "approved_by") return "approvedBy";
  if (normalized === "created_at") return "createdAt";
  return normalized;
};

const parseMetadata = (text) => {
  const metadata = {};
  if (!text) return metadata;
  const pattern = /([A-Za-z_][A-Za-z0-9_-]*)=("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s|]+)/gu;
  for (const match of text.matchAll(pattern)) {
    metadata[normalizeMetaKey(match[1])] = stripQuotes(match[2]);
  }
  return metadata;
};

const splitReasonAndMetadata = (text) => {
  if (!text) return { reason: "", metadata: {} };
  const [reasonPart, ...metaParts] = text.split("|");
  return {
    reason: reasonPart.trim(),
    metadata: parseMetadata(metaParts.join("|"))
  };
};

const parseDateHeuristic = (text) => {
  const match = (text || "").match(/\b(\d{4}-\d{2}-\d{2})\b/u);
  return match && isValidDate(match[1]) ? match[1] : "";
};

const parseTfsecAttrs = (attrs) => {
  const metadata = {};
  const pattern = /:([A-Za-z]+):([^:\s#|]+)/gu;
  for (const match of attrs.matchAll(pattern)) {
    const key = match[1].toLowerCase();
    if (key === "exp") metadata.expiresAt = match[2];
    else if (key === "ws") metadata.workspace = match[2];
    else metadata[key] = match[2];
  }
  return metadata;
};

const mergeMetadata = (...sources) => {
  const merged = {};
  for (const source of sources) {
    for (const [key, value] of Object.entries(source || {})) {
      if (value != null && value !== "") merged[key] = value;
    }
  }
  return merged;
};

const recordFromParts = (parts) => {
  const metadata = mergeMetadata(parts.metadata);
  const scanner = metadata.scanner || parts.scanner || "custom";
  const ruleId = scannerRule(scanner, metadata.ruleId || parts.ruleId);
  const scope = parts.scope || "line";
  const fingerprint = sha256([
    scanner,
    ruleId,
    scope,
    parts.terraformAddress || "",
    parts.filePath
  ].join("\n"));

  return {
    id: metadata.waiverId || stableId(scanner, ruleId, scope, parts.terraformAddress || "", parts.filePath, fingerprint),
    scanner,
    ruleId,
    ruleName: metadata.ruleName || undefined,
    severity: (metadata.severity || parts.severity || "unknown").toLowerCase(),
    repository: parts.repository || "",
    branch: parts.branch || undefined,
    commitSha: parts.commitSha || undefined,
    filePath: parts.filePath,
    startLine: parts.startLine,
    endLine: parts.endLine,
    rawText: parts.rawText || "",
    scope,
    terraformAddress: parts.terraformAddress || undefined,
    terraformBlockType: parts.terraformBlockType || undefined,
    moduleAddress: parts.moduleAddress || undefined,
    reason: metadata.reason || parts.reason || undefined,
    owner: metadata.owner || parts.owner || undefined,
    ticket: metadata.ticket || parts.ticket || undefined,
    expiresAt: metadata.expiresAt || parts.expiresAt || undefined,
    createdAt: metadata.createdAt || parts.createdAt || undefined,
    approvedBy: metadata.approvedBy || parts.approvedBy || undefined,
    source: parts.source || "inline_comment",
    status: "unknown",
    fingerprint,
    metadata
  };
};

const findNearbyWaiver = (metadataComments, lineNumber, scanner, ruleId, nearbyLines) => {
  const candidates = metadataComments.filter((entry) => {
    if (entry.used) return false;
    if (entry.lineNumber > lineNumber) return false;
    if (lineNumber - entry.lineNumber > nearbyLines) return false;
    if (entry.metadata.scanner && entry.metadata.scanner !== scanner) return false;
    if (entry.metadata.ruleId && scannerRule(scanner, entry.metadata.ruleId) !== scannerRule(scanner, ruleId)) return false;
    return true;
  });
  return candidates.sort((left, right) => right.lineNumber - left.lineNumber)[0];
};

const enrichRecord = (record, metadataComments, nearbyLines) => {
  const nearby = findNearbyWaiver(metadataComments, record.startLine, record.scanner, record.ruleId, nearbyLines);
  if (!nearby) return record;
  nearby.used = true;
  const metadata = mergeMetadata(nearby.metadata, record.metadata);
  return recordFromParts({
    ...record,
    metadata,
    reason: record.reason || nearby.metadata.reason,
    owner: record.owner || nearby.metadata.owner,
    ticket: record.ticket || nearby.metadata.ticket,
    expiresAt: record.expiresAt || nearby.metadata.expiresAt,
    createdAt: record.createdAt || nearby.metadata.createdAt,
    approvedBy: record.approvedBy || nearby.metadata.approvedBy
  });
};

const parseInlineFile = (file, source, config) => {
  const lines = source.replace(/\r\n/g, "\n").split("\n");
  const hcl = parseHclBlocks(source);
  const nearbyLines = config.metadata?.nearby_comment_lines ?? 2;
  const metadataComments = [];
  const records = [];

  for (let index = 0; index < lines.length; index += 1) {
    const lineNumber = index + 1;
    if (hcl.heredocLines.has(lineNumber)) continue;
    const comment = commentText(lines[index]);
    if (!comment) continue;

    const waiverIndex = comment.search(/\bwaiver:/iu);
    if (waiverIndex >= 0) {
      const metadata = parseMetadata(comment.slice(waiverIndex + "waiver:".length));
      if (metadata.expiresAt || metadata.owner || metadata.ticket || metadata.reason || metadata.ruleId) {
        metadataComments.push({ lineNumber, rawText: lines[index], metadata, used: false });
      }
    }
  }

  const addInlineRecord = (lineNumber, rawText, parts) => {
    const scope = scopeForLine(hcl.blocks, lineNumber, { nearbyLines });
    records.push(recordFromParts({
      filePath: file.relativePath,
      startLine: lineNumber,
      rawText,
      source: "inline_comment",
      ...scope,
      ...parts
    }));
  };

  for (let index = 0; index < lines.length; index += 1) {
    const lineNumber = index + 1;
    if (hcl.heredocLines.has(lineNumber)) continue;
    const rawText = lines[index];
    const comment = commentText(rawText);
    if (!comment) continue;

    for (const match of comment.matchAll(/\bcheckov:skip=([A-Z0-9_-]+)(?::([^#\n]*))?/giu)) {
      const { reason, metadata } = splitReasonAndMetadata(match[2] || "");
      addInlineRecord(lineNumber, rawText, {
        scanner: "checkov",
        ruleId: match[1],
        reason,
        metadata
      });
    }

    for (const match of comment.matchAll(/\btfsec:ignore:([A-Za-z0-9_-]+)((?::[A-Za-z]+:[^\s#|]+)*)/gu)) {
      const after = comment.slice(match.index + match[0].length);
      const inlineMeta = splitReasonAndMetadata(after.includes("|") ? after.slice(after.indexOf("|")) : "");
      addInlineRecord(lineNumber, rawText, {
        scanner: "tfsec",
        ruleId: match[1],
        metadata: mergeMetadata(parseTfsecAttrs(match[2] || ""), inlineMeta.metadata),
        reason: inlineMeta.reason
      });
    }

    for (const match of comment.matchAll(/\btrivy:ignore:([A-Za-z0-9_-]+)/gu)) {
      const after = comment.slice(match.index + match[0].length);
      const { metadata } = splitReasonAndMetadata(after.includes("|") ? after.slice(after.indexOf("|")) : "");
      addInlineRecord(lineNumber, rawText, {
        scanner: "trivy",
        ruleId: match[1],
        metadata
      });
    }

    for (const match of comment.matchAll(/\b(?:opa|conftest):ignore[:=]([A-Za-z0-9_.\-/]+)(?::([^#\n|]*))?/giu)) {
      const after = comment.slice(match.index + match[0].length);
      const trailing = after.includes("|") ? after.slice(after.indexOf("|")) : "";
      const { reason, metadata } = splitReasonAndMetadata(`${match[2] || ""}${trailing}`);
      addInlineRecord(lineNumber, rawText, {
        scanner: "opa",
        ruleId: match[1],
        reason,
        metadata
      });
    }

    const tflint = comment.match(/\btflint-ignore(?<file>-file)?:\s*(?<rules>[A-Za-z0-9_.,\-\s]+)(?<rest>.*)$/iu);
    if (tflint?.groups?.rules) {
      const { metadata } = splitReasonAndMetadata(tflint.groups.rest || "");
      const rules = unique(tflint.groups.rules.split(",").map((rule) => rule.trim()).filter(Boolean));
      for (const ruleId of rules) {
        const scope = tflint.groups.file ? { scope: "file" } : scopeForLine(hcl.blocks, lineNumber, { nearbyLines });
        records.push(recordFromParts({
          filePath: file.relativePath,
          startLine: lineNumber,
          rawText,
          source: "inline_comment",
          scanner: "tflint",
          ruleId,
          metadata: { ...metadata, ruleCount: String(rules.length) },
          ...scope
        }));
      }
    }
  }

  const enriched = records.map((record) => enrichRecord(record, metadataComments, nearbyLines));
  for (const entry of metadataComments.filter((metadata) => !metadata.used && metadata.metadata.ruleId)) {
    const scope = scopeForLine(hcl.blocks, entry.lineNumber, { nearbyLines });
    enriched.push(recordFromParts({
      filePath: file.relativePath,
      startLine: entry.lineNumber,
      rawText: entry.rawText,
      source: "custom_metadata",
      scanner: entry.metadata.scanner || "custom",
      ruleId: entry.metadata.ruleId,
      reason: entry.metadata.reason,
      metadata: entry.metadata,
      ...scope
    }));
  }

  return enriched;
};

const parseInlineFileDetailed = (file, source, config) => {
  const records = parseInlineFile(file, source, config);
  const hcl = parseHclBlocks(source);
  return {
    records,
    diagnostics: hcl.diagnostics.map((diagnostic) => ({
      ...diagnostic,
      filePath: file.relativePath
    }))
  };
};

const parseTrivyIgnore = (file, source) => {
  const lines = source.replace(/\r\n/g, "\n").split("\n");
  const records = [];
  let precedingComment = "";
  for (let index = 0; index < lines.length; index += 1) {
    const rawText = lines[index];
    const trimmed = rawText.trim();
    if (!trimmed) {
      precedingComment = "";
      continue;
    }
    if (trimmed.startsWith("#")) {
      precedingComment = trimmed.replace(/^#\s*/u, "");
      continue;
    }
    const [ruleId, ...rest] = trimmed.split(/\s+/u);
    const tail = rest.join(" ");
    const metadata = parseMetadata(tail.replace(/\bexp:/gu, "expires="));
    const expiresAt = metadata.expiresAt || parseDateHeuristic(tail) || parseDateHeuristic(precedingComment);
    const reason = metadata.reason || precedingComment || undefined;
    const paths = rest.filter((token) => token.includes("/") && !token.includes(":"));
    records.push(recordFromParts({
      scanner: "trivy",
      ruleId,
      filePath: file.relativePath,
      startLine: index + 1,
      rawText,
      source: "ignore_file",
      scope: paths.length > 0 ? "file" : "global",
      reason,
      expiresAt,
      metadata: {
        ...metadata,
        paths: paths.join(",")
      }
    }));
    precedingComment = "";
  }
  return records;
};

const parseTrivyYaml = (file, source) => {
  const parsed = parseYaml(source);
  const records = [];
  const sections = ["misconfigurations", "vulnerabilities", "secrets", "licenses"];
  for (const section of sections) {
    const entries = Array.isArray(parsed[section]) ? parsed[section] : [];
    for (const [index, entry] of entries.entries()) {
      if (!entry || !entry.id) continue;
      const paths = Array.isArray(entry.paths) ? entry.paths : [];
      records.push(recordFromParts({
        scanner: "trivy",
        ruleId: entry.id,
        filePath: file.relativePath,
        startLine: index + 1,
        rawText: JSON.stringify(entry),
        source: "ignore_file",
        scope: paths.length > 0 ? "file" : "global",
        reason: entry.statement || entry.reason,
        expiresAt: entry.expired_at || entry.expires || entry.expiresAt,
        owner: entry.owner,
        ticket: entry.ticket,
        metadata: {
          section,
          paths: paths.join(",")
        }
      }));
    }
  }
  return records;
};

const skipChecksFromValue = (value) => {
  if (Array.isArray(value)) {
    return value.flatMap(skipChecksFromValue);
  }
  if (value && typeof value === "object") {
    return skipChecksFromValue(value.id || value.check || value.rule || value.check_id);
  }
  return String(value || "")
    .split(/[,\s]+/u)
    .map((item) => item.trim())
    .filter(Boolean);
};

const parseCheckovConfig = (file, source) => {
  const parsed = parseYaml(source);
  const skipCheck = parsed["skip-check"] || parsed.skip_check || parsed.skipCheck || [];
  const checks = unique(skipChecksFromValue(skipCheck));
  return checks.map((ruleId, index) => recordFromParts({
    scanner: "checkov",
    ruleId,
    filePath: file.relativePath,
    startLine: index + 1,
    rawText: ruleId,
    source: "config_file",
    scope: "global",
    reason: parsed.reason || parsed.statement,
    metadata: {
      configKey: "skip-check"
    }
  }));
};

const parseFile = (file, config) => {
  return parseFileDetailed(file, config).records;
};

const parseFileDetailed = (file, config) => {
  const source = fs.readFileSync(file.absolutePath, "utf8");
  const base = path.basename(file.relativePath);
  if (base === ".trivyignore") return { records: parseTrivyIgnore(file, source), diagnostics: [] };
  if (base === ".trivyignore.yaml" || base === ".trivyignore.yml") return { records: parseTrivyYaml(file, source), diagnostics: [] };
  if (base === ".checkov.yaml" || base === "checkov.yaml") return { records: parseCheckovConfig(file, source), diagnostics: [] };
  return parseInlineFileDetailed(file, source, config);
};

module.exports = {
  parseDateHeuristic,
  parseFile,
  parseFileDetailed,
  parseInlineFile,
  parseMetadata,
  parseTrivyIgnore,
  parseTrivyYaml,
  recordFromParts,
  scannerRule,
  splitReasonAndMetadata
};
