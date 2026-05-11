const fs = require("node:fs");
const childProcess = require("node:child_process");
const path = require("node:path");
const { parseYaml } = require("./config");
const { matchesAny } = require("./discover");

const normalizeSeverity = (value) => {
  const severity = String(value || "unknown").toLowerCase();
  return ["critical", "high", "medium", "low", "info"].includes(severity) ? severity : "unknown";
};

const loadRuleMetadata = (repoRoot, config) => {
  const mappings = {};
  for (const configuredPath of config.rule_metadata_files || []) {
    const absolutePath = path.resolve(repoRoot, configuredPath);
    if (!fs.existsSync(absolutePath)) continue;
    const parsed = parseYaml(fs.readFileSync(absolutePath, "utf8"));
    for (const [scanner, rules] of Object.entries(parsed || {})) {
      if (!rules || typeof rules !== "object") continue;
      mappings[scanner] ||= {};
      for (const [ruleId, metadata] of Object.entries(rules)) {
        mappings[scanner][ruleId] = metadata || {};
      }
    }
  }
  return mappings;
};

const ownerFromRules = (filePath, rules) => {
  for (const rule of rules || []) {
    if (rule?.path && rule?.owner && matchesAny(filePath, [rule.path])) return rule.owner;
  }
  return "";
};

const readCodeowners = (repoRoot, configuredPath) => {
  const codeownersPath = path.resolve(repoRoot, configuredPath || ".github/CODEOWNERS");
  if (!fs.existsSync(codeownersPath)) return [];
  return fs
    .readFileSync(codeownersPath, "utf8")
    .split(/\r?\n/u)
    .map((line) => line.replace(/#.*/u, "").trim())
    .filter(Boolean)
    .map((line) => {
      const [pattern, ...owners] = line.split(/\s+/u);
      return {
        pattern: pattern.replace(/^\//u, ""),
        owner: owners[0]?.replace(/^@/u, "")
      };
    })
    .filter((entry) => entry.pattern && entry.owner);
};

const ownerFromCodeowners = (filePath, entries) => {
  let owner = "";
  for (const entry of entries) {
    const pattern = entry.pattern.endsWith("/") ? `${entry.pattern}**` : entry.pattern;
    if (matchesAny(filePath, [pattern, `**/${pattern}`])) owner = entry.owner;
  }
  return owner;
};

const ticketFromReason = (reason, patterns) => {
  if (!reason) return "";
  for (const pattern of patterns || []) {
    const match = reason.match(new RegExp(pattern, "u"));
    if (match) return match[0];
  }
  const jiraUrl = reason.match(/https?:\/\/[^\s/]+\/browse\/([A-Z][A-Z0-9]+-\d+)/u);
  if (jiraUrl) return jiraUrl[1];
  const githubIssue = reason.match(/https?:\/\/github\.com\/([^/\s]+\/[^/\s]+)\/issues\/(\d+)/u);
  if (githubIssue) return `${githubIssue[1]}#${githubIssue[2]}`;
  const generic = reason.match(/\b[A-Z][A-Z0-9]+-\d+\b/u);
  return generic ? generic[0] : "";
};

const sanitizeOwner = (value) => {
  return String(value || "")
    .trim()
    .toLowerCase()
    .replace(/@.*/u, "")
    .replace(/[^a-z0-9_-]+/gu, "-")
    .replace(/^-|-$/gu, "");
};

const parseBlamePorcelain = (output) => {
  const author = output.match(/^author (.+)$/mu)?.[1] || "";
  const email = output.match(/^author-mail <(.+)>$/mu)?.[1] || "";
  return { author, email };
};

const mappedBlameOwner = (identity, gitBlameConfig) => {
  const authorMap = gitBlameConfig.author_map || gitBlameConfig.authorMap || {};
  return authorMap[identity.email] || authorMap[identity.author] || "";
};

const ownerFromGitBlame = (repoRoot, record, gitBlameConfig = {}) => {
  if (!gitBlameConfig.enabled) return "";
  try {
    const output = childProcess.execFileSync("git", [
      "-C",
      repoRoot,
      "blame",
      "-L",
      `${record.startLine},${record.startLine}`,
      "--porcelain",
      "--",
      record.filePath
    ], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 1024 * 1024
    });
    const identity = parseBlamePorcelain(output);
    const mapped = mappedBlameOwner(identity, gitBlameConfig);
    if (mapped) return mapped;
    if (gitBlameConfig.redact_personal_info !== false) return "";
    const owner = sanitizeOwner(identity.email || identity.author);
    return owner ? `user-${owner}` : "";
  } catch {
    return "";
  }
};

const enrichRecords = (records, repoRoot, config) => {
  const ruleMetadata = loadRuleMetadata(repoRoot, config);
  const codeowners = readCodeowners(repoRoot, config.ownership?.codeowners_file);
  const ticketPatterns = config.policy?.ticket?.patterns || [];

  return records.map((record) => {
    const rule = ruleMetadata[record.scanner]?.[record.ruleId] || {};
    const owner =
      record.owner ||
      ownerFromRules(record.filePath, config.ownership?.rules) ||
      ownerFromCodeowners(record.filePath, codeowners) ||
      ownerFromGitBlame(repoRoot, record, config.ownership?.git_blame) ||
      config.ownership?.default_owner ||
      "";
    const ticket = record.ticket || ticketFromReason(record.reason, ticketPatterns) || "";
    const severity = normalizeSeverity(record.severity !== "unknown" ? record.severity : rule.severity);
    return {
      ...record,
      ruleName: record.ruleName || rule.title || rule.name,
      severity,
      owner: owner || undefined,
      ticket: ticket || undefined,
      metadata: {
        ...record.metadata,
        ...(rule.title ? { ruleTitle: rule.title } : {})
      }
    };
  });
};

module.exports = {
  enrichRecords,
  loadRuleMetadata,
  normalizeSeverity,
  ownerFromGitBlame,
  parseBlamePorcelain,
  ticketFromReason
};
