const { addDays, compareDate, isValidDate, stableId } = require("./util");

const violationText = {
  missing_reason: {
    severity: "high",
    message: "Exception is missing a specific risk acceptance reason.",
    remediation: "Add reason=\"...\" with a concrete risk acceptance explanation."
  },
  missing_owner: {
    severity: "high",
    message: "Exception is missing an accountable owner.",
    remediation: "Add owner=team-name or configure ownership rules."
  },
  missing_ticket: {
    severity: "medium",
    message: "Exception is missing a tracking ticket.",
    remediation: "Add ticket=SEC-1234 or another configured ticket identifier."
  },
  missing_expiration: {
    severity: "high",
    message: "Exception is missing an expiration date.",
    remediation: "Add expires=YYYY-MM-DD within the policy TTL."
  },
  expired: {
    severity: "critical",
    message: "Exception has expired.",
    remediation: "Remove the exception or renew it through the approval process."
  },
  expiration_too_long: {
    severity: "medium",
    message: "Exception expiration exceeds the maximum TTL for its severity.",
    remediation: "Shorten expires=YYYY-MM-DD or move permanent acceptance into a registry."
  },
  scope_too_broad: {
    severity: "high",
    message: "Exception scope is broader than policy allows.",
    remediation: "Constrain the waiver to a resource/block/path-specific scope."
  },
  duplicate: {
    severity: "low",
    message: "Duplicate exception detected for the same rule and scope.",
    remediation: "Keep one exception and remove the duplicate."
  },
  stale: {
    severity: "medium",
    message: "Exception did not match any current scanner finding.",
    remediation: "Remove the exception if the finding no longer exists, or verify scanner output coverage."
  },
  disallowed_scanner: {
    severity: "medium",
    message: "Exception uses a scanner that is disabled or disallowed by policy.",
    remediation: "Remove the stale scanner waiver or enable the scanner in policy."
  },
  invalid_owner: {
    severity: "medium",
    message: "Exception owner is not allowed by policy.",
    remediation: "Use an allowed team owner."
  },
  invalid_ticket_format: {
    severity: "medium",
    message: "Exception ticket does not match configured patterns.",
    remediation: "Use a ticket identifier matching policy.ticket.patterns."
  },
  invalid_rule_id: {
    severity: "medium",
    message: "Exception rule id is missing or invalid.",
    remediation: "Use the scanner's canonical rule identifier."
  }
};

const required = (config, key) => {
  return Boolean(config.policy?.required_fields?.[key]);
};

const normalizedReason = (reason) => String(reason || "").trim().toLowerCase().replace(/[.。!！\s]+$/u, "");

const hasUsefulReason = (reason, forbidden) => {
  const normalized = normalizedReason(reason);
  if (!normalized) return false;
  return !(forbidden || []).map((value) => normalizedReason(value)).includes(normalized);
};

const ownerAllowed = (owner, config) => {
  if (!owner) return true;
  const allowed = [
    ...(config.ownership?.allowed_owners || []),
    ...(config.policy?.owners?.allowed || [])
  ];
  if (allowed.length > 0 && !allowed.includes(owner)) return false;
  if (config.policy?.owners?.require_group_prefix && !owner.startsWith("team-")) return false;
  return true;
};

const ticketMatches = (ticket, config) => {
  if (!ticket) return true;
  const patterns = config.policy?.ticket?.patterns || [];
  if (patterns.length === 0) return true;
  return patterns.some((pattern) => new RegExp(`^(?:${pattern})$`, "u").test(ticket));
};

const ttlTooLong = (record, today, config) => {
  if (!record.expiresAt || !isValidDate(record.expiresAt)) return false;
  const severity = record.severity || "unknown";
  const ttl = config.policy?.max_ttl_days?.[severity] ?? config.policy?.max_ttl_days?.unknown ?? 90;
  const startDate = record.createdAt && isValidDate(record.createdAt) ? record.createdAt : today;
  return compareDate(record.expiresAt, addDays(startDate, ttl)) > 0;
};

const scopeTooBroad = (record, config) => {
  const scopeRules = config.policy?.scope_rules || {};
  if (record.scope === "global" && scopeRules.disallow_global) return true;
  if (record.scope === "file" && (scopeRules.disallow_file_scope_for || []).includes(record.severity)) return true;
  if (record.scope === "module" && (scopeRules.disallow_module_scope_for || []).includes(record.severity)) return true;
  if (
    record.scanner === "tflint" &&
    record.scope === "file" &&
    Number(record.metadata?.ruleCount || 1) > (scopeRules.max_tflint_file_ignore_rules ?? 3)
  ) {
    return true;
  }
  return false;
};

const scannerAllowed = (record, config) => {
  const scanners = config.policy?.scanners || config.scanners || {};
  const enabled = scanners.enabled || scanners.allowed || [];
  const disabled = scanners.disabled || scanners.deprecated || [];
  if (enabled.length > 0 && !enabled.includes(record.scanner)) return false;
  return !disabled.includes(record.scanner);
};

const makeViolation = (record, type) => {
  const text = violationText[type];
  return {
    id: stableId(record.id, type, record.filePath, String(record.startLine)),
    exceptionId: record.id,
    type,
    severity: text.severity,
    message: text.message,
    filePath: record.filePath,
    line: record.startLine,
    remediation: text.remediation
  };
};

const evaluateRecord = (record, today, config) => {
  const violations = [];
  if (!record.ruleId) violations.push(makeViolation(record, "invalid_rule_id"));
  if (!scannerAllowed(record, config)) {
    violations.push(makeViolation(record, "disallowed_scanner"));
  }
  if (required(config, "reason") && !hasUsefulReason(record.reason, config.policy?.forbidden_reasons)) {
    violations.push(makeViolation(record, "missing_reason"));
  }
  if (required(config, "owner") && !record.owner) {
    violations.push(makeViolation(record, "missing_owner"));
  }
  if (record.owner && !ownerAllowed(record.owner, config)) {
    violations.push(makeViolation(record, "invalid_owner"));
  }
  if (required(config, "ticket") && !record.ticket) {
    violations.push(makeViolation(record, "missing_ticket"));
  }
  if (record.ticket && !ticketMatches(record.ticket, config)) {
    violations.push(makeViolation(record, "invalid_ticket_format"));
  }
  if (required(config, "expires_at") && !record.expiresAt) {
    violations.push(makeViolation(record, "missing_expiration"));
  }
  if (record.expiresAt && (!isValidDate(record.expiresAt) || compareDate(record.expiresAt, today) < 0)) {
    violations.push(makeViolation(record, "expired"));
  }
  if (ttlTooLong(record, today, config)) {
    violations.push(makeViolation(record, "expiration_too_long"));
  }
  if (scopeTooBroad(record, config)) {
    violations.push(makeViolation(record, "scope_too_broad"));
  }
  if (record.stale && config.policy?.stale_detection?.enabled !== false) {
    violations.push(makeViolation(record, "stale"));
  }
  return violations;
};

const duplicateViolations = (records) => {
  const seen = new Map();
  const violations = [];
  for (const record of records) {
    const key = [
      record.scanner,
      record.ruleId,
      record.scope,
      record.terraformAddress || "",
      record.filePath
    ].join("\n");
    if (seen.has(key)) violations.push(makeViolation(record, "duplicate"));
    else seen.set(key, record);
  }
  return violations;
};

const statusForRecord = (record, violations, today) => {
  if (record.expiresAt && isValidDate(record.expiresAt) && compareDate(record.expiresAt, today) < 0) return "expired";
  if (violations.some((violation) => violation.exceptionId === record.id && violation.type === "stale")) return "stale";
  if (violations.some((violation) => violation.exceptionId === record.id && violation.type !== "duplicate")) return "invalid";
  return "active";
};

const evaluatePolicy = (records, config, options = {}) => {
  const today = options.today || new Date().toISOString().slice(0, 10);
  const perRecord = records.flatMap((record) => evaluateRecord(record, today, config));
  const violations = [...perRecord, ...duplicateViolations(records)];
  const exceptions = records.map((record) => ({
    ...record,
    status: statusForRecord(record, violations, today)
  }));
  return { exceptions, violations };
};

const isBlocking = (violation, config, failOnOverride) => {
  const failOn = failOnOverride || config.policy?.fail_on || [];
  return failOn.includes(violation.type);
};

module.exports = {
  evaluatePolicy,
  hasUsefulReason,
  isBlocking,
  ticketMatches
};
