const DEFAULT_SECRET_PATTERNS = [
  "AKIA[0-9A-Z]{16}",
  "ASIA[0-9A-Z]{16}",
  "(token|secret|password|api[_-]?key)\\s*[:=]\\s*[^\\s\"']+",
  "gh[pousr]_[A-Za-z0-9_]{20,}"
];

const compilePatterns = (config) => {
  const configured = config.security?.secret_patterns || config.report?.redaction?.secret_patterns || [];
  return [...DEFAULT_SECRET_PATTERNS, ...configured]
    .filter(Boolean)
    .map((pattern) => new RegExp(pattern, "giu"));
};

const maskSecrets = (value, config = {}) => {
  if (typeof value !== "string") return value;
  return compilePatterns(config).reduce((text, pattern) => text.replace(pattern, "[secret-redacted]"), value);
};

const isSensitiveKey = (key) => {
  return [
    "rawText",
    "reason",
    "owner",
    "ticket",
    "approvedBy",
    "createdBy",
    "metadata"
  ].includes(key);
};

const redactValue = (key, value, config, options) => {
  if (value == null) return value;
  if (options?.redact && isSensitiveKey(key)) {
    if (key === "metadata" && value && typeof value === "object") return {};
    return "[redacted]";
  }
  if (typeof value === "string") return maskSecrets(value, config);
  return value;
};

const redactReport = (value, config = {}, options = {}, key = "") => {
  const redacted = redactValue(key, value, config, options);
  if (redacted !== value) return redacted;
  if (Array.isArray(value)) {
    return value.map((item) => redactReport(item, config, options));
  }
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([entryKey, entryValue]) => [
        entryKey,
        redactReport(entryValue, config, options, entryKey)
      ])
    );
  }
  return redacted;
};

module.exports = {
  maskSecrets,
  redactReport
};
