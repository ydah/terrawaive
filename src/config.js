const fs = require("node:fs");
const path = require("node:path");
const { stripQuotes } = require("./util");

const DEFAULT_CONFIG = {
  version: 1,
  repository: "",
  scan: {
    include: ["**/*.tf", "**/*.tf.json", ".trivyignore", ".trivyignore.yaml", ".trivyignore.yml", ".tflint.hcl"],
    exclude: [".terraform/**", ".git/**", "vendor/**", "node_modules/**", "**/.terragrunt-cache/**"],
    generated_file_markers: [],
    generated_file_action: "skip"
  },
  metadata: {
    parse_nearby_comments: true,
    nearby_comment_lines: 2
  },
  ownership: {
    default_owner: "",
    rules: [],
    codeowners_file: ".github/CODEOWNERS",
    allowed_owners: [],
    git_blame: {
      enabled: false,
      redact_personal_info: true,
      author_map: {}
    }
  },
  policy: {
    required_fields: {
      reason: true,
      owner: true,
      ticket: true,
      expires_at: true
    },
    ticket: {
      patterns: []
    },
    max_ttl_days: {
      critical: 30,
      high: 60,
      medium: 180,
      low: 365,
      info: 365,
      unknown: 90
    },
    forbidden_reasons: ["todo", "temporary", "ignore", "n/a", "fix later"],
    scope_rules: {
      disallow_global: true,
      disallow_file_scope_for: ["critical", "high"],
      disallow_module_scope_for: ["critical"],
      max_tflint_file_ignore_rules: 3
    },
    stale_detection: {
      enabled: true,
      require_scanner_results_for_high_confidence: true,
      strict: false
    },
    parse_errors: {
      blocking: false
    },
    owners: {
      allowed: [],
      require_group_prefix: false
    },
    duplicates: {
      same_rule_same_scope: "error",
      same_rule_same_file: "warn"
    },
    fail_on: [
      "expired",
      "missing_reason",
      "missing_owner",
      "missing_ticket",
      "missing_expiration",
      "scope_too_broad",
      "stale"
    ]
  },
  rule_metadata_files: [],
  report: {
    markdown: {
      max_rows: 100,
      group_by: "violation_type"
    },
    sarif: {
      enabled: true
    },
    redaction: {
      public_pr: false,
      secret_patterns: []
    }
  },
  security: {
    secret_patterns: []
  }
};

class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.exitCode = 2;
  }
}

const stripYamlComment = (line) => {
  let quote = "";
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index];
    if (quote) {
      if (char === quote && line[index - 1] !== "\\") quote = "";
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      continue;
    }
    if (char === "#") return line.slice(0, index);
  }
  return line;
};

const preprocessYaml = (source) => {
  return source
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line) => stripYamlComment(line).replace(/\s+$/u, ""))
    .filter((line) => line.trim())
    .map((line) => ({
      indent: line.match(/^\s*/u)[0].length,
      text: line.trim()
    }));
};

const splitKeyValue = (text) => {
  let quote = "";
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (quote) {
      if (char === quote && text[index - 1] !== "\\") quote = "";
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      continue;
    }
    if (char === ":") {
      return [text.slice(0, index).trim(), text.slice(index + 1).trim()];
    }
  }
  return [text.trim(), ""];
};

const parseScalar = (value) => {
  const trimmed = value.trim();
  if (trimmed === "") return "";
  if (trimmed === "true") return true;
  if (trimmed === "false") return false;
  if (trimmed === "null" || trimmed === "~") return null;
  if (/^-?\d+$/u.test(trimmed)) return Number(trimmed);
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    return inner.split(",").map((item) => parseScalar(item.trim()));
  }
  return stripQuotes(trimmed);
};

const parseYamlBlock = (lines, startIndex, indent) => {
  if (startIndex >= lines.length || lines[startIndex].indent < indent) {
    return [{}, startIndex];
  }

  if (lines[startIndex].text.startsWith("- ")) {
    const list = [];
    let index = startIndex;
    while (index < lines.length && lines[index].indent === indent && lines[index].text.startsWith("- ")) {
      const itemText = lines[index].text.slice(2).trim();
      index += 1;
      let item;
      if (!itemText) {
        [item, index] = parseYamlBlock(lines, index, indent + 2);
      } else if (itemText.includes(":")) {
        const [key, value] = splitKeyValue(itemText);
        item = {};
        if (value) item[key] = parseScalar(value);
        else {
          let nested;
          [nested, index] = parseYamlBlock(lines, index, indent + 2);
          item[key] = nested;
        }
        if (index < lines.length && lines[index].indent > indent) {
          let nested;
          [nested, index] = parseYamlBlock(lines, index, indent + 2);
          if (nested && typeof nested === "object" && !Array.isArray(nested)) {
            item = { ...item, ...nested };
          }
        }
      } else {
        item = parseScalar(itemText);
        if (index < lines.length && lines[index].indent > indent) {
          let ignored;
          [ignored, index] = parseYamlBlock(lines, index, indent + 2);
        }
      }
      list.push(item);
    }
    return [list, index];
  }

  const object = {};
  let index = startIndex;
  while (index < lines.length && lines[index].indent === indent && !lines[index].text.startsWith("- ")) {
    const [key, value] = splitKeyValue(lines[index].text);
    index += 1;
    if (!key) continue;
    if (value) {
      object[key] = parseScalar(value);
      continue;
    }
    if (index < lines.length && lines[index].indent > indent) {
      let nested;
      [nested, index] = parseYamlBlock(lines, index, lines[index].indent);
      object[key] = nested;
    } else {
      object[key] = {};
    }
  }
  return [object, index];
};

const parseYaml = (source) => {
  const lines = preprocessYaml(source);
  if (lines.length === 0) return {};
  const [value] = parseYamlBlock(lines, 0, lines[0].indent);
  return value;
};

const deepMerge = (base, override) => {
  if (Array.isArray(base) || Array.isArray(override)) {
    return override === undefined ? base : override;
  }
  if (!base || typeof base !== "object" || !override || typeof override !== "object") {
    return override === undefined ? base : override;
  }
  const merged = { ...base };
  for (const [key, value] of Object.entries(override)) {
    merged[key] = deepMerge(base[key], value);
  }
  return merged;
};

const readConfigFile = (configPath) => {
  const source = fs.readFileSync(configPath, "utf8");
  if (configPath.endsWith(".json") || source.trim().startsWith("{")) {
    return JSON.parse(source);
  }
  return parseYaml(source);
};

const loadConfig = (repoRoot, explicitPath) => {
  const defaultPath = path.join(repoRoot, ".terrawaive.yaml");
  const configPath = explicitPath ? path.resolve(repoRoot, explicitPath) : defaultPath;
  if (!fs.existsSync(configPath)) {
    if (explicitPath) throw new ConfigError(`config file not found: ${configPath}`);
    return { config: structuredClone(DEFAULT_CONFIG), path: "" };
  }

  try {
    const parsed = readConfigFile(configPath);
    const config = deepMerge(structuredClone(DEFAULT_CONFIG), parsed);
    return { config, path: configPath };
  } catch (error) {
    throw new ConfigError(`failed to parse config ${configPath}: ${error.message}`);
  }
};

module.exports = {
  ConfigError,
  DEFAULT_CONFIG,
  loadConfig,
  parseYaml
};
