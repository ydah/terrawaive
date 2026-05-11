const fs = require("node:fs");
const path = require("node:path");
const { normalizePath, relativePath } = require("./util");

const DEFAULT_EXCLUDED_DIRS = new Set([".git", ".terraform", ".terragrunt-cache", "node_modules", "vendor"]);

const isCandidatePath = (relative) => {
  const base = path.posix.basename(relative);
  return (
    relative.endsWith(".tf") ||
    relative.endsWith(".tf.json") ||
    base === ".trivyignore" ||
    base === ".trivyignore.yaml" ||
    base === ".trivyignore.yml" ||
    base === ".tflint.hcl" ||
    base === ".checkov.yaml" ||
    base === "checkov.yaml"
  );
};

const escapeRegex = (value) => value.replace(/[|\\{}()[\]^$+?.]/g, "\\$&");

const globToRegExp = (pattern) => {
  const normalized = normalizePath(pattern).replace(/^\.\//u, "");
  let source = "";
  for (let index = 0; index < normalized.length; index += 1) {
    const char = normalized[index];
    const next = normalized[index + 1];
    if (char === "*" && next === "*") {
      const after = normalized[index + 2];
      if (after === "/") {
        source += "(?:.*/)?";
        index += 2;
      } else {
        source += ".*";
        index += 1;
      }
      continue;
    }
    if (char === "*") {
      source += "[^/]*";
      continue;
    }
    if (char === "?") {
      source += "[^/]";
      continue;
    }
    source += escapeRegex(char);
  }
  return new RegExp(`^${source}$`);
};

const matchesAny = (relative, patterns) => {
  return (patterns || []).some((pattern) => globToRegExp(pattern).test(relative));
};

const hasGeneratedMarker = (absolutePath, markers) => {
  if (!markers || markers.length === 0) return false;
  const fd = fs.openSync(absolutePath, "r");
  try {
    const buffer = Buffer.alloc(4096);
    const bytes = fs.readSync(fd, buffer, 0, buffer.length, 0);
    const prefix = buffer.toString("utf8", 0, bytes);
    return markers.some((marker) => marker && prefix.includes(marker));
  } finally {
    fs.closeSync(fd);
  }
};

const discoverRepository = (repoRoot, config) => {
  const files = [];
  const diagnostics = [];
  const include = config.scan?.include || [];
  const exclude = config.scan?.exclude || [];
  const markers = config.scan?.generated_file_markers || [];
  const generatedAction = config.scan?.generated_file_action || "skip";

  const walk = (directory) => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const absolutePath = path.join(directory, entry.name);
      const relative = relativePath(repoRoot, absolutePath);
      if (entry.isDirectory()) {
        if (DEFAULT_EXCLUDED_DIRS.has(entry.name) || matchesAny(`${relative}/`, exclude) || matchesAny(relative, exclude)) {
          continue;
        }
        walk(absolutePath);
        continue;
      }
      if (!entry.isFile()) continue;
      if (!isCandidatePath(relative) && !matchesAny(relative, include)) continue;
      if (matchesAny(relative, exclude)) continue;
      if (hasGeneratedMarker(absolutePath, markers)) {
        diagnostics.push({
          type: "generated_file",
          filePath: relative,
          message: `generated file marker found; action=${generatedAction}`
        });
        if (generatedAction !== "warning") continue;
      }
      files.push({ absolutePath, relativePath: relative });
    }
  };

  walk(repoRoot);
  return {
    files: files.sort((left, right) => left.relativePath.localeCompare(right.relativePath)),
    diagnostics
  };
};

const discoverFiles = (repoRoot, config) => {
  return discoverRepository(repoRoot, config).files;
};

module.exports = {
  discoverRepository,
  discoverFiles,
  globToRegExp,
  isCandidatePath,
  matchesAny
};
