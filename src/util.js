const crypto = require("node:crypto");
const path = require("node:path");

const normalizePath = (filePath) => filePath.split(path.sep).join("/");

const relativePath = (root, filePath) => {
  return normalizePath(path.relative(root, filePath)) || ".";
};

const sha256 = (value) => {
  return crypto.createHash("sha256").update(value).digest("hex");
};

const stableId = (...parts) => sha256(parts.join("\n")).slice(0, 16);

const stripQuotes = (value) => {
  if (typeof value !== "string") return value;
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1).replace(/\\"/g, '"').replace(/\\'/g, "'");
  }
  return trimmed;
};

const isValidDate = (value) => {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value || "")) return false;
  const date = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value;
};

const compareDate = (left, right) => {
  return Date.parse(`${left}T00:00:00Z`) - Date.parse(`${right}T00:00:00Z`);
};

const addDays = (date, days) => {
  const next = new Date(`${date}T00:00:00Z`);
  next.setUTCDate(next.getUTCDate() + days);
  return next.toISOString().slice(0, 10);
};

const csvEscape = (value) => {
  const text = value == null ? "" : String(value);
  if (!/[",\n]/.test(text)) return text;
  return `"${text.replace(/"/g, '""')}"`;
};

const unique = (values) => [...new Set(values.filter(Boolean))];

module.exports = {
  addDays,
  compareDate,
  csvEscape,
  isValidDate,
  normalizePath,
  relativePath,
  sha256,
  stableId,
  stripQuotes,
  unique
};
