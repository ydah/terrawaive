const fs = require("node:fs");
const path = require("node:path");
const { diffRepository } = require("./diff");
const { postPrComment } = require("./github");
const { isBlocking } = require("./policy");
const { renderMarkdown, writeReports } = require("./report");
const { parseFailOn, scanRepository } = require("./scan");
const { startServer } = require("./server");

const VERSION = "0.1.0";

const usage = () => `TerraWaive ${VERSION}

Usage:
  terrawaive scan --repo . --format json,markdown --out out
  terrawaive diff --base-ref origin/main --head-ref HEAD --format markdown,json
  terrawaive inventory --repo . --format csv
  terrawaive validate-metadata --repo .
  terrawaive render-pr-comment --report out/report.json
  terrawaive comment-pr --report out/report.json --pr 123
  terrawaive serve --report out/report.json --port 3000

Options:
  --repo <path>          Repository root (default: .)
  --config <path>        .terrawaive.yaml path
  --format <list>        json, markdown, sarif, csv
  --out <path>           Output file or directory
  --today <YYYY-MM-DD>   Fixed policy date for tests
  --branch <name>        Override branch metadata
  --commit-sha <sha>     Override commit metadata
  --fail-on <list>       Override blocking violation types
  --scanner-result <p>   Scanner JSON/SARIF result file (repeatable)
  --strict-stale         Treat unmatched exceptions as stale violations
  --redact               Redact sensitive fields in reports/comments
`;

const parseArgs = (argv) => {
  const options = { _: [] };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (!arg.startsWith("--")) {
      options._.push(arg);
      continue;
    }
    const [rawKey, inlineValue] = arg.slice(2).split(/=(.*)/su).filter((part) => part !== undefined);
    const key = rawKey.replace(/-([a-z])/gu, (_, char) => char.toUpperCase());
    const value = inlineValue !== undefined ? inlineValue : argv[index + 1];
    if (inlineValue === undefined && value && !value.startsWith("--")) index += 1;
    const finalValue = inlineValue !== undefined ? inlineValue : value && !value.startsWith("--") ? value : true;
    if (options[key] !== undefined) {
      options[key] = Array.isArray(options[key]) ? [...options[key], finalValue] : [options[key], finalValue];
    } else {
      options[key] = finalValue;
    }
  }
  return options;
};

const formatsFrom = (value, fallback = ["json"]) => {
  if (!value) return fallback;
  const raw = Array.isArray(value) ? value.join(",") : String(value);
  return raw.split(",").map((item) => item.trim()).filter(Boolean);
};

const exitCodeFor = (report, config, failOn) => {
  const override = parseFailOn(failOn);
  const parseFailed = (report.diagnostics || []).some((diagnostic) => diagnostic.type === "parse_failed");
  const parseErrorsBlocking = Boolean(config.policy?.parse_errors?.blocking) || override?.includes("parse_failed");
  if (parseFailed && parseErrorsBlocking) return 3;
  return report.violations.some((violation) => isBlocking(violation, config, override)) ? 1 : 0;
};

const runScanLike = (options, forcedFormats) => {
  const { report, config } = scanRepository(options);
  const formats = forcedFormats || formatsFrom(options.format);
  writeReports(report, formats, options.out, config, { redact: Boolean(options.redact) });
  return exitCodeFor(report, config, options.failOn);
};

const runDiff = (options) => {
  const { report, config } = diffRepository(options);
  writeReports(report, formatsFrom(options.format, ["markdown"]), options.out, config, { redact: Boolean(options.redact) });
  return exitCodeFor(report, config, options.failOn);
};

const runRenderPrComment = (options) => {
  if (!options.report) {
    const error = new Error("--report is required");
    error.exitCode = 2;
    throw error;
  }
  const report = JSON.parse(fs.readFileSync(path.resolve(options.report), "utf8"));
  process.stdout.write(renderMarkdown(report, {}, { redact: Boolean(options.redact) }));
  return 0;
};

const main = async (argv) => {
  const options = parseArgs(argv);
  const command = options._[0];
  if (!command || options.help || command === "help") {
    process.stdout.write(usage());
    return;
  }
  if (options.version || command === "version") {
    process.stdout.write(`${VERSION}\n`);
    return;
  }

  let exitCode = 0;
  if (command === "scan") {
    exitCode = runScanLike(options);
  } else if (command === "inventory") {
    runScanLike(options, formatsFrom(options.format, ["csv"]));
    exitCode = 0;
  } else if (command === "validate-metadata") {
    const { report, config } = scanRepository(options);
    exitCode = exitCodeFor(report, config, options.failOn);
    if (!options.quiet) {
      process.stdout.write(`${report.summary.violations_blocking} blocking violations, ${report.summary.violations_warning} warnings\n`);
    }
  } else if (command === "diff") {
    exitCode = runDiff(options);
  } else if (command === "render-pr-comment") {
    exitCode = runRenderPrComment(options);
  } else if (command === "comment-pr") {
    postPrComment(options);
    exitCode = 0;
  } else if (command === "serve") {
    startServer(options);
    return;
  } else {
    const error = new Error(`unknown command: ${command}`);
    error.exitCode = 2;
    throw error;
  }

  if (exitCode) process.exit(exitCode);
};

module.exports = {
  exitCodeFor,
  main,
  parseArgs
};
