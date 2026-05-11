const childProcess = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { renderMarkdown } = require("./report");

class GitHubError extends Error {
  constructor(message) {
    super(message);
    this.exitCode = 4;
  }
}

const renderReportBody = (reportPath, options = {}) => {
  const report = JSON.parse(fs.readFileSync(path.resolve(reportPath), "utf8"));
  return renderMarkdown(report, {}, { redact: Boolean(options.redact) });
};

const postPrComment = (options = {}) => {
  if (!options.report) {
    const error = new GitHubError("--report is required");
    error.exitCode = 2;
    throw error;
  }
  const pr = options.pr || options.prNumber || process.env.GITHUB_REF_NAME;
  if (!pr && !options.dryRun) {
    const error = new GitHubError("--pr is required unless --dry-run is set");
    error.exitCode = 2;
    throw error;
  }

  const body = renderReportBody(options.report, options);
  if (options.dryRun) {
    process.stdout.write(body);
    return;
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "terrawaive-pr-comment-"));
  const bodyFile = path.join(tempDir, "body.md");
  fs.writeFileSync(bodyFile, body);
  const args = ["pr", "comment", String(pr), "--body-file", bodyFile];
  if (options.githubRepo || options.ghRepo) {
    args.push("--repo", options.githubRepo || options.ghRepo);
  }

  try {
    childProcess.execFileSync("gh", args, { stdio: "inherit" });
  } catch (error) {
    throw new GitHubError(`gh ${args.join(" ")} failed`);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
};

module.exports = {
  postPrComment,
  renderReportBody
};
