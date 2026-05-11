const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { scanRepository } = require("./scan");

const json = (response, status, body) => {
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store"
  });
  response.end(`${JSON.stringify(body, null, 2)}\n`);
};

const html = (response, body) => {
  response.writeHead(200, {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store"
  });
  response.end(body);
};

const escapeHtml = (value) => {
  return String(value ?? "")
    .replace(/&/gu, "&amp;")
    .replace(/</gu, "&lt;")
    .replace(/>/gu, "&gt;")
    .replace(/"/gu, "&quot;");
};

const loadReport = (options = {}) => {
  if (options.report) {
    return JSON.parse(fs.readFileSync(path.resolve(options.report), "utf8"));
  }
  return scanRepository(options).report;
};

const renderDashboard = (report) => {
  const violations = report.violations || [];
  const exceptions = report.exceptions || [];
  const rows = violations.slice(0, 100).map((violation) => {
    const exception = exceptions.find((record) => record.id === violation.exceptionId) || {};
    return `<tr>
      <td>${escapeHtml(violation.type)}</td>
      <td>${escapeHtml(exception.scanner || "-")}</td>
      <td>${escapeHtml(exception.ruleId || "-")}</td>
      <td>${escapeHtml(`${violation.filePath}:${violation.line || 1}`)}</td>
      <td>${escapeHtml(exception.owner || "-")}</td>
      <td>${escapeHtml(exception.expiresAt || "-")}</td>
      <td>${escapeHtml(violation.severity)}</td>
    </tr>`;
  }).join("");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>TerraWaive Dashboard</title>
  <style>
    :root {
      color-scheme: light;
      --bg: #f7f8fa;
      --surface: #ffffff;
      --border: #d9dee7;
      --text: #1d2530;
      --muted: #647083;
      --accent: #0f766e;
      --danger: #b42318;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      letter-spacing: 0;
    }
    header {
      border-bottom: 1px solid var(--border);
      background: var(--surface);
      padding: 16px 24px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-weight: 700;
    }
    .mark {
      width: 28px;
      height: 28px;
      border: 2px solid var(--accent);
      border-radius: 6px;
      position: relative;
    }
    .mark::after {
      content: "";
      position: absolute;
      left: 5px;
      right: 5px;
      top: 12px;
      height: 2px;
      background: var(--accent);
      transform: skewY(-18deg);
    }
    main {
      max-width: 1180px;
      margin: 0 auto;
      padding: 24px;
    }
    .summary {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 12px;
      margin-bottom: 24px;
    }
    .metric {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px;
    }
    .metric span {
      color: var(--muted);
      display: block;
      font-size: 12px;
      margin-bottom: 6px;
    }
    .metric strong {
      font-size: 26px;
      line-height: 1;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
    }
    th, td {
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      text-align: left;
      font-size: 14px;
      vertical-align: top;
    }
    th {
      color: var(--muted);
      font-size: 12px;
      text-transform: uppercase;
      background: #fbfcfe;
    }
    tr:last-child td { border-bottom: 0; }
    .status {
      color: ${report.summary?.violations_blocking > 0 ? "var(--danger)" : "var(--accent)"};
      font-weight: 700;
    }
    @media (max-width: 720px) {
      header { align-items: flex-start; flex-direction: column; }
      main { padding: 16px; }
      table { display: block; overflow-x: auto; white-space: nowrap; }
    }
  </style>
</head>
<body>
  <header>
    <div class="brand"><span class="mark" aria-hidden="true"></span><span>TerraWaive</span></div>
    <div class="status">${report.summary?.violations_blocking > 0 ? "BLOCKED" : "PASSED"}</div>
  </header>
  <main>
    <section class="summary" aria-label="Summary">
      <div class="metric"><span>Exceptions</span><strong>${escapeHtml(report.summary?.exceptions_total || 0)}</strong></div>
      <div class="metric"><span>Active</span><strong>${escapeHtml(report.summary?.active || 0)}</strong></div>
      <div class="metric"><span>Expired</span><strong>${escapeHtml(report.summary?.expired || 0)}</strong></div>
      <div class="metric"><span>Blocking</span><strong>${escapeHtml(report.summary?.violations_blocking || 0)}</strong></div>
      <div class="metric"><span>Warnings</span><strong>${escapeHtml(report.summary?.violations_warning || 0)}</strong></div>
    </section>
    <table>
      <thead>
        <tr><th>Type</th><th>Scanner</th><th>Rule</th><th>Location</th><th>Owner</th><th>Expires</th><th>Severity</th></tr>
      </thead>
      <tbody>${rows || '<tr><td colspan="7">No policy violations found.</td></tr>'}</tbody>
    </table>
  </main>
</body>
</html>`;
};

const readBody = (request) => {
  return new Promise((resolve, reject) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    request.on("error", reject);
  });
};

const createRequestHandler = (state) => {
  return async (request, response) => {
    try {
      const url = new URL(request.url, "http://127.0.0.1");
      if (request.method === "GET" && url.pathname === "/") {
        html(response, renderDashboard(state.report));
        return;
      }
      if (request.method === "GET" && url.pathname.endsWith("/exceptions")) {
        json(response, 200, state.report.exceptions || []);
        return;
      }
      if (request.method === "GET" && url.pathname.endsWith("/violations")) {
        json(response, 200, state.report.violations || []);
        return;
      }
      if (request.method === "GET" && url.pathname.endsWith("/trends")) {
        json(response, 200, state.scans.map((scan) => ({
          generated_at: scan.generated_at,
          summary: scan.summary
        })));
        return;
      }
      if (request.method === "POST" && url.pathname === "/api/v1/scans") {
        const body = await readBody(request);
        const report = JSON.parse(body);
        state.report = report;
        state.scans.push(report);
        json(response, 201, { ok: true, scans: state.scans.length });
        return;
      }
      json(response, 404, { error: "not found" });
    } catch (error) {
      json(response, 500, { error: error.message });
    }
  };
};

const createServer = (initialReport) => {
  const state = {
    report: initialReport,
    scans: initialReport ? [initialReport] : []
  };

  const server = http.createServer(createRequestHandler(state));

  return { server, state };
};

const startServer = (options = {}) => {
  const report = loadReport(options);
  const { server } = createServer(report);
  const host = options.host || "127.0.0.1";
  const port = Number(options.port || 3000);
  server.listen(port, host, () => {
    const address = server.address();
    process.stdout.write(`TerraWaive dashboard: http://${host}:${address.port}\n`);
  });
  return server;
};

module.exports = {
  createRequestHandler,
  createServer,
  loadReport,
  renderDashboard,
  startServer
};
