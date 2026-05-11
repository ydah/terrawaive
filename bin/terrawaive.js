#!/usr/bin/env node

const childProcess = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const binary = path.join(__dirname, "terrawaive");
const args = process.argv.slice(2);

const run = (command, commandArgs, options = {}) => {
  const result = childProcess.spawnSync(command, commandArgs, {
    cwd: root,
    stdio: "inherit",
    ...options
  });
  if (result.error) {
    throw result.error;
  }
  process.exit(result.status ?? 0);
};

try {
  if (fs.existsSync(binary)) {
    run(binary, args);
  }
  run("go", ["run", "./cmd/terrawaive", ...args], {
    env: {
      ...process.env,
      GOCACHE: process.env.GOCACHE || path.join("/private/tmp", "terrawaive-go-build")
    }
  });
} catch (error) {
  console.error(`terrawaive: failed to run Go CLI: ${error.message}`);
  console.error("Build it with: go build -o bin/terrawaive ./cmd/terrawaive");
  process.exit(4);
}
