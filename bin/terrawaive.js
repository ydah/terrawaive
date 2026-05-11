#!/usr/bin/env node

const { main } = require("../src/cli");

main(process.argv.slice(2)).catch((error) => {
  console.error(`terrawaive: ${error.message}`);
  process.exit(error.exitCode || 4);
});
