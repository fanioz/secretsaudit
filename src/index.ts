#!/usr/bin/env node
import { Command } from "commander";
import fs from "node:fs";
import path from "node:path";
import { scanDir, formatFindings } from "./scanner.js";

const program = new Command();

program
  .name("secretsaudit")
  .description("Scan node_modules for hardcoded secrets, API keys, tokens, and passwords")
  .version("1.0.0")
  .option("--json", "Output results as JSON", false)
  .option("--path <dir>", "Directory containing node_modules to scan", process.cwd())
  .option("--ignore <patterns...>", "Package names or patterns to ignore", [])
  .option("--severity <level>", "Minimum severity level (high, medium, low)", "low")
  .action((opts) => {
    const targetPath = path.resolve(opts.path);
    const modulesDir = path.join(targetPath, "node_modules");

    if (!fs.existsSync(modulesDir)) {
      console.error("No node_modules directory found at:", modulesDir);
      process.exit(2);
    }

    const findings = scanDir(modulesDir, {
      ignore: opts.ignore,
      severity: opts.severity,
      ignorePatterns: opts.ignore,
    });

    console.log(formatFindings(findings, opts.json));

    if (findings.length > 0) {
      process.exit(1);
    }
  });

program.parse();
