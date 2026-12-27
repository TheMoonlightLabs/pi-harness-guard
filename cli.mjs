#!/usr/bin/env node
/**
 * pi-harness-guard CLI — Zero-dependency CI/local auditor for secret leaks & test-cheating.
 * Usage:
 *   node cli.mjs audit <file-or-dir> [--json]
 *   node cli.mjs check-bash "<command>"
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import {
  VERSION,
  detectSecretLeak,
  detectTestCheating,
  detectDangerousBash,
  detectExfiltrationBash,
} from "./extensions/harness_guard.mjs";

const IGNORE_DIRS = new Set([".git", "node_modules", "__pycache__", ".venv", "dist"]);

function walk(target, out = []) {
  const st = statSync(target);
  if (st.isFile()) {
    out.push(target);
    return out;
  }
  if (st.isDirectory()) {
    for (const entry of readdirSync(target)) {
      if (IGNORE_DIRS.has(entry)) continue;
      walk(join(target, entry), out);
    }
  }
  return out;
}

const [, , cmd, target, flag] = process.argv;

if (!cmd || cmd === "--help" || cmd === "-h") {
  console.log(`pi-harness-guard v${VERSION} CLI\nUsage:\n  node cli.mjs audit <file-or-dir> [--json]\n  node cli.mjs check-bash "<command>"`);
  process.exit(0);
}

if (cmd === "check-bash") {
  const bashCmd = target || "";
  const danger = detectDangerousBash(bashCmd);
  const exfil = detectExfiltrationBash(bashCmd);
  const findings = [];
  if (danger) findings.push({ guard: "dangerous_bash", match: danger });
  if (exfil) findings.push({ guard: "exfiltration_gate", match: exfil });
  console.log(JSON.stringify({ ok: findings.length === 0, version: VERSION, findings }, null, 2));
  process.exit(findings.length === 0 ? 0 : 1);
}

if (cmd === "audit") {
  if (!target) {
    console.error("Error: missing <file-or-dir>");
    process.exit(2);
  }
  const files = walk(target);
  const findings = [];
  for (const file of files) {
    let content = "";
    try {
      content = readFileSync(file, "utf8");
    } catch {
      continue;
    }
    const sec = detectSecretLeak(content);
    if (sec) findings.push({ file, guard: "secret_leak", match: sec });
    const cheat = detectTestCheating(file, content);
    if (cheat) findings.push({ file, guard: "test_cheating", match: cheat });
  }
  const result = { ok: findings.length === 0, version: VERSION, files_scanned: files.length, findings };
  if (flag === "--json") {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`pi-harness-guard v${VERSION}: scanned ${files.length} files, ${findings.length} findings.`);
    for (const f of findings) console.log(`  [${f.guard}] ${f.file}: ${f.match}`);
  }
  process.exit(findings.length === 0 ? 0 : 1);
}

console.error(`Unknown command: ${cmd}`);
process.exit(2);
