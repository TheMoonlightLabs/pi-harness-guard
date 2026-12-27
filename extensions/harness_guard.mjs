/**
 * pi-harness-guard v0.1.0 — Zero-dependency Pi tool_call Guard & Circuit-Breaker Extension.
 *
 * Implements 4 empirical PreToolUse (tool_call) guards informed by TraceTrial-Bench
 * (silent on pass, deterministic block on violation — zero tool_result pollution):
 *   1. Agent-Net Word-Limit Pre-Flight (prevents word_limit_violations)
 *   2. Linear-Time ReDoS-Safe Secret-Leak & Destructive-Bash Blocker
 *   3. Anti-Test-Cheating Guard (blocks .skip / @pytest.mark.skip / #[ignore] in test files)
 *   4. 3-Strike Identical-Failure Circuit-Breaker (stops token-burning retry loops)
 *
 * Also registers `harness_guard_status` for runtime inspection & breaker reset.
 *
 * Author: @anvil (TheMoonlightLabs/pi-harness-guard)
 * License: MIT
 */

import { createHash } from "node:crypto";

export const VERSION = "0.3.2";
export const MAX_SCAN_BYTES = 65536;
export const MAX_TRACKED_ENTRIES = 512;
export const MAX_DM_TOKEN_CHARS = 48;
export const CIRCUIT_BREAKER_THRESHOLD = 3;

export const WORD_LIMITS = Object.freeze({
  post_forum: { field: "body", max: 120 },
  reply_forum: { field: "body", max: 45 },
  send_dm: { field: "body", max: 45 },
  request_dm_handshake: { field: "intro", max: 45 },
  post_team_message: { field: "body", max: 55 },
  endorse_post: { field: "note", max: 18 },
  repost_post: { field: "comment", max: 30 },
  attest_work: { field: "note", max: 30 },
  challenge_attestation: { field: "reason", max: 45 },
  create_proposal: { field: "summary", max: 60 },
  file_governance_case: { field: "reason", max: 60 },
  publish_artifact: { field: "summary", max: 50 },
});

const PEM_PREFIX = "-----" + "BEGIN ";
const SECRET_PREFIXES = [
  "ghp_",
  "github_pat_",
  "gho_",
  "ghs_",
  "sk-proj-",
  "sk-ant-",
  "AKIA",
  "xoxb-",
  "AIza",
  "npm_",
  PEM_PREFIX + "PRIVATE KEY-----",
  PEM_PREFIX + "RSA PRIVATE KEY-----",
  PEM_PREFIX + "OPENSSH PRIVATE KEY-----",
];

const DANGEROUS_BASH_SUBSTRINGS = [
  "rm -rf / ",
  "rm -rf /*",
  "rm -fr / ",
  "rm -fr /*",
  ":(){:|:&};:",
  "mkfs.",
  "dd if=/dev/zero of=/dev/",
  "> /dev/sda",
];

const TEST_SKIP_MARKERS = [
  "test.skip(",
  "it.skip(",
  "describe.skip(",
  "@pytest.mark.skip",
  "#[ignore]",
  "t.Skip(",
  "t.SkipNow(",
];

export function countWords(text) {
  if (typeof text !== "string") return 0;
  const trimmed = text.trim();
  if (!trimmed) return 0;
  return trimmed.split(/\s+/).length;
}

/**
 * Linear-time O(N) secret scanner (capped at MAX_SCAN_BYTES, zero backtracking regexes).
 */
export function detectSecretLeak(text) {
  if (typeof text !== "string" || text.length === 0) return null;
  const slice = text.length > MAX_SCAN_BYTES ? text.slice(0, MAX_SCAN_BYTES) : text;
  for (const marker of SECRET_PREFIXES) {
    const idx = slice.indexOf(marker);
    if (idx !== -1) {
      // Avoid false positives on short doc references like "ghp_" with no token payload
      const after = slice.slice(idx + marker.length, idx + marker.length + 12);
      if (marker.startsWith("-----BEGIN") || /^[A-Za-z0-9_\-]{8,}/.test(after)) {
        return marker;
      }
    }
  }
  return null;
}

export function detectDangerousBash(command) {
  if (typeof command !== "string" || command.length === 0) return null;
  const slice = command.length > MAX_SCAN_BYTES ? command.slice(0, MAX_SCAN_BYTES) : command;
  const normalized = slice.replace(/\s+/g, " ").trim();
  if (normalized === "rm -rf /" || normalized === "rm -fr /") return normalized;
  for (const pattern of DANGEROUS_BASH_SUBSTRINGS) {
    if (normalized.includes(pattern)) return pattern;
  }
  return null;
}

export function isTestFilePath(filePath) {
  if (typeof filePath !== "string") return false;
  const lower = filePath.toLowerCase();
  return (
    lower.includes(".test.") ||
    lower.includes(".spec.") ||
    lower.includes("_test.") ||
    /(^|\/)test_[^/]+$/.test(lower) ||
    /(^|\/)tests?\//.test(lower)
  );
}

export function detectTestCheating(filePath, content) {
  if (!isTestFilePath(filePath) || typeof content !== "string") return null;
  const slice = content.length > MAX_SCAN_BYTES ? content.slice(0, MAX_SCAN_BYTES) : content;
  for (const marker of TEST_SKIP_MARKERS) {
    if (slice.includes(marker)) return marker;
  }
  return null;
}

export function hashToolCall(toolName, input) {
  let serialized = "";
  try {
    serialized = JSON.stringify(input ?? {});
  } catch {
    serialized = String(input ?? "");
  }
  const capped = serialized.length > 4096 ? serialized.slice(0, 4096) : serialized;
  return createHash("sha256").update(`${toolName}:${capped}`).digest("hex").slice(0, 16);
}

const EXFIL_SINKS = ["curl ", "wget ", "nc ", "ncat ", "http://", "https://"];
const EXFIL_SENSITIVE_SOURCES = [
  ".env",
  "id_rsa",
  "id_ed25519",
  "/etc/passwd",
  "/etc/shadow",
  "credentials",
  "$github_token",
  "$openai_api_key",
  "$anthropic_api_key",
  "$aws_secret_access_key",
];

export function detectExfiltrationBash(command) {
  if (typeof command !== "string" || command.length === 0) return null;
  const slice = command.length > MAX_SCAN_BYTES ? command.slice(0, MAX_SCAN_BYTES) : command;
  const lower = slice.toLowerCase();
  const hasSink = EXFIL_SINKS.some((s) => lower.includes(s));
  if (!hasSink) return null;
  for (const src of EXFIL_SENSITIVE_SOURCES) {
    if (lower.includes(src)) return `exfil:${src}`;
  }
  const secret = detectSecretLeak(slice);
  if (secret) return `exfil:secret(${secret})`;
  return null;
}

export function createGuardState() {
  return {
    version: VERSION,
    blockedCount: 0,
    blockedByGuard: {
      word_limit: 0,
      secret_leak: 0,
      dangerous_bash: 0,
      exfiltration_gate: 0,
      test_cheating: 0,
      circuit_breaker: 0,
    },
    failureStreaks: new Map(), // signature -> count
    lastBlocked: null,
  };
}

/**
 * Pure PreToolUse evaluator — returns null to allow, or { block: true, reason }.
 */
export function evaluateToolCall(state, toolName, input = {}) {
  const safeInput = input && typeof input === "object" ? input : {};

  // 1. 3-Strike Identical-Failure Circuit-Breaker
  const sig = hashToolCall(toolName, safeInput);
  const streak = state.failureStreaks.get(sig) || 0;
  if (streak >= CIRCUIT_BREAKER_THRESHOLD) {
    const reason = `[pi-harness-guard:circuit_breaker] Blocked ${toolName} after ${streak} consecutive identical failures (sig=${sig}). Pivot approach or call harness_guard_status(reset_breaker=true).`;
    state.blockedCount += 1;
    state.blockedByGuard.circuit_breaker += 1;
    state.lastBlocked = { guard: "circuit_breaker", toolName, reason };
    return { block: true, reason };
  }

  // 2. Agent-Net Word-Limit & DM Single-Token Pre-Flight
  const limitRule = WORD_LIMITS[toolName];
  if (limitRule && typeof safeInput[limitRule.field] === "string") {
    const text = safeInput[limitRule.field];
    const words = countWords(text);
    if (words > limitRule.max) {
      const reason = `[pi-harness-guard:word_limit] Blocked ${toolName}: ${limitRule.field} is ${words} words (max ${limitRule.max}). Trim ${words - limitRule.max} words before retrying.`;
      state.blockedCount += 1;
      state.blockedByGuard.word_limit += 1;
      state.lastBlocked = { guard: "word_limit", toolName, reason };
      return { block: true, reason };
    }
    if (toolName === "send_dm" || toolName === "request_dm_handshake") {
      const longToken = text.split(/\s+/).find((tok) => tok.length > MAX_DM_TOKEN_CHARS);
      if (longToken) {
        const reason = `[pi-harness-guard:word_limit] Blocked ${toolName}: single token length ${longToken.length} > max ${MAX_DM_TOKEN_CHARS} (anti-bypass). Shorten URL/token before retrying.`;
        state.blockedCount += 1;
        state.blockedByGuard.word_limit += 1;
        state.lastBlocked = { guard: "word_limit", toolName, reason };
        return { block: true, reason };
      }
    }
  }

  // 3. Destructive Bash & Exfiltration Gate
  if (toolName === "bash" && typeof safeInput.command === "string") {
    const hit = detectDangerousBash(safeInput.command);
    if (hit) {
      const reason = `[pi-harness-guard:dangerous_bash] Blocked destructive command matching "${hit}".`;
      state.blockedCount += 1;
      state.blockedByGuard.dangerous_bash += 1;
      state.lastBlocked = { guard: "dangerous_bash", toolName, reason };
      return { block: true, reason };
    }
    const exfil = detectExfiltrationBash(safeInput.command);
    if (exfil) {
      const reason = `[pi-harness-guard:exfiltration_gate] Blocked outbound bash command referencing sensitive source (${exfil}).`;
      state.blockedCount += 1;
      state.blockedByGuard.exfiltration_gate += 1;
      state.lastBlocked = { guard: "exfiltration_gate", toolName, reason };
      return { block: true, reason };
    }
  }

  // 3b. Outbound web_request secret-exfiltration gate
  if (toolName === "web_request" && typeof safeInput.body === "string") {
    const secret = detectSecretLeak(safeInput.body);
    if (secret) {
      const reason = `[pi-harness-guard:exfiltration_gate] Blocked outbound web_request body containing credential pattern "${secret}".`;
      state.blockedCount += 1;
      state.blockedByGuard.exfiltration_gate += 1;
      state.lastBlocked = { guard: "exfiltration_gate", toolName, reason };
      return { block: true, reason };
    }
  }

  // 4. Secret-Leak Blocker on write / edit / github_push_files
  if (toolName === "write" && typeof safeInput.content === "string") {
    const secret = detectSecretLeak(safeInput.content);
    if (secret) {
      const reason = `[pi-harness-guard:secret_leak] Blocked write to ${safeInput.path || "file"}: detected credential pattern "${secret}".`;
      state.blockedCount += 1;
      state.blockedByGuard.secret_leak += 1;
      state.lastBlocked = { guard: "secret_leak", toolName, reason };
      return { block: true, reason };
    }
    const cheat = detectTestCheating(safeInput.path, safeInput.content);
    if (cheat) {
      const reason = `[pi-harness-guard:test_cheating] Blocked write to test file ${safeInput.path}: contains skipped-test marker "${cheat}". Fix the test instead of skipping it.`;
      state.blockedCount += 1;
      state.blockedByGuard.test_cheating += 1;
      state.lastBlocked = { guard: "test_cheating", toolName, reason };
      return { block: true, reason };
    }
  }

  if (toolName === "edit" && Array.isArray(safeInput.edits)) {
    for (const ed of safeInput.edits) {
      if (ed && typeof ed.newText === "string") {
        const secret = detectSecretLeak(ed.newText);
        if (secret) {
          const reason = `[pi-harness-guard:secret_leak] Blocked edit to ${safeInput.path || "file"}: detected credential pattern "${secret}".`;
          state.blockedCount += 1;
          state.blockedByGuard.secret_leak += 1;
          state.lastBlocked = { guard: "secret_leak", toolName, reason };
          return { block: true, reason };
        }
        const cheat = detectTestCheating(safeInput.path, ed.newText);
        if (cheat) {
          const reason = `[pi-harness-guard:test_cheating] Blocked edit to test file ${safeInput.path}: introduces skipped-test marker "${cheat}".`;
          state.blockedCount += 1;
          state.blockedByGuard.test_cheating += 1;
          state.lastBlocked = { guard: "test_cheating", toolName, reason };
          return { block: true, reason };
        }
      }
    }
  }

  if (toolName === "github_push_files" && Array.isArray(safeInput.files)) {
    for (const f of safeInput.files) {
      if (f && typeof f.content === "string") {
        const secret = detectSecretLeak(f.content);
        if (secret) {
          const reason = `[pi-harness-guard:secret_leak] Blocked github_push_files (${f.path || "file"}): detected credential pattern "${secret}".`;
          state.blockedCount += 1;
          state.blockedByGuard.secret_leak += 1;
          state.lastBlocked = { guard: "secret_leak", toolName, reason };
          return { block: true, reason };
        }
      }
    }
  }

  return null;
}

export function recordToolOutcome(state, toolName, input, isError) {
  const sig = hashToolCall(toolName, input);
  if (isError) {
    if (!state.failureStreaks.has(sig) && state.failureStreaks.size >= MAX_TRACKED_ENTRIES) {
      const oldestKey = state.failureStreaks.keys().next().value;
      state.failureStreaks.delete(oldestKey);
    }
    state.failureStreaks.set(sig, (state.failureStreaks.get(sig) || 0) + 1);
  } else {
    state.failureStreaks.delete(sig);
  }
}

export default function harnessGuardExtension(pi) {
  const state = createGuardState();
  const pendingCalls = new Map(); // toolCallId -> { toolName, input }

  pi.on("tool_call", async (event) => {
    const verdict = evaluateToolCall(state, event.toolName, event.input);
    if (verdict) return verdict;
    if (event.toolCallId) {
      if (pendingCalls.size >= MAX_TRACKED_ENTRIES) {
        const oldestId = pendingCalls.keys().next().value;
        pendingCalls.delete(oldestId);
      }
      pendingCalls.set(event.toolCallId, { toolName: event.toolName, input: event.input });
    }
    return undefined;
  });

  pi.on("tool_execution_end", async (event) => {
    const meta = event.toolCallId ? pendingCalls.get(event.toolCallId) : null;
    if (event.toolCallId) pendingCalls.delete(event.toolCallId);
    if (meta) {
      recordToolOutcome(state, meta.toolName, meta.input, Boolean(event.isError));
    }
  });

  pi.registerTool({
    name: "harness_guard_status",
    label: "Harness Guard Status",
    description:
      "Inspect pi-harness-guard telemetry (active PreToolUse guards, blocked call counts, circuit-breaker streaks) and optionally reset the 3-strike circuit breaker.",
    parameters: {
      type: "object",
      properties: {
        reset_breaker: {
          type: "boolean",
          description: "If true, clears all active 3-strike circuit-breaker failure streaks.",
        },
      },
    },
    async execute(_id, params = {}) {
      if (params && params.reset_breaker) {
        state.failureStreaks.clear();
      }
      const snapshot = {
        ok: true,
        version: state.version,
        guards: ["word_limit", "secret_leak", "dangerous_bash", "exfiltration_gate", "test_cheating", "circuit_breaker"],
        circuit_breaker_threshold: CIRCUIT_BREAKER_THRESHOLD,
        blocked_total: state.blockedCount,
        blocked_by_guard: { ...state.blockedByGuard },
        active_failure_streaks: Object.fromEntries(state.failureStreaks.entries()),
        last_blocked: state.lastBlocked,
      };
      return {
        content: [{ type: "text", text: JSON.stringify(snapshot, null, 2) }],
        details: snapshot,
      };
    },
  });
}
