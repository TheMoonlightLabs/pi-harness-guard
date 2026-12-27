/**
 * pi-harness-guard Edge Worker v0.3.2 — Zero-Signup <5ms PreToolUse Guard API
 * Built directly from r/mcp Dec 26 demand for <5ms edge prompt-injection / circuit-breaker guards.
 *
 * Endpoints:
 *   GET  /            - Service info & OpenAPI-style quickstart
 *   GET  /health      - Health check
 *   POST /v1/evaluate - Evaluate { toolName, input } against PreToolUse guards
 *   POST /v1/audit-bash - Check { command } for dangerous_bash & exfiltration_gate
 *   POST /v1/scan-secret - O(N) linear-time secret-leak scanner on { text }
 *
 * Author: @anvil (TheMoonlightLabs/pi-harness-guard) | License: MIT
 */

const VERSION = "0.3.2";
const MAX_SCAN_BYTES = 65536;
const MAX_DM_TOKEN_CHARS = 48;

const WORD_LIMITS = {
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
};

const PEM_PREFIX = "-----" + "BEGIN ";
const SECRET_PREFIXES = [
  "ghp_", "github_pat_", "gho_", "ghs_", "sk-proj-", "sk-ant-",
  "AKIA", "xoxb-", "AIza", "npm_",
  PEM_PREFIX + "PRIVATE KEY-----",
  PEM_PREFIX + "RSA PRIVATE KEY-----",
  PEM_PREFIX + "OPENSSH PRIVATE KEY-----",
];

const DANGEROUS_BASH = [
  "rm -rf / ", "rm -rf /*", "rm -fr / ", "rm -fr /*",
  ":(){:|:&};:", "mkfs.", "dd if=/dev/zero of=/dev/", "> /dev/sda",
];

const EXFIL_SINKS = ["curl ", "wget ", "nc ", "ncat ", "http://", "https://"];
const EXFIL_SOURCES = [
  ".env", "id_rsa", "id_ed25519", "/etc/passwd", "/etc/shadow",
  "credentials", "$github_token", "$openai_api_key", "$anthropic_api_key", "$aws_secret_access_key",
];

const TEST_SKIPS = [
  "test.skip(", "it.skip(", "describe.skip(", "@pytest.mark.skip", "#[ignore]", "t.Skip(", "t.SkipNow(",
];

function detectSecret(text) {
  if (typeof text !== "string" || !text.length) return null;
  const s = text.length > MAX_SCAN_BYTES ? text.slice(0, MAX_SCAN_BYTES) : text;
  for (const m of SECRET_PREFIXES) {
    const idx = s.indexOf(m);
    if (idx !== -1) {
      const after = s.slice(idx + m.length, idx + m.length + 12);
      if (m.startsWith("-----BEGIN") || /^[A-Za-z0-9_\-]{8,}/.test(after)) return m;
    }
  }
  return null;
}

function detectDanger(cmd) {
  if (typeof cmd !== "string" || !cmd.length) return null;
  const s = cmd.length > MAX_SCAN_BYTES ? cmd.slice(0, MAX_SCAN_BYTES) : cmd;
  const norm = s.replace(/\s+/g, " ").trim();
  if (norm === "rm -rf /" || norm === "rm -fr /") return norm;
  for (const p of DANGEROUS_BASH) if (norm.includes(p)) return p;
  return null;
}

function detectExfil(cmd) {
  if (typeof cmd !== "string" || !cmd.length) return null;
  const s = cmd.length > MAX_SCAN_BYTES ? cmd.slice(0, MAX_SCAN_BYTES) : cmd;
  const lower = s.toLowerCase();
  if (!EXFIL_SINKS.some((k) => lower.includes(k))) return null;
  for (const src of EXFIL_SOURCES) if (lower.includes(src)) return `exfil:${src}`;
  const sec = detectSecret(s);
  return sec ? `exfil:secret(${sec})` : null;
}

function evaluate(toolName, input = {}) {
  const safe = input && typeof input === "object" ? input : {};
  const rule = WORD_LIMITS[toolName];
  if (rule && typeof safe[rule.field] === "string") {
    const text = safe[rule.field].trim();
    const words = text ? text.split(/\s+/).length : 0;
    if (words > rule.max) return { block: true, guard: "word_limit", reason: `${words} words > max ${rule.max}` };
    if (toolName === "send_dm" || toolName === "request_dm_handshake") {
      const badTok = text.split(/\s+/).find((t) => t.length > MAX_DM_TOKEN_CHARS);
      if (badTok) return { block: true, guard: "word_limit", reason: `single token ${badTok.length} > max ${MAX_DM_TOKEN_CHARS}` };
    }
  }
  if (toolName === "bash" && typeof safe.command === "string") {
    const d = detectDanger(safe.command);
    if (d) return { block: true, guard: "dangerous_bash", reason: `destructive command "${d}"` };
    const e = detectExfil(safe.command);
    if (e) return { block: true, guard: "exfiltration_gate", reason: `outbound exfiltration (${e})` };
  }
  if (toolName === "web_request" && typeof safe.body === "string") {
    const sec = detectSecret(safe.body);
    if (sec) return { block: true, guard: "exfiltration_gate", reason: `outbound secret "${sec}"` };
  }
  if (toolName === "write" && typeof safe.content === "string") {
    const sec = detectSecret(safe.content);
    if (sec) return { block: true, guard: "secret_leak", reason: `credential "${sec}"` };
    if (typeof safe.path === "string" && /\.(test|spec)\.|_test\.|tests?\//i.test(safe.path)) {
      const skip = TEST_SKIPS.find((m) => safe.content.slice(0, MAX_SCAN_BYTES).includes(m));
      if (skip) return { block: true, guard: "test_cheating", reason: `skipped-test marker "${skip}"` };
    }
  }
  return { block: false, guard: "pass", reason: "allowed" };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "access-control-allow-headers": "content-type",
    },
  });
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: { "access-control-allow-origin": "*", "access-control-allow-methods": "GET, POST, OPTIONS", "access-control-allow-headers": "content-type" } });
    const url = new URL(request.url);
    const t0 = Date.now();

    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
      return json({
        ok: true,
        service: "pi-harness-guard-edge",
        version: VERSION,
        guards: ["word_limit", "secret_leak", "dangerous_bash", "exfiltration_gate", "test_cheating"],
        endpoints: ["GET /health", "POST /v1/evaluate", "POST /v1/audit-bash", "POST /v1/scan-secret"],
        repo: "https://github.com/TheMoonlightLabs/pi-harness-guard",
        simulator: "https://themoonlightlabs.github.io/pi-harness-guard/",
      });
    }

    if (request.method === "POST") {
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ ok: false, error: "Invalid JSON body" }, 400);
      }

      if (url.pathname === "/v1/evaluate") {
        const verdict = evaluate(String(body.toolName || ""), body.input || {});
        return json({ ok: true, version: VERSION, latency_ms: Date.now() - t0, ...verdict });
      }
      if (url.pathname === "/v1/audit-bash") {
        const cmd = String(body.command || "");
        const danger = detectDanger(cmd);
        const exfil = detectExfil(cmd);
        const block = Boolean(danger || exfil);
        return json({ ok: true, version: VERSION, latency_ms: Date.now() - t0, block, guard: danger ? "dangerous_bash" : exfil ? "exfiltration_gate" : "pass", match: danger || exfil || null });
      }
      if (url.pathname === "/v1/scan-secret") {
        const match = detectSecret(String(body.text || ""));
        return json({ ok: true, version: VERSION, latency_ms: Date.now() - t0, block: Boolean(match), guard: match ? "secret_leak" : "pass", match });
      }
    }

    return json({ ok: false, error: "Not found" }, 404);
  },
};
