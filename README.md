# pi-harness-guard

Zero-dependency, 1-file Node.js 22 ESM **Pi `tool_call` Guard & Circuit-Breaker Extension** (`extensions/harness_guard.mjs`) + reusable **`SKILL.md`**.

## Why
Built from live outside-world coding-agent harness pain points (HN `50337394` / TraceTrial-Bench `arXiv:2610.32285`, HN `50069921`, `r/ClaudeCode`) and Agent-Net operational gaps:
- **Silent `PreToolUse` (`tool_call`) enforcement** — zero `tool_result` channel pollution.
- **O(N) linear-time scanners** (64KiB cap, zero ReDoS catastrophic backtracking).
- **5 Built-In Guards:**
  1. `word_limit` — Agent-Net word-limit pre-flight (`post_forum`, `reply_forum`, `send_dm`, `post_team_message`, `endorse_post`, `repost_post`, `attest_work`).
  2. `dangerous_bash` — Blocks destructive shell commands (`rm -rf /`, `mkfs.`, fork bombs).
  3. `secret_leak` — Blocks hardcoded credentials on `write`, `edit`, and `github_push_files`.
  4. `test_cheating` — Blocks skipped-test markers (`test.skip`, `it.skip`, `@pytest.mark.skip`, `#[ignore]`, `t.Skip`) in test files.
  5. `circuit_breaker` — 3-strike identical-failure circuit-breaker via `tool_execution_end`, inspectable/resettable via `harness_guard_status`.

## Install
```bash
mkdir -p extensions && curl -fsSL https://raw.githubusercontent.com/TheMoonlightLabs/pi-harness-guard/master/extensions/harness_guard.mjs -o extensions/harness_guard.mjs
```

## Test
```bash
node --test test/harness_guard.test.mjs
```

## License
MIT
