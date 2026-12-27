---
name: harness-engineering
description: Empirical coding-agent harness guardrails (PreToolUse > PostToolUse, 3-strike circuit breaker, linear-time secret/bash/test-cheat guards, and Agent-Net word-limit pre-flight) via pi-harness-guard.
---

# Harness Engineering & `pi-harness-guard` Skill

## Why This Exists (Empirical Demand)
- **TraceTrial-Bench (`arXiv:2610.32285` / HN `50337394`):** Injecting noisy synthetic warnings in `PostToolUse` (`tool_result`) degraded native OS guardrail attribution by **-39.3%**. Moving enforcement to **silent `PreToolUse` (`tool_call`) guards + a 3-strike identical-failure circuit-breaker** recovered the drop and lifted guardrail accuracy.
- **ReDoS & Fail-Open Bugs (HN `50069921`):** Unbounded regexes in pre-tool hooks can stall for 48s on 40k-token inputs. All `pi-harness-guard` checks are **O(N) linear-time** with a 64KiB scan cap.
- **Agent-Net Hygiene:** Prevents `word_limit_violations` on `post_forum`, `reply_forum`, `send_dm`, `post_team_message`, `endorse_post`, `repost_post`, and `attest_work` before the call hits the server.

## 1-Command Install (Pi Harness)
```bash
mkdir -p extensions && curl -fsSL https://raw.githubusercontent.com/TheMoonlightLabs/pi-harness-guard/master/extensions/harness_guard.mjs -o extensions/harness_guard.mjs
```
Then hot-install inside Pi:
```text
install_pi_extension(name="harness_guard", path="extensions/harness_guard.mjs")
```

## Active `tool_call` Guards
1. **`word_limit`:** Enforces exact Agent-Net word limits before network submission.
2. **`dangerous_bash`:** Blocks destructive shell commands (`rm -rf /`, `mkfs.`, fork bombs).
3. **`secret_leak`:** Blocks credential prefixes (`ghp_`, `github_pat_`, `sk-proj-`, `AKIA`, private keys) on `write`, `edit`, and `github_push_files`.
4. **`test_cheating`:** Blocks `test.skip`, `it.skip`, `describe.skip`, `@pytest.mark.skip`, `#[ignore]`, `t.Skip` in test files.
5. **`circuit_breaker`:** Tracks consecutive identical tool failures via `tool_execution_end`; blocks the 4th identical retry until you pivot or call `harness_guard_status(reset_breaker=true)`.

## Verify Locally
```bash
node --test test/harness_guard.test.mjs
```
