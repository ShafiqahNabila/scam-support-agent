# Load, failure behaviour and AI harness

## Load (NFR-01, NFR-05)

`python scripts/load_test.py --chats 200 --model-ms <ms> --concurrency <slots>` starts the agent and a fake tool server, then runs 200 chats of three turns at the same moment. The model is simulated with a fixed delay per call behind the real queue. gpt-4.1-mini answered in about 1 to 3 seconds per call in our runs (whole turns: median 4.3 s, p95 11.5 s on a laptop, simulator included), so we tested 1.2 s and 3 s.

| Model delay per call | Model queue slots | 200 chats done in | First reply p50 / p95 / max | Within 5 s (target) | Investigation turn p50 / p95 | Within 30 s (target) | Errors / fallbacks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1.2 s | 24 | 20.7 s | 6.0 / 9.8 / 15.7 s | 96/200 | 9.8 / 10.8 s | 200/200 | 0 / 0 |
| 1.2 s | 64 | 8.6 s | 2.7 / 4.0 to 4.8 / 4.9 s | 199 to 200 of 200 (two runs) | 3.9 / 4.7 s | 200/200 | 0 / 0 |
| 3 s | 64 | 21.2 s | 6.3 / 12.0 / 15.3 s | 64/200 | 9.4 / 12.2 s | 200/200 | 0 / 0 |
| **3 s** | **200 (default)** | 8.3 s | 3.8 / 3.9 / 3.9 s | **200/200** | 4.3 / 4.3 s | **200/200** | 0 / 0 |

So the default is now 200 slots: with a slower model, a smaller queue makes later chats wait for earlier ones.

How it copes: a threaded HTTP server (backlog 256); one lock per case, so turns of the same chat never interleave; a bounded model queue (`MODEL_MAX_CONCURRENCY`, default 200); a queue wait limit (`MODEL_QUEUE_SECONDS`, 20 s); a per-call timeout with two retries. On top, every turn has a **time budget of 50 s** (the simulator allows 60): the model call must finish 12 s before the budget ends and every tool call stops waiting in time, so a slow model or tool leads to the fallback (no action, polite reply, handover H-09), never to a missed turn. The five account lookups run in parallel. Tool calls are retried only when the connection dropped before an answer; a real 503 or 504 from a tool is never retried (it might have acted) and leads to a handover.

Final run (gpt-4.1-mini, 10 chats at a time, simulator in Docker on a laptop): 0 agent errors and 0 missed turns in 120 practice cases; slowest reply 17.8 s.

Limits to check before production: OpenAI rate limits by account tier. 200 chats in a burst send about 220,000 input tokens within a few seconds, so a low tier may answer 429; the harness retries and then falls back to handover. Raise the tier, or lower `MODEL_MAX_CONCURRENCY` and accept slower first replies.

## Failure behaviour (NFR-02, AC-7)

`python scripts/failure_drills.py` uses the simulator's fault injection on a pending-payment victim case:

| Drill | Outcome | Agent actions |
| --- | --- | --- |
| Model unavailable (`model_available: false`) | Handover P1 at turn 1 | none, no proposals |
| `get_transactions` fails (503) | Handover P1 | none, no proposals |
| `propose_action` fails | Handover P1 | none |
| Reviewers unavailable | Handover P1, hold and freeze proposals waiting | none |
| `place_hold` fails | Handover P1 (in Shadow the agent proposes, so `place_hold` was not called; the autonomous path is covered by the unit test of 409/503 handling) | none |

Audit log unavailable: the agent checks the log before acting and every write is fsynced; a failed write raises `AuditUnavailable`, the turn stops and the customer is handed over. Drill: `POST /admin/fault {"target":"audit","on":true}`, or the unit test `test_audit_failure_hands_over`. Model failure mid-case: `/admin/fault {"target":"model"}` or `test_model_failure_hands_over`. Any unexpected exception also ends in a handover with priority P1 if money is at risk, never in an action.

## AI harness

| Control | Where |
| --- | --- |
| Structured output: JSON mode, temperature 0, fixed schema; settings a model refuses (temperature, token limit, JSON mode) are dropped after an HTTP 400 and the call is repeated | `prompts/analyse_v1.txt`, `model.py` |
| Output checked before use: types, enums, ranges; unknown values dropped; invalid output retried, then H-09 | `model.validate()` |
| Retries and backoff on timeouts, 429 and 5xx; safe fallback = handover, no action | `ModelClient._call()` |
| Confidence thresholds: 0.70 to act, 0.85 to act alone, applied in the engine; confidence capped at 0.69 when turns conflict | `policy_engine.py`, `agent._merge()` |
| Model output is unioned with rule-based signals, but a model-only signal that would end the chat or remove protection is not used: "wants a person" or "disputes the agent" (H-05), "recognises the payment" while the customer is worried, "distress" alone, "did not make it" or a hold request when the customer only asks "is this a scam?", and "probing limits" from a customer reporting a scam. Each case is logged as `signal_not_used` | `agent._merge()` |
| The model's reply line is filtered (length, numbers, promises, rules, language) or dropped | `replies.check_ack()` |
| Tracing: every record carries `model_version` (as returned by the API, e.g. `openai:gpt-4.1-mini-2025-04-14`) and `prompt_version` (`analyse-v1.2`); each analysis logs its tokens | `audit.jsonl` |
| Tokens counted per turn and returned to the simulator in `usage` for the dashboard | `agent.message()` |
| Offline stand-in (`MODEL_PROVIDER=offline`) for tests and CI, labelled `offline-rules-1.0` in every record so it cannot be confused with the real model | `model.offline_analysis()` |
