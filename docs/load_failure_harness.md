# Load, failure behaviour and AI harness

## Load (NFR-01, NFR-05)

`python scripts/load_test.py --chats 200 --model-ms 1200 --concurrency 64` starts the agent and a fake tool server, then runs 200 chats of three turns at the same moment. The model is simulated with a 1.2-second delay per call behind the real queue (a typical gpt-4o-mini JSON call).

| Model queue slots | 200 chats done in | First reply p50 / p95 / max | Within 5 s (target) | Investigation turn p50 / p95 | Within 30 s (target) | Errors / fallbacks |
| --- | --- | --- | --- | --- | --- | --- |
| 24 | 20.7 s | 6.0 / 9.8 / 15.7 s | 96/200 | 9.8 / 10.8 s | 200/200 | 0 / 0 |
| **64 (default)** | 8.6 s | 2.7 / 3.9 / 4.9 s | **200/200** | 3.9 / 4.9 s | **200/200** | 0 / 0 |

How it copes: a threaded HTTP server (backlog 256); one lock per case, so turns of the same chat never interleave; a bounded model queue (`MODEL_MAX_CONCURRENCY`, default 64); a queue wait limit (`MODEL_QUEUE_SECONDS`, 20 s) and a per-call timeout (15 s) with two retries. A chat that cannot get the model in time gets the fallback: no action, a polite reply and a handover (H-09), well inside the simulator's 60-second limit. On the practice sets (simulator, offline model) the median reply took 0.18 s and p95 0.83 s.

Limits to check with the real key: OpenAI rate limits by account tier. 200 chats in a burst send about 250,000 input tokens per minute, so a low tier may answer 429; the harness retries and then falls back to handover. Raise the tier or lower `MODEL_MAX_CONCURRENCY` before the test run.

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
| Structured output: JSON mode, temperature 0, fixed schema | `prompts/analyse_v1.txt`, `model.py` |
| Output checked before use: types, enums, ranges; unknown values dropped; invalid output retried, then H-09 | `model.validate()` |
| Retries and backoff on timeouts, 429 and 5xx; safe fallback = handover, no action | `ModelClient._call()` |
| Confidence thresholds: 0.70 to act, 0.85 to act alone, applied in the engine; confidence capped at 0.69 when turns conflict | `policy_engine.py`, `agent._merge()` |
| Model output can only add caution: signals are unioned with rule-based ones | `agent._merge()` |
| The model's reply line is filtered (length, numbers, promises, rules, language) or dropped | `replies.check_ack()` |
| Tracing: every record carries `model_version` (as returned by the API) and `prompt_version` (`analyse-v1.0`); each analysis logs its tokens | `audit.jsonl` |
| Tokens counted per turn and returned to the simulator in `usage` for the dashboard | `agent.message()` |
| Offline stand-in (`MODEL_PROVIDER=offline`) for tests and CI, labelled `offline-rules-1.0` in every record so it cannot be confused with the real model | `model.offline_analysis()` |
