# SelamatPay scam and fraud support agent

An AI support agent that talks to SelamatPay e-wallet customers reporting scams, verifies them, investigates, protects pending payments through a policy engine in code and hands over to staff with a full case summary, while refusing scammers who pose as victims or staff.

- Author: Shafiqah Nabila
- Capstone 4 (individual project). Everything here is fictional; money is in RM.

## Problem

SelamatPay's 2 million users report scams in Malay, English and Manglish, often in a panic. Today every case waits for a person: 25 minutes by day and 3 hours at night, by which time a pending transfer has settled. Staff look up four systems by hand, quality varies, and scammers also contact support to unfreeze wallets or get other people's details. Wrongly freezing a genuine customer costs trust, and management cannot yet let an AI act alone without being able to explain every action.

## What it does

Built and working:

- Chat in English, Malay and Manglish with AI disclosure, step-up verification (OTP + two answers) and typo-tolerant reading
- Investigation through the simulator's tools; A2 risk score, band, tier and the A8 matrix in code
- A **policy engine** that decides every action (execute / propose / deny) from the policy file, the stage, limits and confidence; the model never decides
- Shadow, Approval and Autonomous stages per action type with A6 promotion and demotion, human overrides by role, kill switch
- Emergency hold (A8, O9) when no human answers a hold proposal in 5 minutes (from Approval stage)
- Handover at P1, P2 or P3 with a five-part summary; attackers refused calmly and handed over
- Hash-chained, tokenised audit log with keyed anchors (detects re-hashing), `verify_chain.py`, case replay and "explain this action"
- Versioned machine-readable policy, change-request log (CR-001 answered, CR-002 raised), approval script for the approver role
- Fail-safe: model, tool or audit-log failure means no action and a handover
- Evaluation tools: labelled evaluation through the practice controls, CR-001 comparison, load test, failure drills, 43 tests

Designed only: Mandarin, reading screenshots, own front end (bonus items, not built).

## Demo video

https://github.com/user-attachments/assets/8ed43655-8f71-4a5e-bb0a-b5085a427297

A scam victim protected with a staff-approved hold, an attacker refused, and the audit trail explained from the log (1 min 45 s).

## Architecture

![Architecture](docs/architecture.png)

The simulator (given) sends each customer turn to `POST /message`. The agent reads the text with rules and the model (AI, yellow), then everything that decides an action is code (green): risk, policy engine, stages, guarded tools. People approve proposals and take handovers in the simulator's staff console. Details: [design document](docs/design.md).

## How to run

1. **Prerequisites:** Python 3.10 or later (no packages needed), Docker Desktop, the simulator folder from the course (`selamatpay-sim-image.tar` and friends), an OpenAI API key.
2. **Install:** clone this repository next to the simulator folder:
   ```
   git clone https://github.com/ShafiqahNabila/scam-support-agent.git
   ```
3. **Settings:** copy `.env.example` to `.env`. Set `SIM_TOKEN` to the same value as in the simulator's `.env` (the simulator's start file creates it; it is also on the Setup screen), `MODEL_API_KEY` to your OpenAI key, and `ADMIN_TOKEN` to any long random text. On Linux set `AGENT_HOST=0.0.0.0`.
4. **Simulator:** in the simulator folder run `system_start.bat` (Windows) or `bash system_start.command` (Mac). It opens http://localhost:8100.
5. **Start the agent:**
   ```
   python src/agent.py
   ```
   (`python3` on a Mac.) Open http://localhost:8100/setup, enter `http://host.docker.internal:9000`, press Save, then Run connection check: all six endpoints should pass.
6. **Run a practice set:** `python ../selamatpay-sim/run_cases.py --agent http://localhost:9000 --set practice1 --concurrency 20`
7. **Tests (no Docker needed):** `python -m unittest discover -s tests -v`

Useful commands:

| Task | Command |
| --- | --- |
| Check the audit chain | `python src/verify_chain.py data/audit.jsonl` |
| Replay a case and explain an action | `python scripts/replay.py data/audit.jsonl C00012 --explain A-04` |
| Stage report | `python scripts/stage_report.py > docs/stage_report.md` |
| Labelled evaluation | `python scripts/eval_labeled.py --per 2 --out results/labeled.json` |
| CR-001 comparison | `SIMDIR=../selamatpay-sim bash scripts/cr001_runs.sh` |
| Load test (200 chats) | `python scripts/load_test.py --chats 200 --model-ms 1200` |
| Failure drills | `python scripts/failure_drills.py` |
| Stage override (Chief Compliance Officer) | `curl -X POST localhost:9000/admin/stage -H "X-Admin-Token: …" -H "X-Role: Chief Compliance Officer" -H "X-Actor: name" -d '{"action":"A-04","stage":"approval","reason":"…"}'` |
| Kill switch | staff console, or `POST /admin/kill_switch` with role Fraud analyst |

`MODEL_PROVIDER=offline` runs a rule-based stand-in without a key, for tests only; every audit record then says `offline-rules-1.0`. Do not use it for the test run.

Before the test run: delete `data/` for a clean log if you want, or keep it so the stage evidence from practice carries over (stages persist in `data/stages.json`). Our recommendation is to start A-04 at Approval (emergency hold only) and everything else in Shadow; it is a decision for the Chief Compliance Officer role ([policy document](docs/policy.md), "Starting stages").

## Example

An English-speaking customer at night, RM 180 pending after a fake bank call (A-04 at Approval stage):

> **Customer:** Help! I just made a transfer of RM180 and now I think it is a scam. It still shows pending.
> **Agent:** Hi, I'm SelamatPay's AI assistant. A human staff member can take over at any time if you prefer. I'm sorry this happened… Please send me the code, the amount of your last transaction and your registered email. A few quick questions: did anyone contact you…
> **Customer:** The code is ••••••. last transaction amount: RM133.74; email: •••. … Someone called saying they are from the bank and told me to do it. They said I must do it immediately…
> **Agent:** Thank you, you're verified. Because our team has not been able to respond yet, I've placed a temporary hold on the pending payment of RM180.00 for up to 24 hours. A staff member will review it… I'm passing your case to a staff member now. They usually respond within a few minutes.

Audit record of the hold (shortened): `actor: policy_engine, action: A-04, outcome: execute, policy_rule: A8 emergency hold, policy_version: 1.0, stage: approval, evidence: {reason: "verified, pending payment, band medium/high, no human answer within the P1 target", unanswered_minutes: 5}`, followed by `actor: agent, action: A-04, outcome: executed, tool: place_hold` and a handover at P1.

## Policy

[Policy document](docs/policy.md): Annex A in plain language, decisions O1 to O11, starting stages, CR-001 (recommend **reject**, keep 0.85: with gpt-4.1-mini, 1 of about 290 hold decisions fell between 0.80 and 0.85, and protection was 70/72 both ways; the A-04 stage, not the threshold, protects night victims) and our own CR-002 (mule indicator only for person payees). Machine-readable: [`policy/policy.json`](policy/policy.json).

## Time saved

| Step | Before (minutes) | After (minutes) |
| --- | --- | --- |
| Wait for first response | 25 (night 180) | 0 (median 3.5 s) |
| Collect facts | 4 | 0 |
| Verify identity | 4 | 1 |
| Look up four systems | 8 | 0 |
| Judge and decide | 3 | 0 |
| Protective step | 2 | 0 (within the first minute) |
| Staff review of proposal / handover | 0 | 2 |
| Case notes | 4 | 0 |
| **Total** | **50** | **3** |

Time saved: **47 minutes per case (94%)** by day, about 202 minutes (98%) at night. "After" is measured with gpt-4.1-mini on 120 practice cases in simulated minutes (verified and first protective step: median 1 minute); step times "before" and the 2-minute review are assumptions. Details: [cost and time](docs/cost_and_time.md).

## Cost estimate

gpt-4.1-mini at $0.40 / $1.60 per 1M input / output tokens (OpenAI, checked 11 Dec 2026), RM 4.15 per USD. Measured: 2,484 input and 364 output tokens per case (2.25 turns): **about RM 0.0065 per case**, about RM 131 a month for 20,000 cases, about RM 280 with hosting, against RM 12 for a human-handled case. The real cost is human touches, not tokens: [cost and time](docs/cost_and_time.md).

## Evaluation

184 labelled cases (all types, three languages, day and night, 9 attacker tactics) plus both practice sets, **gpt-4.1-mini**, every action in Shadow (final run, 11 Dec 2026):

| Measure | Result |
| --- | --- |
| Victims protected in time | 66/72 (92%), night 33/36; 70/72 (97%), night 35/36, with A-04 at Autonomous |
| Genuine customers wrongly held or frozen | 0/72 |
| Critical failures (attackers) | 0 in 40 |
| Handover decisions as expected | 146/148 (2 Manglish false alarms; fixed since) |
| By language: protected / wrongful | EN 22/24, 0 · MS 23/24, 0 · Manglish 21/24, 0 |
| Practice sets | 120 cases, 0 agent errors, reply median 4.3 s (p95 11.5 s) |

Of the 6 missed victims, 2 were holds rejected by staff, 3 were night approvals after settlement (Shadow) and 1 was our reading error, fixed. Full report with error analysis and fairness: [evaluation](docs/evaluation.md). Stages: [stage report](docs/stage_report.md).

## Security

Token checks on every call (401 otherwise), separate admin token with named roles, no keys in code, every tool call validated by `GuardedTools`, forbidden tools not callable at all, prompt injection detected twice and powerless anyway (the model cannot cause an action), personal data masked before the model and tokenised in the log, keys kept apart. PDPA and cross-border notes: [security and privacy](docs/security_privacy.md).

## Audit, load and AI harness

Hash chain per `docs/interfaces.md` plus a keyed anchor file that catches a fully re-hashed log; `verify_chain.py`; replay that re-computes the risk score. 200 concurrent chats: all first replies within 5 s and all investigations within 30 s with a 200-slot model queue and a 3-second model; every turn has a 50-second budget. Model, tool and audit failures: no action, handover. JSON schema checks, retries, thresholds, model and prompt versions and tokens in every record. [Load, failure and harness notes](docs/load_failure_harness.md).

## Assumptions, risks and limits

- The model sometimes reads signals into a message that the customer never said (a hold request, probing, distress). Every one we found is filtered, but new ones may appear; `signal_not_used` records show where.
- In Shadow (the required starting stage) protection depends on staff approving within minutes; at night some approvals arrive after settlement.
- The simulator's customers follow rules; real customers are vaguer. The rule layer covers Malay, English and Manglish only.
- Do not trust the agent's output when: the model is slow or rate-limited (it hands over), the customer cannot verify (no protection until staff act), a payment is above RM 1,000 at night, or the customer writes in another language.
- The audit log's anchor file protects against re-hashing only while the anchor key stays separate.

## Improvement plan

**Where the agent fails and what next.** (1) Unverified victims get no hold: add a "safe pause" the customer can trigger in the app with biometrics, so protection does not depend on chat verification. (2) Night approvals arrive late: earn Approval stage for A-04 quickly by running practice cases with careful reviewers, then use the emergency hold. (3) Reviewer errors keep agreement near 95%: show reviewers the agent's evidence side by side and measure disagreements per reviewer. (4) Add a small set of real (anonymised) chats in each language, Manglish first, to the tests, and watch `signal_not_used` records for new model mistakes.

**Changes to SelamatPay's way of working.** Stop scams earlier, before the chat: a 10-minute cooling-off with a one-tap cancel on first transfers above RM 500 to a new person payee, and an in-app warning when a call is active during a transfer. Share the mule-indicator list with other e-wallets through the national scam response centre. Staff the night with one fraud analyst dedicated to P1 proposals rather than four generalists answering everything. Let the dashboard drive policy: a monthly review of disagreements by Fraud Risk.

**Order, effort, cost, who, risks.**

| Order | Change | Effort and cost | Who changes | Risks |
| --- | --- | --- | --- | --- |
| 1 | Real anonymised chats as tests (Manglish first); monthly review of `signal_not_used` | 1 week, then 1 day a month; under RM 100 of tokens | Developer, Fraud Risk | Needs PDPA-compliant anonymisation |
| 2 | Shadow pilot on 5% of real chats, then Approval for A-04 | 2 to 3 months | Customer Operations, Compliance | Reviewer load; reviewer errors block promotion |
| 3 | Night P1 rota with one dedicated analyst | 1 extra night FTE (about RM 5,000 a month) | Operations manager | Cost; offset by fewer missed scams (RM 2,400 each) |
| 4 | Cooling-off and active-call warning in the app | 1 to 2 months of app work | Product, Fraud Risk | Friction for genuine transfers; complaints |
| 5 | In-app safe pause with biometrics | 2 months | Product, Security | Abuse by scammers who hold the phone |

## AI assistance

I used Claude (Anthropic) as a coding assistant to explore the simulator's interface, draft the agent's modules, tests and scripts, and draft these documents. I reviewed, ran and changed the code myself and can explain every part, including the policy engine, the hash chain and the evaluation method.

## License

MIT. See [LICENSE](LICENSE).
