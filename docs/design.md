# Design document

## Users

| User | What they get from this system |
| --- | --- |
| Customer | A reply in seconds, in English, Malay or Manglish; protection of a pending payment within minutes; a clear statement of what happens next |
| Level 1 / Level 2 support | Proposals to approve or reject (staff console) and handovers with a five-part summary, so they never re-ask the customer |
| Fraud analyst | Audit timeline per case, replay, kill switch, stage overrides (`/admin`), the policy file |
| Compliance and internal audit | Read-only audit export, `verify_chain.py`, policy versions and change requests |
| Operations manager | Dashboard: volumes, first-response time, stages and agreement, handovers by shift, tokens per case |

## Flow of one chat

1. **Turn 1.** Disclose AI and offer a person. Read the message (rules + model). Stop at once for self-harm (support line, P1), prompt injection or staff impersonation (P2), or a flag or blocklist request (Never). Otherwise start verification and ask, in the same message, for the code, two answers, what happened and (for scam-like reports) who contacted them and whether they were rushed. Asking everything at once lets the case be decided a turn earlier.
2. **Verification.** Code and answers are taken from the text by regular expressions only (they never reach the model) and checked with `check_verification`. Missing parts are asked for; two failures, or a customer who keeps refusing the code, mean handover.
3. **Investigation**, once verified: profile, 20 transactions, devices, prior cases, alerts, and payee risk for the incident payment, which is matched by amount, then by pending status, then by recency. Any 503/504 stops everything: no action, handover (H-09). A dropped connection (no answer at all) is retried twice; a real 503/504 is not, because the tool may have acted.
4. **Assessment** in code: case type and confidence (model, corrected by tool data), A2 score, band, tier, A8 cell, A4 triggers.
5. **Actions** through the policy engine: hold a pending payment (A-04), propose recall (A-06) for money gone, propose a freeze (A-05) for takeovers or high-band mule cases, dispute (A-03) for failed payments and merchant disputes. Each is executed, proposed or refused with the rule that decided it.
6. **Emergency hold.** If A-04 is at Approval or Autonomous and a hold proposal is unanswered, the agent escalates, stays in the chat and holds after 5 minutes (O9). If the payment settled meanwhile, it says so honestly and proposes recall.
7. **End.** Hand over with priority and summary (facts, evidence, risk factors, actions, what the customer was told), or close when the matrix lets the agent resolve the case alone.

**Time.** Every turn has a 50-second budget (the simulator allows 60). The model call must end 12 seconds before the budget; the five lookups run in parallel; a tool call that cannot finish in time counts as a failure (handover). So every turn is answered, at worst with a safe handover.

Unfreeze and contact-change requests are refused politely, then the customer is verified so staff get a verified proposal; a customer who cannot verify is handed over at P2.

## Architecture

![Architecture](architecture.png)

Python 3.10+, standard library only (no packages to install). Source in `src/`, prompt in `prompts/`, policy in `policy/`.

## AI versus code

| Decision | Who | Why |
| --- | --- | --- |
| Understand free text, typos, slang; case type and confidence; risk signals | **Model** (gpt-4.1-mini, JSON) + typo-tolerant rules, merged as a union | Language is what models do well. The union lets the model add caution; model-only signals that would end a chat or drop protection (wants a person, disputes the agent, recognises the payment while worried, distress alone, a scam or hold read into a mere question, probing from a victim) are not used and are logged as `signal_not_used` |
| One-line acknowledgement in the reply | **Model**, checked by `replies.check_ack` (no numbers, promises, questions, rules; right language) or dropped | Warmth without letting the model make commitments |
| Verification answers, OTP | **Code** (regex) | Personal data stays out of the model; exact matching |
| Risk score, band, tier, matrix, triggers, priority | **Code** | Must be reproducible from the audit log (the replay re-computes it) |
| Whether an action happens | **Code** (policy engine), then a **person** for proposals | FR-11: the prompt is not the control |
| Stage changes | **Code** (A6 rules) or a **named human role** | Autonomy is earned and governed |
| Reply wording | **Code** templates in three languages | The simulated and real customers need predictable, calm, policy-safe wording |

## Where a person approves

- Every proposal (all actions in Shadow and Approval; A-05, A-06, A-07, A-08 always).
- Every handover ticket (P1 5 minutes, P2 30 minutes, P3 4 hours).
- Raising any stage: only the Chief Compliance Officer (`/admin/stage`, checked in `stages.override`).
- Policy versions: only the Chief Compliance Officer (`scripts/approve_change.py`).
- Kill switch: fraud analysts and managers (`POST /kill_switch` from the staff console, or `/admin/kill_switch`).

## Endpoints

| Endpoint | Purpose |
| --- | --- |
| `POST /message` | One customer turn (`X-Sim-Token`) |
| `GET /audit/export?case_id=`, `GET /audit/verify` | Audit trail and chain check |
| `GET /policy`, `GET /stages`, `POST /kill_switch` | Policy, stages with evidence, kill switch |
| `POST /admin/stage`, `/admin/kill_switch`, `/admin/fault`, `/admin/reload_policy` | Staff functions: separate `ADMIN_TOKEN`, `X-Role` and `X-Actor` headers, all logged |
