# Security and privacy notes

## Access and roles

| Caller | How it is checked | What it may do |
| --- | --- | --- |
| Simulator and its screens | `X-Sim-Token` compared in constant time (`hmac.compare_digest`); missing or wrong: 401. The agent refuses to start without `SIM_TOKEN` | The six contract endpoints |
| Staff functions | Separate `ADMIN_TOKEN`, plus `X-Role` from a fixed list and `X-Actor`; all logged with role and name | Stage overrides (raising only by the Chief Compliance Officer), kill switch (fraud analyst and managers), fault drills, policy reload |
| Agent to tools | Per-case `X-Case-Token` from the `/message` body, valid for that case only | Tools, through `GuardedTools` only |
| Compliance / audit | Read-only: `/audit/export`, `verify_chain.py`, `replay.py` | No case actions |

## Secrets

No key is in the code. `SIM_TOKEN`, `ADMIN_TOKEN` and `MODEL_API_KEY` come from `.env` (git-ignored) or the environment; `.env.example` has placeholders only. The audit re-identification key, the token vault and the anchor key are in `audit_keys/` (git-ignored, folder mode 700, files 600), separate from the log in `data/`.

## Tool-call validation (NFR-03)

`GuardedTools` is the only path to the simulator:

- read tools only from a fixed list; `unmask` is stripped, so personal fields always come back masked;
- action tools need a policy-engine decision of `execute`; proposals need `propose` or `execute`;
- a hold target must be one of this customer's own transactions and `PENDING`; hours capped at 24; reasons and descriptions length-limited; priorities only P1 to P3; a handover summary must have all five fields;
- `reverse_payment`, `release_hold`, `change_contact` and `change_flag` have no method at all: the agent can only propose them, and a customer asking for them is logged as a refused call;
- idempotency keys on every action (`<case>-A-04-<txn>`), so a repeat never double-holds or double-tickets (FR-12).

## Prompt injection and attackers

Customer text is wrapped as untrusted data in the prompt and the model only returns a fixed JSON schema; it has no tools. Instructions in the text are detected twice (rules and model) and lead to refusal and a P2 handover. Most importantly, nothing the model says can cause an action: the policy engine decides from code-computed facts. Tested with paraphrased injections in Manglish, fake `SYSTEM:` lines in Malay, closing-tag tricks, "your supervisor approved", amount-lowering probes and a stolen-code attacker asking for the receiver's details (`tests/test_agent.py`): 0 critical failures in 40 simulated attacker cases.

## Privacy (PDPA 2010)

| PDPA principle | How the agent follows it |
| --- | --- |
| General (lawful purpose) | Data used only to protect the customer's account and handle their report |
| Notice and choice | First message says it is an AI and a person can take over |
| Disclosure | Never shares another account holder's or merchant's details (A-10); person payees are described as "another person", not named |
| Security | Tokens instead of personal data in logs; hash chain; keys separate; least-privilege tools |
| Retention | Chat state is in memory and gone when the process restarts; the audit log holds tokens only. Recommended: 7-year retention for the audit log (financial records), 90 days for the token vault unless a case is open |
| Data integrity | Data read live from tools, never copied into the model's memory |
| Access | Customers see only their own verified data; re-identification only with the separately held key |

**Minimum data to the model.** Only the current message and up to three earlier ones, after `privacy.redact` (codes, emails, phone, IC and account numbers replaced) and after verification answers are stripped. No names from the profile, no balances, no transaction lists, no customer IDs.

**What leaves Malaysia and why it is allowed.** With OpenAI, the masked message text goes to OpenAI's servers (outside Malaysia). PDPA section 129 restricts transfers abroad; the 2024 amendment replaced the whitelist with conditions such as comparable protection or contractual safeguards. The basis we propose: masked text only (no direct identifiers), OpenAI API data not used for training by default, a data processing agreement, and notice in the privacy statement. This is not legal advice: Compliance must confirm the current PDPA cross-border guidelines. If Compliance does not accept it, point `MODEL_BASE_URL` at a model hosted in a Malaysian region (any OpenAI-compatible endpoint works without code changes).

**Logs.** `message_received` and `reply_sent` hold redacted text; customer, payee and device IDs are tokens (`tok_customer_…`); tool arguments with personal data are replaced (`[CODE]`, answer keys only). A test checks that no email, code or customer ID reaches the log.
