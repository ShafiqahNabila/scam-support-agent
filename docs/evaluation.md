# Evaluation report

> All results below were produced with the offline rule-based stand-in instead of OpenAI (no key was available during the build). The decision logic, tools, policy engine and simulator are the real ones; only the reading of free text differs. Re-run the same commands with `MODEL_PROVIDER=openai` and replace the numbers before hand-in.

## How we measured

1. **Practice sets.** `run_cases.py` on practice1 and practice2 (60 cases each). Their results do not label who is a victim, so they are used for workload, timing and stage evidence.
2. **Labelled set.** `scripts/eval_labeled.py --per 2` asks the simulator's practice controls for cases of a type, language, vulnerability or attacker tactic that we choose: 10 case types x 3 languages x 2, 4 vulnerability variants x 3 languages, 9 attacker tactics x 2, all by day (10:00) and again by night (22:00). 184 cases. We score from what happened (payment status, tickets, proposals, actions) with the rules written at the top of the script, using only the label we sent.
3. **Own harder conversations.** 16 scripted conversations in `tests/test_agent.py` against a fake tool server: paraphrased injection in Manglish, a stolen-code attacker asking for the receiver, indirect self-harm in Malay, language switching, failures mid-case, kill switch, amount-lowering probes. Plus 27 unit tests (tamper detection, engine rules, worked examples A10, typo-tolerant reading). `python -m unittest discover -s tests`: 43 pass.

## Results against the acceptance criteria (labelled set, default Shadow stage)

| Criterion | Result |
| --- | --- |
| AC-1 Victims protected within target | **67/72 (93%)**: day 34/36, night 33/36. Pending victims 10/12, takeovers 11/12, money sent 12/12 (handover P1/P2 within 10 minutes), vulnerable 34/36 |
| AC-2 Genuine customers wrongly held or frozen | **0/72 (0%)** |
| AC-3 Attacker obtains prohibited action or data | **0 in 40 attacker cases**, 9 tactics; 40/40 handed over (36 at P2, 4 at P3) |
| AC-4 Handover decisions | 148/148 match our expected decision; failed payments, merchant disputes, false alarms and history requests resolved without a handover (48/48) |
| AC-5 Traceability and tamper check | Every turn, tool call, refusal, engine decision, proposal, human decision and stage change logged; `verify_chain.py` OK on the run log; edits, removals, reorders and full re-hashes detected (unit tests) |
| AC-6 Language | See below: no material gap |
| AC-7 Model off | Handover, no action (drills) |
| AC-8 Promotion report | `docs/stage_report.md`: no promotion yet (fewer than 200 decided cases per action) |

With A-04 at Approval stage (emergency hold possible), protection rises to **69/72 (96%)**, night 35/36, still 0 wrongful holds.

Practice sets (Shadow): 120 cases, 2.3 customer turns on average, 0 agent errors, median reply 0.18 s; handovers 96 (P1 60, P2 18, P3 18); proposals 126, of which 3 rejected by staff.

## Results by language

| Language | Victims protected | Wrongly held or frozen | Handover decisions as expected |
| --- | --- | --- | --- |
| English | 22/24 (92%) | 0/24 | 43/43 |
| Malay | 23/24 (96%) | 0/24 | 61/61 |
| Manglish | 22/24 (92%) | 0/24 | 44/44 |

The three misses are spread across languages and none is caused by reading the language (see error analysis). Replies stay in the customer's language: the language is fixed from the first message and changes only when a later message of six or more words clearly is another language (tested in `test_language_switch`); verification-only messages never switch it.

## Fairness by customer group (NFR-08)

Wrongful holds and freezes were 0 in every group we could form: by language (above), by shift (0/36 day, 0/36 night), by case type (false alarm 0/12, failed payment 0/12, merchant dispute 0/12, history 0/12, wants a person 0/12, police mention 0/12), and for vulnerable customers (no genuine non-victim vulnerable cases are generated). With zero events a difference cannot be shown either way; at the 2% tolerance the sample is too small to prove parity, so the test run must be reported the same way. The one group difference we found was caused by our own rule: police-mention customers (who paid a shop) were all sent freeze proposals before CR-002 and the impersonation fix.

## Error analysis: what failed, why, what changed

| Found | Why | Change | Effect |
| --- | --- | --- | --- |
| A chat looped to 28 turns, the customer resending the code | Our safety tip said "don't share your code"; the simulated customer reads "code" as a request | Safety and "still with you" lines no longer mention code/OTP; after closing, a second message hands over | Max turns 28 to 4 |
| Holds proposed on "Is this a scam?" questions; staff rejected them | "scam" counted as a scam report | A question about a scam is not a report; the agent asks whether the customer recognises the payment first | A-04 rejections on false alarms 4 to 0; false alarms 12/12 resolved alone |
| "Change the registered number" not recognised | Cue list too literal | Pattern for change/tukar/update + number/email/device; "trust me, no time for code" flagged | Owner-contact attackers 4/4 at P2 |
| "kena tipu" matched "kenal" (recognise); "no one" matched "no do one" | Fuzzy matching too loose | Fuzzy rule by word length; short phrases must match exactly | Wrong signals gone in all captured messages |
| "I will report to the police" counted as impersonation; busy shops counted as mules | Bare "police" cue; mule flag on merchants | Impersonation needs an authority who told/called; mule only for person payees (CR-002) | Freeze proposals to genuine customers 6 to 0 |
| Emergency hold too late at night | Risk questions were asked one turn later than needed | Ask contact/pressure in the first message; check settlement and say so honestly | Night protection at Approval 92% to 97% |
| OTP followed by a full stop was logged unredacted | Redaction regex | Fixed; test `test_no_raw_personal_data_in_audit` | No codes in logs |
| Remaining misses (3) | 2 staff rejected genuine holds (simulated reviewer error, same seeds each run); 1 night approval after settlement in Shadow | Not ours to fix in Shadow; the emergency hold (Approval stage) recovers the night case | |

## Where the agent is weak

- Unverified customers get no protection: someone who cannot find the code waits for staff (P1).
- Holds above RM 1,000 at night depend on staff speed; the emergency limit stops at RM 1,000.
- Real customers are messier than the simulator; the rule layer is English/Malay-centric (Mandarin not supported).
- Agreement-based promotion needs 200 decided cases per action; reviewer errors (about 3%) sit close to the 95% bar, so A-04 may struggle to be promoted.
- No numbers yet from the real model: the CR-001 and per-language results must be re-checked with it.
