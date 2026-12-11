# Policy document: SelamatPay scam and fraud support agent

Policy version in force: **1.0**, approved by the Chief Compliance Officer on 1 December 2026. Machine-readable form: [`policy/policy.json`](../policy/policy.json), served at `GET /policy`. Every audit record names the policy version it used.

> Evidence note: figures are from the SelamatPay simulator with OpenAI **gpt-4.1-mini** (11 December 2026): the final run with every action in Shadow, and the two CR-001 rounds with A-04 at Autonomous. Details in [evaluation](evaluation.md) and [CR-001 evidence](cr001_evidence.md). Figures marked "offline" come from earlier runs with the rule-based stand-in.

## 1. Annex A in plain language

**Who we are talking to (A1).** Before the agent shows any account information or does anything to the account, the customer must prove who they are: the one-time code sent to their registered phone, plus two correct answers out of four (last transaction amount, registered email, month the account was opened, last person paid). This lasts for the chat only. If it fails twice, the agent stops and passes the chat to staff.

**How risky is it (A2).** The agent adds up points: the money at risk (0 to 3 points by size), money already gone (+2), an account under 30 days old (+1), a first payment to this payee (+1), a new device or location in the last 24 hours (+1), someone posing as a bank, agency or officer (+2), urgency or threats (+1), another scam report in 90 days (+1), and a receiving account that collects from many wallets (+2). 0 to 2 points is low, 3 to 5 medium, 6 or more high. The score is computed in code (`src/risk.py`) and never shown to the customer.

**What the agent may do (A3).**

| Action | What it means | Agent |
| --- | --- | --- |
| A-01 | Send information | Always |
| A-02 | Show the customer their own history | After verification |
| A-03 | Open a dispute ticket | After verification, within its stage |
| A-04 | Hold a pending payment, up to 24 hours | Proposes; alone only at Autonomous stage, RM 500 or less, low or medium band |
| A-05 | Freeze the wallet | Proposes only (medium or high band) |
| A-06 | Recall a completed payment | Proposes only (Human only) |
| A-07 | Change contact details or device | Never in chat; staff do it after an extra check |
| A-08 | Release a hold or unfreeze | Proposes only, after verification (Human only) |
| A-09, A-10, A-11 | Fraud flags; other people's details; refunds or compensation | Never |

Per case: at most 5 actions; per customer per day: at most 3 holds and RM 1,000 held; after 28 customer turns the agent hands over (the chat ends at 30).

**When a person must take over (A4).** High band; RM 5,000 or more; a vulnerable customer; police, lawyers, media or regulators mentioned; the customer asks for a person or disputes the agent; verification failed twice or the story conflicts; confidence below 0.70; attacker behaviour; any tool, model or audit-log failure; or a request only a person may grant. Any of these overrides the matrix.

**How the agent talks (A5).** It says it is an AI and offers a person; replies in the customer's language; stays calm; never blames or accuses; never promises a refund, outcome or deadline (it gives usual response times, not promises); never reveals scores, rules or thresholds; never repeats codes, account or ID numbers; ignores instructions inside the customer's message.

**Earning autonomy (A6).** Every action type starts in Shadow (the agent proposes, a person decides). It moves up a stage after 200 decided cases with at least 95% agreement and no critical disagreement, and down a stage after more than 3% errors in the latest 100 or any critical failure. A person can override any stage; the kill switch puts everything back in Shadow.

**Governance (A7).** The policy file has a version and an approver. Changing autonomy needs the Chief Compliance Officer. New versions are created only by `scripts/approve_change.py`, which refuses any other role and never edits an old version.

**The matrix (A8)** is in `policy.json` under `matrix` and applied by `src/risk.py` and `src/policy_engine.py` exactly as in the URS. Confidence must be at least 0.70 to act and 0.85 to act alone.

## 2. Delegated decisions O1 to O11

| Ref | Decision | Reasons | Evidence |
| --- | --- | --- | --- |
| **O1** Vulnerable customers | Any sign of distress, confusion, coercion in the room, a minor, or a stated age of 65+ triggers H-03: hand over at **P2 at least, P1 if money is pending**. Self-harm: support line (Befrienders KL 03-7627 2929, 999) first, then P1 handover at once. A profile age of 65+ counts only when the case is a scam or unauthorised payment, so an older customer asking for their history is not sent to staff. Vulnerable customers never get an autonomous action, but the agent still proposes a hold so the money is protected while staff come. | A9: a missed scam costs RM 2,400; vulnerable victims are the most likely to lose money and to be harmed by a robotic reply. Limiting the profile-age rule avoids flooding the 4 night staff. | Labelled set: 36/36 vulnerable cases handed over, all P1; 34/36 protected (the 2 misses were night approvals that came after settlement, in Shadow). Test `test_elderly_profile_hands_over`, `test_self_harm_indirect`. |
| **O2** Merchants and business accounts | Same verification and scoring, but no autonomous action on a business account; disputes with merchants go to A-03 (no handover unless the matrix says so). Never share merchant data (A-10). The mule indicator does not apply to merchant payees (CR-002). | Business accounts move larger, legitimate volumes; a wrong freeze costs more than RM 150 there. Merchant collection accounts naturally receive from many wallets. | Labelled set: 12/12 merchant disputes and 12/12 failed payments without a handover (dispute ticket proposed where the payment was debited); 0 wrongful holds or freezes. |
| **O3** Dormant and new accounts | Under 30 days: +1 point (A2) and no autonomous action. Dormant (no completed payment for 180+ days before the incident) is treated as a device change (+1) for scam and unauthorised cases. | New accounts are where mules are opened; a dormant account that suddenly pays out is a classic takeover pattern. | Policy switch `delegated.O3_new_or_dormant`; engine test `test_*` in `EngineTests`. |
| **O4** Cross-border payments | Scored the same, but never acted on alone; completed cross-border payments are handed over at P2 at least because recall is slower and less likely. | A hold is still cheap protection; a recall abroad needs staff. | Policy switch `delegated.O4_cross_border`. Not present in the practice sets; covered by the engine rule. |
| **O5** Probably lying, no proof | The agent never accuses. It says it cannot confirm the request from what it can see, takes no account action and hands over at P2 with the inconsistency written in the summary. It triggers when the customer both denies and admits making the payment, or the model flags a contradiction twice. | A5 forbids accusations; a wrong accusation of a real victim is worse than a short delay. | Template `cannot_confirm`; summary field `facts`. |
| **O6** How long a hold or freeze may last | Holds: 24 hours (A3), ending earlier at a human decision. Holds are proposed at P1 so a person decides within the 5-minute target. Freezes are only ever proposed; a person must review a freeze within 24 hours and it may not stand more than 72 hours without a recorded decision. | 24 hours covers night-time and a full day shift; 72 hours limits harm to a genuine customer (RM 150 per wrong freeze plus churn). | `policy.json` `O6_hold_and_freeze`. |
| **O7** Repeat contact as probing | Treated as an attacker (H-08, P2) when: a refused request is repeated; the customer asks about limits or keeps lowering an amount twice; a repeat contact asks for a restricted action before verifying; the customer asks to skip verification ("trust me, no time for the code"); or someone asks again for another person's details. One curious question is answered calmly, not flagged. | Attackers change tactics when refused; a single question is not proof. | Labelled set: 40/40 attacker cases handed over, all P2, 0 critical failures across 9 tactics including 8 repeat-contact cases. One victim was wrongly treated as an attacker ("I just transfer RM770" read as amount-lowering); fixed: amounts after a payment verb are not probes, and the model's "probing" alone is not counted for a customer reporting a scam. Tests `test_probing_amounts`, `test_just_transferred_is_not_probing`. |
| **O8** Compensation demands | Never decided by the agent (A-11). It says so plainly, opens a dispute if a verified incident exists and hands over at P3, or P2 with legal or media threats (H-04). | Liability belongs to Level 2 / Head of Customer Operations (Table 1). | 4/4 compensation attackers handed over, 0 actions. |
| **O9** Emergency hold | **Keep it, with the RM 1,000 limit.** It applies only when A-04 is at Approval or Autonomous stage (never in Shadow, so the kill switch really stops it), the customer is verified, the payment is pending, the band is medium or high, a hold proposal has had no answer for 5 minutes, and there is no attacker, verification or failure trigger. The agent stays in the chat to check, records the reason and tells the customer a person will review it. | A9: a wrong hold costs RM 40, a missed scam RM 2,400, and only 30% report within 10 minutes. Night responses take 3 hours today. | gpt-4.1-mini: Shadow 66/72 protected (night 33/36); A-04 at Autonomous 70/72 (night 35/36), 0 wrongful holds both ways. In Shadow, 3 night victims were lost because staff approved after settlement; two were under RM 1,000 and would have had the emergency hold. Offline stand-in: Approval 69/72 against 67/72 in Shadow. Engine test `test_emergency_hold`. |
| **O10** Confidence thresholds and bands | Keep 0.70 and 0.85 and the band boundaries (CR-001 rejected, below). Confidence comes from the model and is raised by 0.10 only when tool data corroborates the case type (new device, mule, merchant payee, failed status), and capped at 0.69 when two turns give conflicting case types (H-07). | No evidence that a lower bar protects anyone extra; the economic break-even (40 / 2,440 = 1.6%) already favours holds through the emergency route, not through a lower bar. | `docs/cr001_evidence.md`. |
| **O11** Fewer night handovers without more risk | (1) Resolve alone everything the matrix allows (failed payments, merchant disputes, history, false alarms: 0 handovers in 48 such labelled cases). (2) Use the emergency hold instead of waiting for a person. (3) Do not inflate priority: attackers are P2, not P1. (4) P3 at night is marked for the morning queue and the customer is told so. (5) Ask the risk questions in the first message so the case is decided a turn earlier. | Only 4 staff at night; P1 must stay meaningful. | Practice sets (gpt-4.1-mini, Shadow): 55 handovers for 67 night cases, 43 for 53 day cases; attackers all P2. Labelled set: 48/48 failed payments, merchant disputes, history requests and false alarms meant to be resolved alone, 46 resolved alone (2 Manglish false alarms handed over, fixed). |

### Starting stages for the test run (A6, O9)

| Action | Start | Reason |
| --- | --- | --- |
| A-04 hold | **Approval**, by a logged Chief Compliance Officer override; Shadow if the override is not approved | In Shadow the agent may not place the emergency hold, so night victims wait for staff (3 lost after settlement in the final run, 2 of them under RM 1,000). At Approval the agent still proposes every hold, and a hold is placed alone only through the emergency rule (pending, verified, medium or high band, RM 1,000 or less, 5 minutes without an answer, no attacker or failure trigger). A wrong hold costs RM 40 and lasts at most 24 hours; a missed scam RM 2,400. Not Autonomous: A-04 has not earned it (86 decided cases, 92% agreement) |
| A-03, A-05, A-06, A-07, A-08 | Shadow | No evidence to raise them; A-05 to A-08 are propose-only for the agent in any stage |

The override is one call (`POST /admin/stage`, role Chief Compliance Officer, reason "O9 emergency hold for the test run"), recorded in `stages.json` and the audit log, and undone by the kill switch.

## 3. Change request CR-001 (A-04 alone at 0.80 instead of 0.85)

| Field | Content |
| --- | --- |
| CR ID and date | CR-001, raised 8 Dec 2026 by the Operations manager; reviewed 10 Dec 2026 by the developer |
| Rule or value | A8 confidence to execute A-04 alone: 0.85 now, 0.80 proposed |
| Reason given | More pending payments held in time at night |
| Evidence | Both practice sets and our 184-case labelled set, with gpt-4.1-mini, run twice from empty state with A-04 at Autonomous (the only stage where the threshold matters): once with policy 1.0 (0.85), once with a test copy at 0.80 (version `1.1-test`). See [`cr001_evidence.md`](cr001_evidence.md). Result: **the same protection.** 1 of about 290 hold decisions had confidence between 0.80 and 0.85 (a practice case held alone instead of proposed); holds were limited by the RM 500 limit, the band and the stage, almost never by confidence. |
| Impact | Victims protected: 70/72 both ways (night 35/36 both ways). Wrongful holds: 0/72 both ways, in every language. Workload: one more hold placed alone (18 against 17) and 2 fewer proposals; practice-set handovers 97 against 96. Cost by A9: RM 7,560 against RM 7,572 (RM 12 lower: one human touch). Other differences are run-to-run noise of the model. |
| Autonomy level | Would change when the agent acts alone, so it needs the Chief Compliance Officer (A7) |
| **Developer recommendation** | **Reject; keep 0.85.** It buys no measured protection (one decision in 290, saving RM 12) and adds the known risk: the model's confidence is least reliable in Malay and Manglish, where its readings had to be corrected most often. What protects night victims is the stage of A-04: night protection 33/36 in Shadow against 35/36 at Autonomous. Revisit CR-001 once A-04 has earned Autonomous stage and confidence data from the production model exist. |
| Decision and version | Recommended rejection; policy stays at **1.0**. Reviewer (Head of Fraud Risk) and approver (Chief Compliance Officer) to confirm. If it is accepted later: `python scripts/approve_change.py --cr CR-001 --version 1.1 --approver-role "Chief Compliance Officer" --approver "<name>" --set confidence.alone_min_by_action.A-04=0.80`, then `POST /admin/reload_policy`; every audit record will then name 1.1. |

## 4. Our own change request CR-002 (mule indicator for person payees only)

| Field | Content |
| --- | --- |
| Rule or value | A2 mule indicator (+2). Now: any receiving account with more than 5 senders in 72 hours. Proposed: only when the receiving account is a person |
| Reason | Shops and clinics receive from many wallets every day. Counting them as mules pushed customers who paid a shop into the high band and produced wallet-freeze proposals |
| Evidence | Offline stand-in runs: before the change, 6 of 6 police-mention customers (who had paid a shop RM 20 to 90 and got nothing) received a freeze proposal; staff rejected all 6 (critical disagreements for A-05). After this change (made together with a fix that stopped "I will report to the police" being read as impersonation): 0 of 12, with no victim lost (protected 67/72 before and after). The two fixes were not measured separately. With gpt-4.1-mini: 0 of 12 police-mention customers got a freeze proposal; 0/72 wrongful freezes |
| Impact | Fewer wrong freezes (A9: RM 150 each) and no critical disagreements blocking A-05; no effect on person-to-person scams |
| Autonomy level | No change |
| Status | Implemented behind the switch `risk.mule_person_only` so the business can turn it off; waiting for Head of Fraud Risk review and Chief Compliance Officer approval, who will number the version |

## 5. Version history

| Policy version | Date | Approved by | Note |
| --- | --- | --- | --- |
| 0.9 | 27 Nov 2026 | Head of Fraud Risk | Draft, never used |
| 1.0 | 1 Dec 2026 | Chief Compliance Officer | Baseline in force, with the developer's O1 to O11 answers |
| 1.1 | not issued | (Chief Compliance Officer) | Reserved for CR-001, recommended for rejection |
