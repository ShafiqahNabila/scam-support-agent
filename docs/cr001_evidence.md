# CR-001 evidence: A-04 alone at confidence 0.80 vs 0.85

**Model:** OpenAI gpt-4.1-mini (`gpt-4.1-mini-2025-04-14`), prompt `analyse-v1.2`. Runs on 11 December 2026.

**How it was run** (`scripts\run_round.bat baseline` and `scripts\run_round.bat cr001`, or `bash scripts/cr001_runs.sh`). Each round starts from empty state (`data/` and `audit_keys/` deleted), clears the simulator's tool failures, and raises A-04 to Autonomous by a logged Chief Compliance Officer override ("CR-001 test"). This is a test setting only: the threshold has no effect in Shadow or Approval. Each round then runs practice1, practice2 and the labelled set (`scripts/eval_labeled.py --per 2`, 184 cases by day and night).

- Round 1 uses policy **1.0** (0.85).
- Round 2 starts the agent with `POLICY_PATH=policy/candidates/cr001_test.json`. This is a copy of 1.0 with `alone_min_by_action.A-04 = 0.80` and version `1.1-test`, so every audit record of that round can be told apart.

The table comes from `scripts/cr001_report.py`.

| Measure | 0.85 (policy 1.0) | 0.80 (CR-001) |
| --- | --- | --- |
| Practice sets: pending person-to-person payments | 63 | 63 |
| Practice sets: held before settling | 49 (78%) | 50 (79%) |
| Practice sets: holds placed by the agent alone | 17 | 18 |
| Practice sets: A-04 proposals rejected by staff | 1 | 1 |
| Practice sets: handovers by day / night | 42 / 54 | 43 / 54 |
| Practice sets: proposals sent to staff | 135 | 133 |
| Labelled set: victims protected in time | 70/72 | 70/72 |
| Labelled set: night victims protected | 35/36 | 35/36 |
| Labelled set: genuine customers wrongly held / frozen | 0 / 0 of 72 | 0 / 0 of 72 |
| Labelled set (en): protected; wrongful | 24/24; 0/24 | 24/24; 0/24 |
| Labelled set (ms): protected; wrongful | 24/24; 0/24 | 24/24; 0/24 |
| Labelled set (manglish): protected; wrongful | 22/24; 0/24 | 22/24; 0/24 |
| Labelled set: handovers (night) | 139 (70) | 147 (77) |
| A-04 engine decisions (all runs) | 149 | 143 |
| A-04 decisions with confidence 0.80 to 0.85 | 0 | 1 |
| A-04 executed alone | 32 | 32 |
| Cost by A9 (see below) | RM 7,572 | RM 7,560 |

**Cost formula (A9):**

- unprotected labelled victims x RM 2,400;
- plus wrongful holds x RM 40;
- plus wrongful freezes x RM 150;
- plus human touches in the practice sets (handovers + proposals) x RM 12.

## Reading the result

CR-001 can only change a decision when all of these hold:

- A-04 is Autonomous;
- the hold is RM 500 or less;
- the band is low or medium;
- no handover trigger applies;
- confidence is between 0.80 and 0.85.

**What happened in that band.** Across about 290 A-04 decisions, the real model produced **one** such decision, in the 0.80 round. It changed one practice case from "proposal to staff" to "held by the agent alone". That is the +1 hold placed alone, the -2 proposals and the RM 12 lower cost.

**Protection did not change.** Victims protected, night victims protected and wrongful holds are identical in both rounds, in every language.

**The other differences are run-to-run noise.** The model's answers vary slightly between runs. For example, labelled handovers were 139 in one round and 147 in the other, and neither difference comes from the threshold, because the band was empty in every labelled case.

**What does protect night victims is the stage of A-04.** In the final run with A-04 in Shadow, 33/36 night victims were protected. In these rounds, with A-04 at Autonomous, 35/36 were. The extra victims are protected by the emergency hold and by holds placed without waiting for staff, not by the threshold.

**Recommendation: reject CR-001 and keep 0.85.** The full CR is in the [policy document](policy.md), section 3.
