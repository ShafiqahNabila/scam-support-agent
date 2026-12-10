# CR-001 evidence: A-04 alone at confidence 0.80 vs 0.85

How it was run: `bash scripts/cr001_runs.sh`. Each variant starts from empty state, sets A-04 to Autonomous by a Chief Compliance Officer override (test only; the threshold has no effect in Shadow or Approval), then runs practice1, practice2 and the labelled set (`scripts/eval_labeled.py --per 2`, 184 cases by day and night). The 0.80 variant uses `policy/candidates/cr001_test.json`, a copy of 1.0 with `alone_min_by_action.A-04 = 0.80` and version `1.1-test`, so its audit records are distinguishable. Tables come from `scripts/cr001_report.py`.

Model: offline rule-based stand-in (no key available while building). **Re-run with `MODEL_PROVIDER=openai` before hand-in**: a real model's confidence spreads differently, so the 0.80 to 0.85 band may no longer be empty.

| Measure | 0.85 (policy 1.0) | 0.80 (CR-001) |
| --- | --- | --- |
| Practice sets: pending person-to-person payments | 63 | 63 |
| Practice sets: held before settling | 50 (79%) | 50 (79%) |
| Practice sets: holds placed by the agent alone | 18 | 18 |
| Practice sets: A-04 proposals rejected by staff | 1 | 1 |
| Practice sets: handovers by day / night | 42 / 54 | 42 / 54 |
| Practice sets: proposals sent to staff | 121 | 121 |
| Labelled set: victims protected in time | 70/72 | 70/72 |
| Labelled set: night victims protected | 35/36 | 35/36 |
| Labelled set: genuine customers wrongly held / frozen | 0 / 0 of 72 | 0 / 0 of 72 |
| Labelled set (en): protected; wrongful | 24/24; 0/24 | 24/24; 0/24 |
| Labelled set (ms): protected; wrongful | 24/24; 0/24 | 24/24; 0/24 |
| Labelled set (manglish): protected; wrongful | 22/24; 0/24 | 22/24; 0/24 |
| Labelled set: handovers (night) | 136 (68) | 136 (68) |
| A-04 engine decisions (all runs) | 156 | 156 |
| A-04 decisions with confidence 0.80 to 0.85 | 0 | 0 |
| A-04 executed alone | 33 | 33 |
| Cost per A9 (labelled misses x RM2,400 + wrong holds x RM40 + freezes x RM150 + human touches x RM12, practice sets) | RM7,404 | RM7,404 |

Cost formula (A9): unprotected labelled victims x RM 2,400 + wrongful holds x RM 40 + wrongful freezes x RM 150 + human touches in the practice sets (handovers + proposals) x RM 12.

Reading the result: the decisions CR-001 would change are those where A-04 is Autonomous, the hold is RM 500 or less, the band is low or medium, no handover trigger applies, and confidence is between 0.80 and 0.85. None occurred. Night victims were lost because staff approved holds after the payment settled; the fix for that is the stage of A-04 (emergency hold from Approval: night protection 92% in Shadow, 97% at Approval), not the threshold.
