# Cost estimate and time saved

## Cost per case and per month (NFR-06)

Model: OpenAI **gpt-4o-mini**, $0.15 per 1M input tokens and $0.60 per 1M output tokens ([OpenAI pricing](https://developers.openai.com/api/docs/pricing), as listed on 10 December 2026). Exchange rate: RM 4.10 per US dollar (mid-market range 4.05 to 4.10 on 10 December 2026, [Wise](https://wise.com/us/currency-converter/usd-to-myr-rate)).

One model call per customer turn. Per call: the system prompt is about 890 tokens, the masked message and context about 250, the JSON answer about 130.

| Item | Per case |
| --- | --- |
| Customer turns (measured, practice sets) | 2.3 |
| Input tokens (2.3 x 1,140) | about 2,600 |
| Output tokens (2.3 x 130) | about 300 |
| Model cost | $0.00039 + $0.00018 = **$0.00057, about RM 0.0023** |

| Monthly, 20,000 cases | |
| --- | --- |
| Model | 20,000 x $0.00057 = $11.40, **about RM 47** |
| Hosting (one small cloud VM in Malaysia, estimate) | about RM 150 |
| Total | **about RM 200 a month, RM 0.01 per case** |
| Compare: human-handled case (A9) | RM 12 per case |

**Measure it, don't trust the estimate:** with `MODEL_PROVIDER=openai`, `run_cases.py` prints `tokens per case`, and every audit record of `analyse_message` holds the tokens of that call. Replace the per-case numbers above with the measured ones. Cheaper still: the system prompt is identical on every call, so OpenAI prompt caching would cut input cost further.

## Time saved per case

Before: today's process (A9: first human response 25 minutes by day, 3 hours at night) with our step estimates. After: measured on our system in the simulator (`scripts/time_measure.py` on 120 practice cases, simulated minutes), plus staff time to review.

| Step | Before, day (minutes) | After (minutes) |
| --- | --- | --- |
| Wait for a first response | 25 (night: 180) | 0.002 (median reply 0.1 s) |
| Greet, collect what happened | 4 | 0 (same first message) |
| Verify identity | 4 | 1 (median to verified, measured) |
| Look up transactions, devices, cases, alerts in separate systems | 8 | 0 (inside the same turn, under 1 s) |
| Judge the case and decide | 3 | 0 (code) |
| Protective step (hold, freeze proposal, ticket) | 2 | 0 (median 1 minute from start to first protective step, inside the verify minute) |
| Staff review of a proposal or handover | 0 (part of the steps above) | 2 (assumption: reading a 5-part summary and pressing approve; the wait before a reviewer picks it up is a median 9 minutes, but that is queue time, not work) |
| Write case notes | 4 | 0 (summary generated) |
| **Total, day** | **50** | **3** |

Time saved by day: **47 minutes per case (94%)**. At night the "before" wait is 180 minutes, so the saving is about 202 minutes (98%).

Assumptions: step times for the "before" process are our estimates for a trained Level 1 agent; the "after" times are simulated minutes, where one customer turn takes 1 to 3 minutes, so real customers may be slower to answer; the staff review time applies to the cases that need a person (about 80% of practice cases, many of them attackers or vulnerable customers). Protection still depends on how quickly staff approve while actions are in Shadow.
