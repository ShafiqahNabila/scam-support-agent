# Cost estimate and time saved

## Cost per case and per month (NFR-06)

**Model price.** OpenAI **gpt-4.1-mini** costs $0.40 per 1M input tokens and $1.60 per 1M output tokens ([OpenAI model page](https://developers.openai.com/api/docs/models/gpt-4.1-mini), checked 11 December 2026).

**Exchange rate.** RM 4.15 per US dollar. Early December 2026 ranged from RM 4.13 to 4.19 ([Pound Sterling Live, USD/MYR 2026](https://www.poundsterlinglive.com/data/currencies/usd-pairs/USDMYR-exchange-rate/history/2026)).

**Measured, not estimated.** The figures come from the final run: 120 practice cases and 270 model calls. Every `analyse_message` audit record holds the tokens of its call.

There is one model call per customer turn. Each call is about 1,100 input tokens (system prompt, plus the masked message and context) and about 160 output tokens (the JSON answer).

| Item | Per case (measured) |
| --- | --- |
| Customer turns | 2.25 |
| Input tokens | 2,484 |
| Output tokens | 364 |
| Model cost | $0.00099 + $0.00058 = **$0.0016, about RM 0.0065** |

| Monthly, 20,000 cases | |
| --- | --- |
| Model | 20,000 x $0.0016 = $31.50, **about RM 131** |
| Hosting (one small cloud VM in Malaysia; estimate) | about RM 150 |
| Total | **about RM 280 a month, RM 0.014 per case** |
| Compare: a human-handled case (A9) | RM 12 per case |

**Ways to make it cheaper.**

- **Prompt caching.** The system prompt is the same on every call, so OpenAI prompt caching ($0.10 per 1M cached input tokens) would cut most of the input cost.
- **A cheaper model.** gpt-4o-mini costs $0.15 / $0.60, but it was not on the list of models allowed for this project.

**The cost that matters.** The cost per case is not the model: it is the human touches. 98 of 120 practice cases were handed over, and 144 proposals went to staff. At A9's RM 12 per touch, that is about RM 2,900 for 120 cases. Earning stages (fewer proposals) and resolving harmless cases alone are what lower it.

## Time saved per case

**Before:** today's process. A9 gives the first human response: 25 minutes by day, 3 hours at night. The other step times are our estimates for a trained Level 1 agent.

**After:** measured on our system in the simulator with gpt-4.1-mini. We ran `scripts/time_measure.py` on the final run's 120 practice cases; times are simulated minutes. Staff review time is added on top.

| Step | Before, day (minutes) | After (minutes) |
| --- | --- | --- |
| Wait for a first response | 25 (night: 180) | 0.06 (first reply median 3.5 s) |
| Greet, collect what happened | 4 | 0 (same first message) |
| Verify identity | 4 | 1 (median to verified, measured) |
| Look up transactions, devices, cases, alerts in separate systems | 8 | 0 (inside the same turn, in parallel) |
| Judge the case and decide | 3 | 0 (code) |
| Protective step (hold, freeze proposal, ticket) | 2 | 0 (median 1 minute from start to first protective step, p90 2; inside the verify minute) |
| Staff review of a proposal or handover | 0 (part of the steps above) | 2 (assumption: reading a 5-part summary and pressing approve) |
| Write case notes | 4 | 0 (summary generated) |
| **Total, day** | **50** | **3** |

**Time saved.**

- By day: **47 minutes per case (94%)**.
- At night: the "before" wait is 180 minutes, so the saving is about 202 minutes (98%).

**Other measured times.**

- Staff took a median of **8 minutes** (p90 44) to decide a proposal. This is queue time before a reviewer picks it up, not work time.
- A handover reached staff a median of 1 minute after the chat started.
- A chat ended a median of 1 minute after it started (p90 2).

**Assumptions.**

- The "before" step times are estimates.
- The "after" times are simulated minutes, in which one customer turn takes 1 to 3 minutes. Real customers may answer more slowly.
- The staff review time applies only to the cases that need a person: about 80% of practice cases, many of them attackers or vulnerable customers.
- While actions are in Shadow, protection still depends on how quickly staff approve.
