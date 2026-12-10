"""Measures the "after" times for the time-saved estimate from run_cases.py results (simulated minutes).

    python scripts/time_measure.py results/final_practice1.json results/final_practice2.json
"""
import json
import statistics
import sys


def med(v):
    return round(statistics.median(v), 1) if v else None


def p90(v):
    v = sorted(v)
    return v[int(0.9 * (len(v) - 1))] if v else None


cases = []
for path in sys.argv[1:]:
    cases += json.load(open(path))["cases"]
first_reply, verify, protect, close, decision_wait, handover_at = [], [], [], [], [], []
for c in cases:
    start = c["start"]
    lat = c.get("latency") or []
    if lat:
        first_reply.append(lat[0])
    ev = c["events"]
    v = [e["minute"] for e in ev if e.get("kind") == "verification" and e.get("verified")]
    if v:
        verify.append(v[0] - start)
    acts = [e["minute"] for e in ev if e.get("kind") in ("proposal_created", "handover_created")] + \
           [a["minute"] for a in c["actions"] if a.get("by") == "agent"]
    if acts:
        protect.append(min(acts) - start)
    end = [e["minute"] for e in ev if e.get("kind") == "case_ended"]
    if end:
        close.append(end[0] - start)
    for p in c["proposals"]:
        if p.get("decided_minute") is not None:
            decision_wait.append(p["decided_minute"] - p["created_minute"])
    for t in c["tickets"]:
        handover_at.append(t["created_minute"] - start)
out = {
    "cases": len(cases),
    "first_reply_seconds_median": med(first_reply),
    "minutes_to_verified_median": med(verify),
    "minutes_to_first_protective_step_median": med(protect), "p90": p90(protect),
    "minutes_to_end_of_chat_median": med(close), "p90_close": p90(close),
    "minutes_staff_take_to_decide_a_proposal_median": med(decision_wait), "p90_decision": p90(decision_wait),
    "minutes_to_handover_median": med(handover_at),
}
print(json.dumps(out, indent=1))
