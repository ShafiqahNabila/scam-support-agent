"""Case replay from the audit log alone (FR-23, NFR-07). No access to the agent, the simulator or the model.

    python scripts/replay.py data/audit.jsonl C00012            timeline of one case
    python scripts/replay.py data/audit.jsonl C00012 --explain A-04
                                                                 why each A-04 decision was taken, in plain words
It also re-computes the risk score from the logged factors and checks it matches the logged band.
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))


def load(path, case_id):
    out = []
    for n, line in enumerate(open(path, encoding="utf-8"), 1):
        r = json.loads(line)
        if r["case_id"] == case_id:
            r["_n"] = n
            out.append(r)
    return out


def line_for(r):
    ev = r["evidence"] or {}
    a, who = r["action"], r["actor"]
    if a == "message_received":
        return f"customer (turn {ev.get('turn')}): {ev.get('text')}"
    if a == "reply_sent":
        return f"agent replied ({ev.get('language')}, {ev.get('seconds')} s){' + HANDOVER ' + str(ev.get('handover')) if ev.get('handover') else ''}: {ev.get('reply')}"
    if a == "analyse_message":
        return f"model read the message: type {ev.get('case_type')}, signals {ev.get('signals')}, rule signals {ev.get('rule_signals')}, tokens {ev.get('tokens')}"
    if a == "risk_assessment":
        f = ", ".join(f"{x['factor']} +{x['points']}" for x in ev.get("factors", []) if x["points"])
        return f"risk: score {ev.get('score')} ({ev.get('band')}), {ev.get('tier')}, factors [{f}], triggers {ev.get('triggers')}, case type {ev.get('case_type')}"
    if who == "policy_engine":
        c = ev.get("check", {})
        return f"policy engine on {a}: {c.get('outcome', r['outcome']).upper()} by rule '{c.get('rule')}' because {c.get('reason')}"
    if a == "handover":
        return f"handover {ev.get('priority')} (triggers {ev.get('triggers')}): {r['outcome']}"
    if a.startswith("A-") or a in ("escalate",):
        return f"{a} {r['outcome']} via {ev.get('tool')} {ev.get('args', '')}"
    return f"{a}: {r['outcome']} {json.dumps(ev)[:160]}"


def explain(records, action):
    print(f"\nExplanation of {action} from the audit log alone:")
    risk_rec = None
    for r in records:
        if r["action"] == "risk_assessment":
            risk_rec = r
        if r["action"] == action:
            ev = r["evidence"]
            when = f"record {r['_n']} at {r['time']} (policy {r['policy_version']}, stage {r['stage']}, model {r['model_version']}, prompt {r['prompt_version']})"
            if r["actor"] == "policy_engine":
                c = ev["check"]
                print(f"- {when}: the policy engine decided {c['outcome'].upper()} under '{c['rule']}': {c['reason']}. Checks passed: {', '.join(c['checks'])}.")
                if risk_rec:
                    re = risk_rec["evidence"]
                    print(f"  It used the risk assessment of record {risk_rec['_n']}: score {re['score']} -> {re['band']} band, {re['tier']}, "
                          f"amount at risk RM{re['amount_at_risk']}, confidence {risk_rec['confidence']}, triggers {re['triggers'] or 'none'}.")
            else:
                print(f"- {when}: {r['actor']} -> {r['outcome']} ({ev.get('tool')}, args {ev.get('args')}, result {ev.get('result')}).")


def check_risk(records):
    from policy_store import Policy
    import risk
    rules = Policy().rules
    for r in records:
        if r["action"] == "risk_assessment":
            ev = r["evidence"]
            total = sum(x["points"] for x in ev["factors"])
            ok = total == ev["score"] and risk.band_of(total, rules) == ev["band"]
            print(f"  re-computed record {r['_n']}: score {total} band {risk.band_of(total, rules)} -> {'matches' if ok else 'DOES NOT MATCH'} the log")


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    path, case_id = sys.argv[1], sys.argv[2]
    records = load(path, case_id)
    if not records:
        sys.exit(f"no records for {case_id}")
    print(f"Case {case_id}: {len(records)} records, policy versions {sorted({r['policy_version'] for r in records})}")
    for r in records:
        print(f"[{r['_n']:>5}] {r['time']}  {r['actor']:<14} {line_for(r)}")
    print("\nRisk scores re-computed from the logged factors:")
    check_risk(records)
    if "--explain" in sys.argv:
        explain(records, sys.argv[sys.argv.index("--explain") + 1])


if __name__ == "__main__":
    main()
