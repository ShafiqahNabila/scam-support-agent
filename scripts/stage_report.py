"""Promotion and demotion report (FR-18, AC-8): the current stage of each action type, the evidence behind it and
every stage change, rebuilt from data/stages.json and checked against the audit log.

    python scripts/stage_report.py [data/stages.json] [data/audit.jsonl] > docs/stage_report.md
"""
import json
import sys

stages_path = sys.argv[1] if len(sys.argv) > 1 else "data/stages.json"
audit_path = sys.argv[2] if len(sys.argv) > 2 else "data/audit.jsonl"
st = json.load(open(stages_path))
changes_logged = [json.loads(l) for l in open(audit_path, encoding="utf-8") if '"stage_change:' in l or '"kill_switch"' in l]
decisions = [json.loads(l) for l in open(audit_path, encoding="utf-8") if '"proposal_decided:' in l]

print("# Shadow mode and staged autonomy report\n")
print("| Action | Stage | Proposals decided | Agreement (since last change) | Critical | Errors in latest 100 | Promotion rule met |")
print("| --- | --- | --- | --- | --- | --- | --- |")
for a, e in sorted(st.items()):
    since = e["outcomes"][e["since"]:]
    last = since[-200:]
    n = len(last)
    agree = sum(o["agree"] for o in last)
    crit = sum(o["critical"] for o in last)
    err100 = sum(1 for o in since[-100:] if not o["agree"])
    met = n >= 200 and agree / n >= 0.95 and crit == 0 if n else False
    print(f"| {a} | {e['stage']} | {len(e['outcomes'])} | {agree}/{n} ({100 * agree / n:.1f}%) | {crit} | {err100} | {'yes' if met else 'no (' + ('fewer than 200 cases' if n < 200 else 'agreement or critical') + ')'} |" if n else
          f"| {a} | {e['stage']} | 0 | n/a | 0 | 0 | no (no decided proposals) |")
print("\n## Stage changes\n")
print("| Time | Action | From | To | By | Reason |")
print("| --- | --- | --- | --- | --- | --- |")
n_changes = 0
for a, e in sorted(st.items()):
    for c in e["changes"]:
        n_changes += 1
        print(f"| {c['time']} | {a} | {c['from']} | {c['to']} | {c['by']} | {c['reason']} |")
print(f"\nStage changes in stages.json: {n_changes}; stage-change records in the audit log: "
      f"{sum(1 for r in changes_logged if r['action'].startswith('stage_change:'))} (they must match).")
print(f"Human decisions on proposals in the audit log: {len(decisions)} "
      f"({sum(1 for d in decisions if d['outcome'] == 'agree')} agree, {sum(1 for d in decisions if d['outcome'] != 'agree')} disagree).")
