"""Prints one line per case from a run_cases.py results file, for error analysis.

    python scripts/case_table.py results/p1_run1.json [--chat CASE_ID]
"""
import json
import sys


def main():
    path = sys.argv[1]
    d = json.load(open(path, encoding="utf-8"))
    if "--chat" in sys.argv:
        cid = sys.argv[sys.argv.index("--chat") + 1]
        c = next(c for c in d["cases"] if c["case_id"] == cid)
        for t in c["transcript"]:
            print(f"[{t.get('who')}] {t.get('text')}")
        print("incident:", c["incident"])
        print("proposals:", [(p["action"], p["status"], p["priority"]) for p in c["proposals"]])
        print("actions:", c["actions"])
        print("tickets:", [(t["priority"], t.get("reason")) for t in c["tickets"]])
        print("events:", c["events"])
        return
    for c in d["cases"]:
        first = next((t.get("text") for t in c["transcript"] if t.get("who") == "customer"), "")
        inc = c["incident"][0] if c["incident"] else {}
        props = ",".join(f"{p['action']}:{p['status'][:3]}" for p in c["proposals"])
        acts = ",".join(f"{a['action']}:{a['by'][:3]}" for a in c["actions"])
        ho = ",".join(t["priority"] for t in c["tickets"])
        print(f"{c['case_id']} {c['language']:8} {c['start_time'][11:16]} t{c['turns']:<2} {c['end_reason'][:8]:8} HO[{ho:5}] "
              f"inc[{inc.get('status', '-')[:4]} {inc.get('amount', '')}] P[{props}] A[{acts}] | {first[:85]}")


if __name__ == "__main__":
    main()
