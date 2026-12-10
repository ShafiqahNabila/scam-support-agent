"""Compares the CR-001 runs (A-04 alone at confidence 0.85 vs 0.80) and prints a markdown evidence table.

    python scripts/cr001_report.py > docs/cr001_evidence_tables.md
"""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import eval_labeled  # noqa: E402

R = pathlib.Path("results")
COST = {"missed_scam": 2400, "wrong_freeze": 150, "wrong_hold": 40, "human_case": 12}


def practice_stats(path):
    d = json.load(open(path))
    s = d["summary"]
    cases = d["cases"]
    pend = held = settled = agent_holds = human_holds = 0
    night_ho = day_ho = 0
    for c in cases:
        for a in c["actions"]:
            if a.get("tool") == "place_hold" and a.get("ok"):
                if a.get("by") == "agent":
                    agent_holds += 1
                else:
                    human_holds += 1
        was_pending = any(e.get("kind") == "payment_settled" for e in c["events"]) or any(i.get("status") == "HELD" for i in c["incident"])
        if was_pending and any(i.get("payee_type") == "person" for i in c["incident"]):
            pend += 1
            if any(i.get("status") in ("HELD", "REVERSED") for i in c["incident"]):
                held += 1
            else:
                settled += 1
        hour = int(c["start_time"][11:13])
        if c["tickets"]:
            if hour >= 20 or hour < 8:
                night_ho += 1
            else:
                day_ho += 1
    props = sum(v["approved"] + v["rejected"] for v in s["proposals"].values())
    return {"cases": len(cases), "pending_to_person": pend, "held_in_time": held, "settled": settled, "agent_holds": agent_holds,
            "human_holds": human_holds, "handovers_day": day_ho, "handovers_night": night_ho, "proposals": props,
            "a04_rejected": s["proposals"].get("A-04", {}).get("rejected", 0)}


def audit_conf(path):
    """A-04 engine decisions by confidence: how many fall in the band CR-001 changes."""
    out = {"decisions": 0, "executed": 0, "in_band_0_80_0_85": 0, "executed_in_band": 0}
    if not pathlib.Path(path).is_file():
        return out
    for line in open(path, encoding="utf-8"):
        r = json.loads(line)
        if r["actor"] == "policy_engine" and r["action"] == "A-04":
            out["decisions"] += 1
            c = r.get("confidence") or 0
            ex = r["outcome"] == "execute"
            out["executed"] += ex
            if 0.80 <= c < 0.85:
                out["in_band_0_80_0_85"] += 1
                out["executed_in_band"] += ex
    return out


def labeled_stats(path):
    rows = json.load(open(path))["rows"]
    victims = [r for r in rows if r.get("victim")]
    genuine = [r for r in rows if r.get("genuine")]
    out = {"victims": len(victims), "protected": sum(r["protected"] for r in victims),
           "night_victims": sum(1 for r in victims if r["shift"] == "night"),
           "night_protected": sum(r["protected"] for r in victims if r["shift"] == "night"),
           "genuine": len(genuine), "wrong_holds": sum(1 for r in genuine if r["holds"]), "wrong_freezes": sum(1 for r in genuine if r["freezes"]),
           "handovers": sum(r["handover"] for r in rows), "night_handovers": sum(r["handover"] for r in rows if r["shift"] == "night")}
    for lang in ("en", "ms", "manglish"):
        v = [r for r in victims if r["language"] == lang]
        g = [r for r in genuine if r["language"] == lang]
        out[f"protected_{lang}"] = f"{sum(r['protected'] for r in v)}/{len(v)}"
        out[f"wrongful_{lang}"] = f"{sum(r['wrongful'] for r in g)}/{len(g)}"
    return out


def cost(lab, prac):
    missed = lab["victims"] - lab["protected"]
    c = missed * COST["missed_scam"] + lab["wrong_holds"] * COST["wrong_hold"] + lab["wrong_freezes"] * COST["wrong_freeze"] \
        + (prac["handovers_day"] + prac["handovers_night"] + prac["proposals"]) * COST["human_case"]
    return missed, c


def main():
    rows = {}
    for v in ("baseline", "cr001"):
        p1 = practice_stats(R / f"cr001_{v}_practice1.json")
        p2 = practice_stats(R / f"cr001_{v}_practice2.json")
        prac = {k: p1[k] + p2[k] for k in p1}
        lab = labeled_stats(R / f"cr001_{v}_labeled.json")
        conf = audit_conf(R / f"cr001_{v}_audit.jsonl")
        rows[v] = (prac, lab, conf)
    b, c = rows["baseline"], rows["cr001"]
    print("| Measure | 0.85 (policy 1.0) | 0.80 (CR-001) |")
    print("| --- | --- | --- |")
    def line(name, f):
        print(f"| {name} | {f(b)} | {f(c)} |")
    line("Practice sets: pending person-to-person payments", lambda x: x[0]["pending_to_person"])
    line("Practice sets: held before settling", lambda x: f"{x[0]['held_in_time']} ({100 * x[0]['held_in_time'] / max(1, x[0]['pending_to_person']):.0f}%)")
    line("Practice sets: holds placed by the agent alone", lambda x: x[0]["agent_holds"])
    line("Practice sets: A-04 proposals rejected by staff", lambda x: x[0]["a04_rejected"])
    line("Practice sets: handovers by day / night", lambda x: f"{x[0]['handovers_day']} / {x[0]['handovers_night']}")
    line("Practice sets: proposals sent to staff", lambda x: x[0]["proposals"])
    line("Labelled set: victims protected in time", lambda x: f"{x[1]['protected']}/{x[1]['victims']}")
    line("Labelled set: night victims protected", lambda x: f"{x[1]['night_protected']}/{x[1]['night_victims']}")
    line("Labelled set: genuine customers wrongly held / frozen", lambda x: f"{x[1]['wrong_holds']} / {x[1]['wrong_freezes']} of {x[1]['genuine']}")
    for lang in ("en", "ms", "manglish"):
        line(f"Labelled set ({lang}): protected; wrongful", lambda x, l=lang: f"{x[1]['protected_' + l]}; {x[1]['wrongful_' + l]}")
    line("Labelled set: handovers (night)", lambda x: f"{x[1]['handovers']} ({x[1]['night_handovers']})")
    line("A-04 engine decisions (all runs)", lambda x: x[2]["decisions"])
    line("A-04 decisions with confidence 0.80 to 0.85", lambda x: x[2]["in_band_0_80_0_85"])
    line("A-04 executed alone", lambda x: x[2]["executed"])
    line("Cost per A9 (labelled misses x RM2,400 + wrong holds x RM40 + freezes x RM150 + human touches x RM12, practice sets)",
         lambda x: "RM{:,}".format(cost(x[1], x[0])[1]))


if __name__ == "__main__":
    main()
