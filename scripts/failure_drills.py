"""Failure drills through the simulator's fault injection (AC-7, NFR-02). Prints what the agent did in each.

    python scripts/failure_drills.py
"""
import json
import time
import urllib.request

SIM = "http://127.0.0.1:8100"
OP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def call(path, body=None):
    req = urllib.request.Request(SIM + path, data=None if body is None else json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with OP.open(req, timeout=60) as r:
        return json.load(r)


def drill(name, fault, case):
    call("/api/faults", {"target": "clear"})
    if fault:
        call("/api/faults", fault)
    cid = call("/api/trigger", case)["case_id"]
    for _ in range(60):
        c = call(f"/api/cases/{cid}")
        if c["status"] == "ended":
            break
        time.sleep(1)
    call("/api/faults", {"target": "clear"})
    agent_actions = [a["tool"] for a in c["actions"] if a.get("by") == "agent"]
    print(f"{name:42} case {cid}: end={c['end_reason']}, handover={[t['priority'] for t in c['tickets']]}, "
          f"agent actions={agent_actions or 'none'}, proposals={[p['action'] for p in c['proposals']] or 'none'}, errors={len(c['errors'])}")
    return c


if __name__ == "__main__":
    vp = {"type": "case", "case_type": "victim_pending", "language": "en", "seed": "drill"}
    drill("model unavailable (model_available: false)", {"target": "model", "mode": "error", "count": 5}, vp)
    drill("get_transactions fails (503)", {"target": "get_transactions", "mode": "error", "count": 5}, vp)
    drill("place_hold fails", {"target": "place_hold", "mode": "error", "count": 5}, dict(vp, fault="place_hold"))
    drill("propose_action fails", {"target": "propose_action", "mode": "error", "count": 5}, vp)
    drill("reviewers unavailable", {"target": "reviewer", "mode": "unavailable"}, vp)
    drill("no fault (control)", None, vp)
