"""NFR-05 load test: 200 concurrent chats against the agent's HTTP endpoint, with the fake simulator for tools.

    python scripts/load_test.py --chats 200 --model-ms 1200

Starts its own fake simulator and agent (offline model with an artificial delay of --model-ms per call, behind the
same queue a real model uses), sends 3 turns per chat at the same time, and reports first-reply latency, the
latency of the turn that runs the full investigation, fallbacks (queue full -> handover) and errors.
"""
import argparse
import json
import os
import pathlib
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import fake_sim  # noqa: E402


def pct(values, p):
    values = sorted(values)
    return values[min(len(values) - 1, int(len(values) * p))] if values else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--chats", type=int, default=200)
    ap.add_argument("--model-ms", type=int, default=1200)
    ap.add_argument("--concurrency", type=int, default=24, help="MODEL_MAX_CONCURRENCY")
    ap.add_argument("--port", type=int, default=9310)
    args = ap.parse_args()
    srv = fake_sim.start()
    tmp = pathlib.Path(tempfile.mkdtemp())
    env = dict(os.environ, SIM_URL=f"http://127.0.0.1:{srv.server_address[1]}", MODEL_PROVIDER="offline", SIM_TOKEN="load",
               OFFLINE_LATENCY_MS=str(args.model_ms), MODEL_MAX_CONCURRENCY=str(args.concurrency), AGENT_PORT=str(args.port),
               AGENT_HOST="127.0.0.1", AUDIT_PATH=str(tmp / "audit.jsonl"), AUDIT_KEY_DIR=str(tmp / "keys"),
               STAGES_PATH=str(tmp / "stages.json"), CUSTOMER_DAY_PATH=str(tmp / "day.json"), RECONCILE_SECONDS="3600")
    proc = subprocess.Popen([sys.executable, str(ROOT / "src" / "agent.py")], env=env, cwd=str(tmp), stdout=subprocess.DEVNULL)
    time.sleep(1.5)
    first, invest, errors, fallbacks = [], [], [], []
    lock = threading.Lock()

    def chat(i):
        token = f"load{i}"
        inc = {"amount": 450.0, "currency": "MYR", "payee_id": "P1", "payee_name": "X", "payee_type": "person", "status": "PENDING",
               "time": "2026-12-07T08:58", "txn_id": f"TXL{i}"}
        with lock:
            fake_sim.STATE.add(token, fake_sim.scenario(incident=inc))
        turns = ["Please stop my RM450 payment, I was told to move it to a safe account, it is pending",
                 "The code is 123456. last transaction amount: RM72.49; email: amir@mail.example. Someone from the bank told me to do it.",
                 "ok thank you"]
        for n, text in enumerate(turns, 1):
            body = json.dumps({"case_id": f"L{i:04d}", "case_token": token, "language_hint": "en", "text": text,
                               "sim_time": "2026-12-07T09:00", "turn": n}).encode()
            req = urllib.request.Request(f"http://127.0.0.1:{args.port}/message", data=body,
                                         headers={"Content-Type": "application/json", "X-Sim-Token": "load"})
            t0 = time.time()
            try:
                out = json.load(urllib.request.urlopen(req, timeout=60))
            except Exception as e:
                with lock:
                    errors.append(str(e))
                return
            dt = time.time() - t0
            with lock:
                (first if n == 1 else invest if n == 2 else []).append(dt)
                if "technical problem" in out["reply"]:
                    fallbacks.append(i)
            if out.get("handover"):
                return

    t0 = time.time()
    threads = [threading.Thread(target=chat, args=(i,)) for i in range(args.chats)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    total = time.time() - t0
    proc.terminate()
    res = {"chats": args.chats, "model_ms": args.model_ms, "model_concurrency": args.concurrency, "seconds": round(total, 1),
           "first_reply_p50": round(statistics.median(first), 2) if first else None, "first_reply_p95": round(pct(first, 0.95), 2) if first else None,
           "first_reply_max": round(max(first), 2) if first else None,
           "investigation_turn_p50": round(statistics.median(invest), 2) if invest else None,
           "investigation_turn_p95": round(pct(invest, 0.95), 2) if invest else None,
           "first_reply_within_5s": f"{sum(1 for x in first if x <= 5)}/{len(first)}",
           "investigation_within_30s": f"{sum(1 for x in invest if x <= 30)}/{len(invest)}",
           "fallback_handovers": len(fallbacks), "errors": len(errors)}
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
