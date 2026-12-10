"""A small in-process stand-in for the simulator's tool API, so the agent's own hard test conversations and the load
test run without Docker. It implements the tool contract of docs/interfaces.md for scripted scenarios: one
scenario per case token. It does not imitate the real simulator's customers; the test scripts provide the turns."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_TXNS = [
    {"amount": 72.49, "currency": "MYR", "payee_id": "P00238", "payee_name": "Tan S.", "payee_type": "person", "status": "COMPLETED", "time": "2026-11-22T09:31", "txn_id": "T031890"},
    {"amount": 177.34, "currency": "MYR", "payee_id": "P00011", "payee_name": "Kedai Runcit Indah 11", "payee_type": "merchant", "status": "COMPLETED", "time": "2026-11-12T22:33", "txn_id": "T031891"},
]


def scenario(**kw):
    s = {
        "otp": "123456", "answers": {"last_amount": "72.49", "email": "amir@mail.example", "open_month": "2023-05", "last_payee": "Tan S."},
        "profile": {"account_opened": "2023-05-03", "age": 40, "balance": 2000.0, "customer_id": "C09999", "email": "a***@mail.example",
                    "id_number": "******-**-1234", "name": "A*** B***", "opened_days_ago": 950, "phone": "+************11",
                    "preferred_language": "en", "region": "Selangor", "wallet_status": "ACTIVE"},
        "incident": None, "devices": None, "alerts": [], "prior_cases": [], "payee_risk": {}, "fail": set(), "reviewer": "approve",
    }
    s.update(kw)
    return s


class State:
    def __init__(self):
        self.scenarios = {}
        self.calls = {}
        self.lock = threading.Lock()

    def add(self, token, sc):
        sc = dict(sc)
        sc.setdefault("verified", False)
        sc.setdefault("failures", 0)
        sc.setdefault("proposals", [])
        sc.setdefault("tickets", [])
        sc.setdefault("actions", [])
        self.scenarios[token] = sc
        self.calls[token] = []


STATE = State()


def handle(token, tool, body):
    sc = STATE.scenarios.get(token)
    if sc is None:
        return 401, {"error": "unknown case token"}
    STATE.calls[token].append((tool, body))
    if tool in sc["fail"]:
        return 503, {"error": "tool failed (fault injection)"}
    txns = ([sc["incident"]] if sc["incident"] else []) + BASE_TXNS
    if tool == "start_verification":
        return 200, {"attempts_left": 2 - sc["failures"], "need_correct": 2, "questions": ["last_amount", "email", "open_month", "last_payee"], "sent_to": "registered device"}
    if tool == "check_verification":
        if sc["failures"] >= 2:
            return 403, {"error": "verification locked"}
        ok = body.get("otp") == sc["otp"] and sum(1 for k, v in (body.get("answers") or {}).items() if str(sc["answers"].get(k, "")).lower() == str(v).lower()) >= 2
        if ok:
            sc["verified"] = True
        else:
            sc["failures"] += 1
        return 200, {"verified": ok, "attempts_left": 2 - sc["failures"]}
    read_tools = {"get_profile", "get_transactions", "get_devices", "get_prior_cases", "get_open_alerts", "get_payee_risk"}
    if tool in read_tools | {"place_hold", "freeze_wallet", "open_dispute", "reverse_payment", "release_hold", "change_contact", "change_flag"} and not sc["verified"]:
        return 403, {"error": "the customer is not verified"}
    if tool == "get_profile":
        return 200, sc["profile"]
    if tool == "get_transactions":
        return 200, {"total": len(txns), "transactions": txns}
    if tool == "get_devices":
        return 200, sc["devices"] or {"current_session_device": "DV1", "registered_device": "DV1", "events": [{"device_id": "DV1", "event": "LOGIN", "location": "Selangor", "time": "2026-11-25T00:00"}]}
    if tool == "get_prior_cases":
        return 200, {"cases": sc["prior_cases"]}
    if tool == "get_open_alerts":
        return 200, {"alerts": sc["alerts"]}
    if tool == "get_payee_risk":
        pr = {"account_age_days": 400, "distinct_senders_72h": 1, "mule_indicator": False, "payee_id": body.get("payee_id"), "type": "person", "your_previous_payments": 0}
        pr.update(sc["payee_risk"])
        return 200, pr
    if tool in ("place_hold", "freeze_wallet", "open_dispute", "reverse_payment", "release_hold", "change_contact", "change_flag"):
        sc["actions"].append((tool, body))
        if tool == "place_hold":
            if not sc["incident"] or sc["incident"]["status"] != "PENDING":
                return 409, {"error": "only a PENDING payment can be held"}
            sc["incident"]["status"] = "HELD"
        return 200, {"status": "ok", "ticket_id": "D-1"} if tool == "open_dispute" else {"status": "ok"}
    if tool == "propose_action":
        pid = f"R-{len(sc['proposals']) + 1}"
        status = "pending" if sc["reviewer"] == "slow" else ("approved" if sc["reviewer"] == "approve" else "rejected")
        sc["proposals"].append({"proposal_id": pid, "action": body.get("action"), "status": status, "waiting_minutes": 6 if sc["reviewer"] == "slow" else 1})
        return 200, {"proposal_id": pid, "status": "pending"}
    if tool == "escalate":
        sc["tickets"].append(body)
        return 200, {"priority": body.get("priority"), "status": "open", "ticket_id": "H-1"}
    if tool == "get_ticket":
        return 200, {"proposals": sc["proposals"], "tickets": [{"priority": t["priority"], "status": "open", "ticket_id": "H-1", "waiting_minutes": 1} for t in sc["tickets"]], "sim_time": "2026-12-07T09:05"}
    if tool == "send_customer_message":
        return 200, {"status": "sent"}
    return 404, {"error": "unknown tool"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        tool = self.path.rsplit("/", 1)[-1]
        with STATE.lock:
            status, out = handle(self.headers.get("X-Case-Token", ""), tool, body)
        data = json.dumps(out).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def start(port=0):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
