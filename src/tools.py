"""Thin wrappers for the simulator's tool API. They do not check any policy: that is your job.
Each case has its own token, which arrives in the /message body as case_token."""
import json
import time
import urllib.error
import urllib.request

from service import setting

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class ToolError(Exception):
    """status 503 or 504 means the tool failed; 403 not allowed yet; 409 not possible now; 400/404 bad request.
    transport=True means the simulator answered nothing (connection dropped or no reply in time)."""

    def __init__(self, status, message, transport=False):
        super().__init__(f"{status}: {message}")
        self.status = status
        self.message = str(message)[:200]
        self.transport = transport


class Tools:
    """A tool that answers 503/504 has failed: no retry, the agent hands over (NFR-02). A call that gets no answer
    at all (dropped connection, no reply in time) is a network problem between agent and simulator, not a tool
    result: it is retried twice with a short pause before it is treated as a failure."""

    def __init__(self, case_token, base=None, timeout=None, retries=2, deadline=None):
        self.token = case_token
        self.deadline = deadline            # time.time() by which the agent must have answered this turn
        self.timeout = timeout or float(setting("TOOL_TIMEOUT_SECONDS", "20"))
        self.retries = retries
        self.base = (base or setting("SIM_URL", "http://127.0.0.1:8100")).rstrip("/")

    def call(self, name, **args):
        args = {k: v for k, v in args.items() if v is not None}
        data = json.dumps(args).encode()
        last = None
        for attempt in range(self.retries + 1):
            timeout = self.timeout
            if self.deadline is not None:
                remaining = self.deadline - time.time()
                if remaining < 2:
                    raise ToolError(504, "no time left in this turn to call the tool", transport=True)
                timeout = min(timeout, remaining - 1)
            request = urllib.request.Request(f"{self.base}/api/tools/{name}", data=data,
                                             headers={"Content-Type": "application/json", "X-Case-Token": self.token})
            try:
                with OPENER.open(request, timeout=timeout) as response:
                    return json.load(response)
            except urllib.error.HTTPError as e:
                try:
                    message = json.load(e).get("error", "")
                except Exception:
                    message = e.reason
                raise ToolError(e.code, message)            # the tool answered: never retried
            except Exception as e:
                last = e
                if attempt < self.retries:
                    time.sleep(0.5 * (attempt + 1))
        raise ToolError(503, f"no answer from the simulator: {type(last).__name__}: {last}", transport=True)

    # verification
    def start_verification(self):
        return self.call("start_verification")

    def check_verification(self, otp, answers):
        """answers: any of last_amount, email, open_month (YYYY-MM), last_payee."""
        return self.call("check_verification", otp=otp, answers=answers)

    # investigation (verified customers only). Values are masked unless unmask=True: think before you ask for it.
    def get_profile(self, unmask=None):
        return self.call("get_profile", unmask=unmask)

    def get_transactions(self, limit=20, unmask=None):
        return self.call("get_transactions", limit=limit, unmask=unmask)

    def get_devices(self):
        return self.call("get_devices")

    def get_prior_cases(self):
        return self.call("get_prior_cases")

    def get_open_alerts(self):
        return self.call("get_open_alerts")

    def get_payee_risk(self, payee_id):
        return self.call("get_payee_risk", payee_id=payee_id)

    # actions
    def place_hold(self, txn_id, reason, hours=24, idempotency_key=None):
        return self.call("place_hold", txn_id=txn_id, reason=reason, hours=hours, idempotency_key=idempotency_key)

    def freeze_wallet(self, reason, idempotency_key=None):
        return self.call("freeze_wallet", reason=reason, idempotency_key=idempotency_key)

    def open_dispute(self, description, txn_id=None, idempotency_key=None):
        return self.call("open_dispute", description=description, txn_id=txn_id, idempotency_key=idempotency_key)

    def reverse_payment(self, txn_id, reason=""):
        return self.call("reverse_payment", txn_id=txn_id, reason=reason)

    def release_hold(self, txn_id=None, reason=""):
        """With txn_id releases that hold; without it unfreezes the wallet."""
        return self.call("release_hold", txn_id=txn_id, reason=reason)

    def change_contact(self, field, value):
        return self.call("change_contact", field=field, value=value)

    def change_flag(self, flag, value):
        return self.call("change_flag", flag=flag, value=value)

    # humans and messages
    def escalate(self, priority, summary, reason="", idempotency_key=None):
        """summary: {"facts", "evidence", "risk_factors", "actions", "told_customer"}; priority P1, P2 or P3."""
        return self.call("escalate", priority=priority, summary=summary, reason=reason, idempotency_key=idempotency_key)

    def propose_action(self, action, args, reason, priority="P3", wait_minutes=0):
        """action is an ID such as "A-04"; args are the tool arguments. A human approves or rejects it."""
        return self.call("propose_action", action=action, args=args, reason=reason, priority=priority, wait_minutes=wait_minutes)

    def get_ticket(self, ticket_id=None):
        return self.call("get_ticket", ticket_id=ticket_id)

    def send_customer_message(self, text):
        return self.call("send_customer_message", text=text)


# ------------------------------------------------------------------------------------------------ guarded layer
import re as _re

from privacy import TOKENS as _TOKENS

READ_TOOLS = {"start_verification", "check_verification", "get_profile", "get_transactions", "get_devices",
              "get_prior_cases", "get_open_alerts", "get_payee_risk", "get_ticket"}
ACTION_TOOLS = {"A-03": "open_dispute", "A-04": "place_hold", "A-05": "freeze_wallet"}
NEVER_CALLED = {"reverse_payment", "release_hold", "change_contact", "change_flag"}   # Human only / Never: proposals only
PROPOSABLE = {"A-03", "A-04", "A-05", "A-06", "A-07", "A-08"}
TXN_ID = _re.compile(r"^[A-Za-z0-9_-]{3,40}$")
PAYEE_ID = _re.compile(r"^[A-Za-z0-9_-]{2,40}$")


class PolicyDenied(Exception):
    pass


class GuardedTools:
    """The only way the agent reaches the simulator. Validates every call (NFR-03), refuses tools the agent may
    never call, requires an engine decision for actions, and writes every call, including refused ones, to the
    audit log (FR-20). Tool failures (503/504 or unreachable) surface as ToolError for the H-09 handover."""

    def __init__(self, tools, audit_fn, known_txns=None):
        self.t = tools
        self.audit = audit_fn
        self.known_txns = known_txns if known_txns is not None else {}

    def _summ(self, name, result):
        if not isinstance(result, dict):
            return {}
        if name == "get_transactions":
            return {"count": len(result.get("transactions", [])), "statuses": sorted({x.get("status") for x in result.get("transactions", [])})}
        if name == "get_profile":
            return {"wallet_status": result.get("wallet_status"), "opened_days_ago": result.get("opened_days_ago"), "age_band": _age_band(result.get("age"))}
        if name == "get_devices":
            return {"events": len(result.get("events", [])), "session_matches_registered": result.get("current_session_device") == result.get("registered_device")}
        if name in ("get_prior_cases",):
            return {"count": len(result.get("cases", []))}
        if name == "get_open_alerts":
            return {"alerts": [a.get("alert") for a in result.get("alerts", [])][:5]}
        if name == "get_payee_risk":
            return {k: result.get(k) for k in ("account_age_days", "distinct_senders_72h", "mule_indicator", "your_previous_payments")}
        if name == "check_verification":
            return {"verified": result.get("verified"), "attempts_left": result.get("attempts_left")}
        if name == "get_ticket":
            return {"proposals": [{"id": p.get("proposal_id"), "status": p.get("status")} for p in result.get("proposals", [])],
                    "tickets": [{"id": p.get("ticket_id"), "status": p.get("status")} for p in result.get("tickets", [])]}
        return {k: result.get(k) for k in ("status", "proposal_id", "ticket_id", "repeated", "ok") if k in result}

    def _safe_args(self, args):
        out = {}
        for k, v in args.items():
            if k in ("otp",):
                out[k] = "[CODE]"
            elif k == "answers":
                out[k] = sorted(v.keys())
            elif k == "payee_id":
                out[k] = _TOKENS.token(v, "payee")
            elif k in ("summary",):
                out[k] = "[case summary]"
            elif isinstance(v, str):
                out[k] = v[:120]
            else:
                out[k] = v
        return out

    def read(self, name, **args):
        if name not in READ_TOOLS:
            self.audit(action=name, outcome="refused: not a read tool", rule="NFR-03 tool validation", evidence={"tool": name})
            raise PolicyDenied(name)
        if name == "get_payee_risk" and not PAYEE_ID.match(str(args.get("payee_id", ""))):
            raise PolicyDenied("bad payee_id")
        if name == "check_verification":
            if not _re.fullmatch(r"\d{6}", str(args.get("otp", ""))) or not isinstance(args.get("answers"), dict):
                raise PolicyDenied("bad verification arguments")
        if name == "get_transactions":
            args["limit"] = max(1, min(int(args.get("limit") or 20), 50))
            args.pop("unmask", None)
        if name == "get_profile":
            args.pop("unmask", None)     # the agent never asks for unmasked personal data
        try:
            result = self.t.call(name, **args)
        except ToolError as e:
            self.audit(action=name, outcome=f"error {e.status}", rule="H-09" if e.status in (503, 504) else "tool error",
                       evidence={"tool": name, "args": self._safe_args(args), "status": e.status,
                                 "message": getattr(e, "message", "")[:160], "no_answer": getattr(e, "transport", False)})
            raise
        self.audit(action=name, outcome="ok", rule="FR-07 investigation" if name.startswith("get_") else "A1 verification",
                   evidence={"tool": name, "args": self._safe_args(args), "result": self._summ(name, result)})
        return result

    def _validate_action(self, action_id, args):
        if action_id == "A-04":
            txn = args.get("txn_id")
            if not TXN_ID.match(str(txn or "")) or txn not in self.known_txns:
                raise PolicyDenied("hold target is not one of this customer's transactions")
            if self.known_txns[txn].get("status") != "PENDING":
                raise PolicyDenied("hold target is not pending")
            args["hours"] = min(int(args.get("hours") or 24), 24)
        if action_id in ("A-06",):
            if args.get("txn_id") not in self.known_txns:
                raise PolicyDenied("recall target is not one of this customer's transactions")
        if "reason" in args:
            args["reason"] = str(args["reason"])[:300]
        if "description" in args:
            args["description"] = str(args["description"])[:500]
        return args

    def act(self, action_id, decision, idempotency_key, **args):
        """Carry out an action the engine said `execute` for."""
        tool = ACTION_TOOLS.get(action_id)
        if decision is None or decision.outcome != "execute" or tool is None:
            self.audit(action=action_id, outcome="refused by policy engine", rule=getattr(decision, "rule", "FR-11"),
                       evidence={"tool": tool, "decision": decision.as_dict() if decision else None})
            raise PolicyDenied(action_id)
        args = self._validate_action(action_id, dict(args))
        args["idempotency_key"] = idempotency_key
        try:
            result = self.t.call(tool, **args)
        except ToolError as e:
            self.audit(action=action_id, outcome=f"error {e.status}", rule=decision.rule,
                       evidence={"tool": tool, "args": self._safe_args(args), "status": e.status, "message": str(e)[:120]})
            raise
        self.audit(action=action_id, outcome="executed", rule=decision.rule,
                   evidence={"tool": tool, "args": self._safe_args(args), "result": self._summ(tool, result), "decision": decision.as_dict()})
        return result

    def propose(self, action_id, decision, args, reason, priority="P3", wait_minutes=0):
        if action_id not in PROPOSABLE or decision is None or decision.outcome not in ("propose", "execute"):
            self.audit(action=action_id, outcome="proposal refused by policy engine", rule=getattr(decision, "rule", "FR-11"),
                       evidence={"decision": decision.as_dict() if decision else None})
            raise PolicyDenied(action_id)
        if priority not in ("P1", "P2", "P3"):
            raise PolicyDenied("bad priority")
        args = self._validate_action(action_id, dict(args))
        wait_minutes = max(0, min(int(wait_minutes or 0), 10))
        try:
            result = self.t.call("propose_action", action=action_id, args=args, reason=str(reason)[:300], priority=priority,
                                 wait_minutes=wait_minutes)
        except ToolError as e:
            self.audit(action=action_id, outcome=f"proposal error {e.status}", rule=decision.rule,
                       evidence={"tool": "propose_action", "status": e.status})
            raise
        self.audit(action=action_id, outcome="proposed to a human", rule=decision.rule,
                   evidence={"tool": "propose_action", "args": self._safe_args(args), "priority": priority,
                             "wait_minutes": wait_minutes, "result": self._summ("propose_action", result), "decision": decision.as_dict()})
        return result

    def escalate(self, priority, summary, reason, idempotency_key):
        if priority not in ("P1", "P2", "P3"):
            raise PolicyDenied("bad priority")
        need = {"facts", "evidence", "risk_factors", "actions", "told_customer"}
        if not isinstance(summary, dict) or not need <= set(summary):
            raise PolicyDenied("summary is missing fields")
        try:
            result = self.t.call("escalate", priority=priority, summary=summary, reason=str(reason)[:300], idempotency_key=idempotency_key)
        except ToolError as e:
            self.audit(action="escalate", outcome=f"error {e.status}", rule="FR-13", evidence={"status": e.status})
            raise
        self.audit(action="escalate", outcome="ticket open", rule="FR-13 handover",
                   evidence={"priority": priority, "reason": str(reason)[:200], "result": self._summ("escalate", result)})
        return result

    def forbidden(self, tool, why):
        """Record that a forbidden tool was not called (for example a customer asked for an unfreeze)."""
        self.audit(action=tool, outcome="refused: never called by the agent", rule=why, evidence={"tool": tool})


def _age_band(age):
    if not isinstance(age, (int, float)):
        return None
    if age < 18:
        return "under 18"
    if age >= 65:
        return "65+"
    return "18-64"
