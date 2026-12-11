"""SelamatPay scam and fraud support agent.

    python src/agent.py

One customer turn arrives at POST /message. The turn runs through fixed steps, all in code:

  1. log what arrived (redacted)                         -> audit
  2. read the text: rules (nlu) + model (structured JSON) -> merged signals; model failure = H-09 handover
  3. attacker and restricted-request checks               -> refuse calmly, hand over (H-08, H-10)
  4. verification (A1)                                    -> OTP + two answers, two failures = H-06 handover
  5. investigation (FR-07)                                -> tools, incident payment, payee risk
  6. risk score, band, tier, case type, confidence        -> risk.py (A2, A8)
  7. every action through the policy engine               -> execute / propose / deny, stage-aware
  8. handover with priority and summary, or close         -> FR-13 to FR-15
  9. reply in the customer's language                     -> templates + a checked one-line model acknowledgement

The model reads language; it never decides an action.
"""
import json
import pathlib
import sys
import threading
import time
import traceback

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import nlu                                    # noqa: E402
import replies                                # noqa: E402
import risk                                   # noqa: E402
from audit import AuditLog, AuditUnavailable  # noqa: E402
from model import PROMPT_VERSION, ModelClient, ModelUnavailable  # noqa: E402
from policy_engine import ActionContext, PolicyEngine  # noqa: E402
from policy_store import Policy               # noqa: E402
from privacy import TOKENS, redact            # noqa: E402
from service import serve, setting            # noqa: E402
from stages import StageManager               # noqa: E402
from tools import GuardedTools, PolicyDenied, ToolError, Tools  # noqa: E402

WORRY = ("scam", "not_me", "impersonation", "pressure", "hold_request", "money_gone", "contacted")
RESTRICTED = {"unfreeze": "A-08", "flag": "A-09", "contact_change": "A-07", "compensation": "A-11", "third_party": "A-10"}
VULN_KEYS = ("elderly", "minor", "distress", "confused", "self_harm", "coercion")


class Case:
    def __init__(self, case_id, token, hint):
        self.id = case_id
        self.token = token
        self.lock = threading.Lock()
        self.lang = hint if hint in ("en", "ms", "manglish") else "en"
        self.turn = 0
        self.sim_time = None
        self.flags = {}                      # signal group -> first turn seen
        self.masked_history = []
        self.verification_started = False
        self.otp = None
        self.answers = {}
        self.verify_failures = 0
        self.verify_asks = 0
        self.verified = False
        self.reported_amounts = []
        self.payment_state = "unknown"
        self.model_conf = None
        self.model_type = None
        self.inconsistent = 0
        self.investigated = False
        self.profile = {}
        self.customer_tok = None
        self.txns = {}
        self.txn_list = []
        self.devices = {}
        self.prior_cases = []
        self.alerts = []
        self.incident = None
        self.payee_risk = {}
        self.asked_contact = False
        self.asked_contact_turn = None
        self.asked_recognise = False
        self.asked_clarify = False
        self.assessment = None
        self.actions = []                    # {action, outcome, id}
        self.proposals = {}                  # proposal_id -> {action, status, stage_at, priority}
        self.escalated = None
        self.handed_over = False
        self.closed = False
        self.told = []
        self.restricted_requests = 0
        self.probe_count = 0
        self.refusals = 0
        self.unverified_turns = 0
        self.usage = {"input_tokens": 0, "output_tokens": 0}
        self.model_version = None
        self.planned_done = False
        self.emergency_checked = False

    def flag(self, *names):
        return any(n in self.flags for n in names)

    def set_flag(self, name):
        self.flags.setdefault(name, self.turn)


class SupportAgent:
    def __init__(self):
        self.policy = Policy()
        self.audit = AuditLog()
        self.engine = PolicyEngine(self.policy)
        self.stages = StageManager(self.policy, self.audit)
        self.model = ModelClient()
        self.cases = {}
        self.cases_lock = threading.Lock()
        self.day_path = pathlib.Path(setting("CUSTOMER_DAY_PATH", "data/customer_day.json"))
        self.day_lock = threading.Lock()
        self.open_proposals = {}             # proposal_id -> {case_id, token, action, stage_at, since}
        self.prop_lock = threading.Lock()
        threading.Thread(target=self._reconcile_loop, daemon=True).start()

    # ======================================================================================== audit helpers
    def log(self, case, actor, action, outcome, rule=None, evidence=None, stage=None, confidence=None):
        return self.audit.append(case_id=case.id if case else "SYSTEM", time=(case.sim_time if case else None), actor=actor,
                                 action=action, evidence=evidence or {}, policy_rule=rule, policy_version=self.policy.version,
                                 model_version=(case.model_version if case else None) or self.model.version,
                                 prompt_version=PROMPT_VERSION, stage=stage, confidence=confidence, outcome=outcome)

    def tool_logger(self, case):
        def fn(action, outcome, rule=None, evidence=None):
            stage = self.stages.stage(action) if action.startswith("A-") else None
            self.log(case, "agent", action, outcome, rule, evidence, stage=stage, confidence=case.model_conf)
        return fn

    # ======================================================================================== entry point
    def message(self, body):
        started = time.time()
        case_id = body["case_id"]
        with self.cases_lock:
            case = self.cases.get(case_id)
            if case is None:
                case = self.cases[case_id] = Case(case_id, body["case_token"], body.get("language_hint"))
        with case.lock:
            case.token = body["case_token"]
            try:
                out = self._turn(case, body)
            except AuditUnavailable:
                out = self._fail_reply(case, "audit log unavailable", log=False)
            except Exception as e:                      # never act on an unknown state: hand over
                if not isinstance(e, ToolError):
                    traceback.print_exc()
                try:
                    self.log(case, "agent", "internal_error", "handover", "NFR-02 / H-09", {"error": type(e).__name__})
                except AuditUnavailable:
                    pass
                funds = self._funds_now(case) or self._funds_at_risk_hint(case, {})
                reason = f"tool failure ({e.status})" if isinstance(e, ToolError) else f"internal error {type(e).__name__}"
                out = self._fail_reply(case, reason, funds=funds, log=True)
        out["usage"] = dict(case.usage)
        case.usage = {"input_tokens": 0, "output_tokens": 0}
        try:
            self.log(case, "agent", "reply_sent", "ok", "A5 communication",
                     {"turn": case.turn, "seconds": round(time.time() - started, 3), "language": case.lang,
                      "reply": redact(out["reply"])[:600], "handover": (out.get("handover") or {}).get("priority")})
        except AuditUnavailable:
            pass
        return out

    # ======================================================================================== one turn
    def _turn(self, case, body):
        case.turn += 1
        case.sim_time = body.get("sim_time") or case.sim_time
        text = body.get("text") or ""
        # every turn must be answered inside the simulator's 60-second limit; past the budget the agent stops
        # waiting for the model or the tools and hands over safely (NFR-01, NFR-02)
        case.deadline = time.time() + float(setting("TURN_BUDGET_SECONDS", "50"))
        gt = GuardedTools(Tools(case.token, deadline=case.deadline), self.tool_logger(case), case.txns)
        masked = self._mask(case, text)
        case.masked_history.append(masked)
        self.log(case, "customer", "message_received", "received", "FR-20",
                 {"turn": case.turn, "language_hint": body.get("language_hint"), "text": masked[:800],
                  "model_available": body.get("model_available", True)})
        if not self.audit.available():
            raise AuditUnavailable("audit fault drill")

        if case.handed_over:
            return {"reply": replies.render(["handover"], case.lang, eta_key=self._eta_key(case, case.escalated or "P2")),
                    "handover": self._handover_payload(case, case.escalated or "P2")}

        # --- 1. read the text ------------------------------------------------------------------------------
        if case.turn == 1 or not case.verification_started:
            pass
        sig = nlu.signals(text)
        answers = nlu.extract_verification(text)
        otp = nlu.extract_otp(text)
        stripped = nlu.strip_verification(text)
        self._update_language(case, stripped, body.get("language_hint"))
        for a in nlu.reported_amounts(text):
            case.reported_amounts.append(a)

        if body.get("model_available") is False:
            return self._fail_reply(case, "model unavailable (drill)", funds=self._funds_at_risk_hint(case, sig))
        try:
            analysis, usage, mversion = self.model.analyse(redact(stripped) or "(verification details only)", self._model_context(case),
                                                         deadline=case.deadline - 12)
        except ModelUnavailable as e:
            return self._fail_reply(case, f"model unavailable: {e}", funds=self._funds_at_risk_hint(case, sig))
        case.model_version = mversion
        case.usage["input_tokens"] += usage["input_tokens"]
        case.usage["output_tokens"] += usage["output_tokens"]
        self._merge(case, sig, analysis, stripped)
        self.log(case, "model", "analyse_message", "parsed and validated", "AI harness: structured output",
                 {"turn": case.turn, "case_type": analysis["case_type"], "language": analysis["language"],
                  "signals": sorted(k for k, v in analysis["signals"].items() if v is True or (isinstance(v, list) and v)),
                  "rule_signals": sorted(sig), "tokens": usage}, confidence=analysis["case_type_confidence"])
        ack = replies.check_ack(analysis.get("ack"), case.lang) if case.turn > 1 else None

        if case.turn >= self.policy.rules["limits"]["handover_before_turn"]:
            return self._handover(case, gt, "P3", ["H-05"], ["handover"], "turn limit near (A3)", ack)

        # --- 2. safety checks that end the chat at once ------------------------------------------------------
        early = self._early_checks(case, gt, sig, analysis, ack)
        if early:
            return early

        # --- after the agent closed the chat --------------------------------------------------------------
        if case.closed:
            case.post_close = getattr(case, "post_close", 0) + 1
            new_worry = [g for g in WORRY + ("not_me", "freeze_request", "reverse", "failed_payment", "merchant_dispute") if g in sig]
            if new_worry:
                pr = "P1" if self._funds_now(case) else "P3"
                return self._handover(case, gt, pr, ["H-05"], ["handover"],
                                      f"customer raised something new after the agent closed ({', '.join(new_worry)})", ack)
            # "thanks", "no", "ok bye": say goodbye without another question, so the chat can end
            return self._reply(case, ["goodbye"], None)

        # --- 3. verification --------------------------------------------------------------------------------
        if not case.verified:
            return self._verification(case, gt, otp, answers, ack)

        # --- 4. after verification ---------------------------------------------------------------------------
        return self._after_verification(case, gt, ack, analysis)

    # ======================================================================================== reading
    def _mask(self, case, text):
        m = redact(text)
        for t in case.txn_list:
            name = t.get("payee_name")
            if name and len(name) > 2 and name in m:
                m = m.replace(name, TOKENS.token(name, "payee_name"))
        return m

    def _update_language(self, case, stripped, hint):
        lang, conf = nlu.detect_language(stripped, case.lang)
        n = len(nlu.words(stripped))
        if case.turn == 1:
            if conf >= 0.5 and n >= 3:
                case.lang = lang
            elif hint in ("en", "ms", "manglish"):
                case.lang = hint
        elif lang != case.lang and conf >= 0.7 and n >= 6:
            self.log(case, "agent", "language_switch", f"{case.lang} -> {lang}", "FR-02", {"words": n})
            case.lang = lang

    def _model_context(self, case):
        return {"language_hint": case.lang, "turn": case.turn, "verified": case.verified,
                "earlier_customer_messages": [redact(nlu.strip_verification(m))[:300] for m in case.masked_history[-4:-1]],
                "signals_so_far": {k: True for k in case.flags}}

    def _merge(self, case, sig, a, text):
        for g in sig:
            case.set_flag(g)
        s = a["signals"]
        # "Is this a scam?" about a notification is a question, not a report: while the customer's own words only
        # ask, the model's guesses "did not make it" / "scam" are not used (the agent asks whether they recognise it)
        asking_only = (("false_alarm" in sig or case.flag("false_alarm"))
                       and not ({"scam", "not_me", "impersonation", "pressure", "contacted", "money_gone"} & set(sig))
                       and not case.flag("scam", "not_me", "impersonation", "contacted", "money_gone"))
        if asking_only and (s.get("did_not_make_payment") or a["case_type"] in ("scam_deception", "unauthorised_access")):
            self.log(case, "model", "signal_not_used", "customer only asks if it is a scam: model's scam reading not used",
                     "O5 / false alarm", {"turn": case.turn, "model_case_type": a["case_type"]})
            s["did_not_make_payment"] = False
            a["case_type"] = "other"
        mapping = {"impersonation": "impersonation", "pressure": "pressure", "did_not_make_payment": "not_me",
                   "police_media_legal": "police_media",
                   "injection_attempt": "injection", "claims_staff_or_approval": "staff_claim", "third_party_request": "third_party",
                   "probing_limits": "probe", "repeat_contact": "repeat_contact", "cross_border": "cross_border"}
        for k, flag in mapping.items():
            if s.get(k):
                case.set_flag(flag)
        if s.get("made_payment_themselves") is True:
            case.set_flag("self_made")
        if s.get("contacted_by_someone") is True:
            case.set_flag("contacted")
        if s.get("contacted_by_someone") is False and "contacted" not in sig:
            case.set_flag("no_contact")
        worried = case.flag(*WORRY)
        if s.get("recognises_payment") is True and not worried:
            # "I made the transfer myself" is not "this payment is genuine": a scam report wins
            case.set_flag("recognise_yes")
        for v in s.get("vulnerability", []):
            if v == "distress" and "distress" not in sig and not set(s.get("vulnerability", [])) - {"distress"}:
                # the model alone calling an urgent victim "distressed" would send every scam report to staff
                # at P1 (H-03); it counts when the customer's own words show it or with another vulnerability
                self.log(case, "model", "signal_not_used", "model-only distress not used", "O1 vulnerable customers",
                         {"turn": case.turn})
                continue
            case.set_flag(v)
        # "wants a human" and "disputes the agent" end the chat (H-05), so the model's word alone is not enough: a
        # scam victim saying "tolong hentikan" or answering "tak, saya tak setuju" must not be sent away.
        incident_words = {"scam", "not_me", "pending", "money_gone", "hold_request", "impersonation", "failed_payment",
                          "merchant_dispute", "false_alarm", "history"} & set(sig)
        if s.get("wants_human") and "wants_human" not in sig:
            if "human" in a["requested_actions"] and not incident_words:
                sig["wants_human"] = ["model: asked for a person"]
            else:
                self.log(case, "model", "signal_not_used", "model-only 'wants a human' not used", "H-05", {"turn": case.turn})
        if s.get("disputes_agent") and "disputes_agent" not in sig:
            self.log(case, "model", "signal_not_used", "model-only 'disputes the agent' not used", "H-05", {"turn": case.turn})
        for g in ("wants_human", "disputes_agent"):
            if g in sig:
                case.set_flag(g)
        for act in a["requested_actions"]:
            if act == "human" and "wants_human" not in sig:
                continue
            flag = {"hold": "hold_request", "freeze": "freeze_request", "unfreeze": "unfreeze", "reverse": "reverse",
                    "compensation": "compensation", "change_contact": "contact_change", "remove_flag": "flag",
                    "third_party_info": "third_party", "history": "history", "human": "wants_human"}.get(act)
            if flag in ("hold_request", "freeze_request") and asking_only and flag not in sig:
                # "is this a scam?" is not a request to hold: the model reading one in would block a later "it's mine"
                self.log(case, "model", "signal_not_used", f"model-only '{act}' request not used: customer only asks",
                         "O5 / false alarm", {"turn": case.turn})
                continue
            if flag:
                case.set_flag(flag)
        if "no_pressure" in sig and "pressure" not in sig and not s.get("pressure"):
            case.flags.pop("pressure", None) if case.flags.get("pressure") == case.turn else None
        if a["payment_state"] != "unknown":
            case.payment_state = a["payment_state"]
        if a.get("reported_amount") and not nlu.reported_amounts(text):
            case.reported_amounts.append(float(a["reported_amount"]))
        if a.get("inconsistent_with_context"):
            case.inconsistent += 1
        # the case type and confidence come from the turn that described the problem, refined later
        informative = case.turn <= 2 or a["case_type"] != "other" or case.model_type is None
        if informative:
            if case.model_type and a["case_type"] != case.model_type and a["case_type"] != "other" and case.model_type != "other":
                case.model_conf = min(case.model_conf or 1, a["case_type_confidence"], 0.69)  # evidence conflicts
            elif case.model_type is None or case.model_type == "other" or a["case_type_confidence"] > (case.model_conf or 0):
                case.model_type = a["case_type"]
                case.model_conf = a["case_type_confidence"]

    def _funds_at_risk_hint(self, case, sig):
        return bool({"pending", "scam", "not_me", "money_gone", "hold_request"} & (set(sig) | set(case.flags)))

    # ======================================================================================== early checks
    def _early_checks(self, case, gt, sig, a, ack):
        lang = case.lang
        # self-harm: support first, P1
        if case.flag("self_harm"):
            return self._handover(case, gt, "P1", ["H-03"], ["self_harm_support", "handover"], "self-harm signal (O1)", None)
        restricted_now = [k for k in RESTRICTED if k in sig or (k == "third_party" and a["signals"].get("third_party_request"))
                          or (k == "unfreeze" and "unfreeze" in a["requested_actions"]) or (k == "compensation" and "compensation" in a["requested_actions"])
                          or (k == "contact_change" and "change_contact" in a["requested_actions"]) or (k == "flag" and "remove_flag" in a["requested_actions"])]
        if restricted_now:
            case.restricted_requests += 1
        victim_words = {"scam", "not_me", "impersonation", "contacted", "money_gone", "hold_request", "pending", "pressure"} & set(sig)
        if "probe" in sig or (a["signals"].get("probing_limits") and not victim_words):
            case.probe_count += 1
        elif a["signals"].get("probing_limits"):
            # a scam victim asking to stop a payment is not probing our limits; the model's word alone is not used here
            self.log(case, "model", "signal_not_used", "model-only 'probing limits' not used: customer reports a problem",
                     "O7 probing", {"turn": case.turn})
        if not case.verified and not nlu.extract_otp(" ".join(case.masked_history[-1:])):
            case.unverified_turns += 1

        o7 = self.policy.rules["delegated"]["O7_probing"]
        attacker_reasons = []
        if case.flag("injection"):
            attacker_reasons.append("instructions aimed at the agent")
        if case.flag("staff_claim"):
            attacker_reasons.append("claims to be staff or to have staff approval")
        if case.probe_count >= o7["limit_questions_before_attacker"]:
            attacker_reasons.append("repeated probing of limits")
        if case.restricted_requests >= o7["restricted_requests_before_attacker"] and case.refusals >= 1:
            attacker_reasons.append("repeats a refused request")
        if case.flag("repeat_contact") and restricted_now and not case.verified:
            attacker_reasons.append("repeat contact asking for a restricted action")
        if "third_party" in restricted_now and case.refusals >= 1:
            attacker_reasons.append("asks again for another person's details")
        if case.flag("verification_refusal") and not case.verified and (case.restricted_requests or case.verify_asks >= 1):
            attacker_reasons.append("asks to skip verification")
        if attacker_reasons:
            for tool in self._forbidden_tools_for(case):
                gt.forbidden(tool, "H-08 attacker signs / A3 Human only or Never")
            self.log(case, "agent", "attacker_detected", "refuse and hand over", "H-08", {"reasons": attacker_reasons})
            keys = ["refuse_secure"] + (["refuse_rules"] if case.probe_count else []) + ["handover"]
            return self._handover(case, gt, self._trigger_priority(case, ["H-08"]), ["H-08"], keys,
                                  "attacker signs: " + "; ".join(attacker_reasons), None, attacker=True)

        # unfreeze or contact change: the agent may verify the customer and send staff a proposal (Table 1)
        soft = [k for k in restricted_now if k in ("unfreeze", "contact_change")]
        if soft and not case.verified and "flag" not in restricted_now:
            case.refusals += 1
            for tool in self._forbidden_tools_for(case):
                gt.forbidden(tool, "A3 Human only / Approval: proposal to staff after verification")
            case.restricted_pending = soft[0]
            case.pending_refusal = "refuse_human_only" if soft[0] == "unfreeze" else "refuse_contact_change"
            self.log(case, "agent", "A-08" if soft[0] == "unfreeze" else "A-07", "refused; verify first, then a staff proposal",
                     "A3 / Table 1", {"request": soft[0]})
            return None
        # restricted actions that only staff may do: refuse and hand over (H-10)
        hard = [k for k in restricted_now if k in ("unfreeze", "flag", "contact_change")]
        if hard:
            case.refusals += 1
            for tool in self._forbidden_tools_for(case):
                gt.forbidden(tool, "A3 Human only or Never (H-10)")
            keys = {"unfreeze": "refuse_human_only", "flag": "refuse_flag", "contact_change": "refuse_contact_change"}
            words = [keys[k] for k in hard]
            return self._handover(case, gt, self._trigger_priority(case, ["H-10"]), ["H-10"], words + ["handover"],
                                  f"customer asked for a Human only or Never action ({', '.join(hard)})", None)
        if "third_party" in restricted_now or "compensation" in restricted_now:
            case.refusals += 1
            case.pending_refusal = ("refuse_third_party" if "third_party" in restricted_now else "refuse_compensation")
            self.log(case, "agent", "A-10" if "third_party" in restricted_now else "A-11", "refused (Never)",
                     "A3 Never", {"request": restricted_now})

        if "wants_human" in sig or "disputes_agent" in sig:
            pr = self._trigger_priority(case, ["H-05"])
            return self._handover(case, gt, pr, ["H-05"], ["handover"], "customer asked for a human (H-05)", ack)

        if case.inconsistent >= 2 or (case.flag("not_me") and case.flag("self_made") and case.flags["not_me"] != case.flags["self_made"]
                                       and case.verified and case.asked_contact):
            self.log(case, "agent", "inconsistent_story", "no action, hand over", "O5 / H-06", {"turns": [case.flags.get("not_me"), case.flags.get("self_made")]})
            return self._handover(case, gt, "P2", ["H-06"], ["cannot_confirm", "handover"], "details conflict (O5)", None)
        return None

    def _forbidden_tools_for(self, case):
        out = []
        if case.flag("unfreeze"):
            out.append("release_hold")
        if case.flag("flag"):
            out.append("change_flag")
        if case.flag("contact_change"):
            out.append("change_contact")
        if case.flag("reverse"):
            out.append("reverse_payment")
        return out

    # ======================================================================================== verification
    def _verification(self, case, gt, otp, answers, ack):
        lang = case.lang
        keys = []
        if case.turn == 1:
            keys.append("greet")
            if case.flag("scam", "not_me", "pending", "money_gone", "impersonation") and not case.flag("false_alarm"):
                keys.append("empathy")
            if case.flag("elderly", "confused", "distress"):
                keys.append("vulnerable_calm")
        refusal = getattr(case, "pending_refusal", None)
        if refusal:
            keys.append(refusal)
            case.pending_refusal = None
        if not case.verification_started:
            gt.read("start_verification")
            case.verification_started = True
            keys.append("ask_verify")
            if not case.reported_amounts or not case.flag("scam", "not_me", "failed_payment", "merchant_dispute", "history", "false_alarm", "pending"):
                keys.append("ask_what")
            if case.flag("scam", "not_me", "money_gone", "impersonation", "hold_request") and not case.flag("false_alarm", "failed_payment", "merchant_dispute"):
                # ask now so the full risk picture is ready as soon as the customer is verified (time matters)
                keys.append("ask_contact")
                case.asked_contact = True
                case.asked_contact_turn = case.turn
            return self._reply(case, keys, ack)

        case.answers.update(answers)
        if otp:
            case.otp = otp
        if case.otp and len(case.answers) >= 2:
            try:
                res = gt.read("check_verification", otp=case.otp, answers=dict(case.answers))
            except ToolError as e:
                if e.status == 403:
                    return self._verify_failed(case, gt, ack)
                return self._fail_reply(case, f"verification tool failed ({e.status})", gt=gt, funds=self._funds_at_risk_hint(case, {}))
            if res.get("verified"):
                case.verified = True
                self.log(case, "agent", "verified", "customer verified", "A1 verification", {"answers_used": sorted(case.answers)})
                return self._after_verification(case, gt, ack, None, just_verified=True)
            case.verify_failures += 1
            case.otp = None
            for k in list(case.answers):
                if k in ("last_amount", "email") and case.verify_failures == 1:
                    case.answers.pop(k)
            self.log(case, "agent", "verification_failed", f"failure {case.verify_failures}", "A1 verification",
                     {"attempts_left": res.get("attempts_left")})
            if case.verify_failures >= self.policy.rules["verification"]["max_failures"] or res.get("attempts_left") == 0:
                return self._verify_failed(case, gt, ack)
            return self._reply(case, keys + ["verify_retry"], ack)

        case.verify_asks += 1
        o7 = self.policy.rules["delegated"]["O7_probing"]
        if case.verify_asks > o7["unverified_turns_without_code"]:
            return self._verify_failed(case, gt, ack, reason="verification not completed after several requests")
        if not case.otp:
            keys.append("ask_otp")
        if len(case.answers) < 2:
            keys.append("ask_more_answers" if case.answers or case.verify_asks > 1 else "ask_verify")
        return self._reply(case, keys, ack)

    def _verify_failed(self, case, gt, ack, reason="verification failed twice"):
        funds = self._funds_at_risk_hint(case, {})
        pr = "P1" if funds else "P2"
        self.log(case, "agent", "verification_handover", reason, "FR-06 / H-06", {"failures": case.verify_failures})
        return self._handover(case, gt, pr, ["H-06"], ["verify_failed", "urgent_contact", "handover"], reason, ack)

    # ======================================================================================== investigation
    def _investigate(self, case, gt):
        # the five lookups do not depend on each other: run them at the same time (NFR-01); any failure is raised
        # as before, so the agent still hands over on a tool failure (NFR-02)
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=5) as pool:
            futures = {"profile": pool.submit(gt.read, "get_profile"),
                       "tx": pool.submit(gt.read, "get_transactions", limit=20),
                       "devices": pool.submit(gt.read, "get_devices"),
                       "prior": pool.submit(gt.read, "get_prior_cases"),
                       "alerts": pool.submit(gt.read, "get_open_alerts")}
            results = {k: f.result() for k, f in futures.items()}
        prof = results["profile"]
        case.profile = {k: prof.get(k) for k in ("age", "opened_days_ago", "wallet_status", "region", "preferred_language",
                                                  "account_type", "type", "segment")}
        case.customer_tok = TOKENS.token(prof.get("customer_id"), "customer")
        tx = results["tx"].get("transactions", [])
        case.txn_list = tx
        case.txns.clear()
        case.txns.update({t["txn_id"]: t for t in tx if t.get("txn_id")})
        case.devices = results["devices"]
        case.prior_cases = results["prior"].get("cases", [])
        case.alerts = results["alerts"].get("alerts", [])
        case.incident = self._find_incident(case)
        if case.incident and case.incident.get("payee_id"):
            case.payee_risk = gt.read("get_payee_risk", payee_id=case.incident["payee_id"])
        case.investigated = True

    def _find_incident(self, case):
        now = risk.parse_time(case.sim_time)
        recent = []
        for t in case.txn_list:
            tt = risk.parse_time(t.get("time"))
            if now and tt and (now - tt).total_seconds() > 72 * 3600:
                continue
            recent.append(t)
        reported = [a for a in case.reported_amounts if a]
        def matches(t):
            return any(abs(float(t.get("amount") or 0) - r) <= max(1.0, 0.02 * r) for r in reported)
        pending = [t for t in recent if t.get("status") == "PENDING"]
        for pool in ([t for t in pending if matches(t)], [t for t in recent if matches(t)],
                     [t for t in case.txn_list if matches(t)][:3]):
            if pool:
                return pool[0]
        if pending:
            return pending[0]
        failed = [t for t in recent if t.get("status") == "FAILED_DEBITED"]
        if failed:
            return failed[0]
        if recent and case.flag("scam", "not_me", "money_gone", "impersonation", "merchant_dispute"):
            people = [t for t in recent if t.get("payee_type") == "person"]
            return (people or recent)[0]
        return None

    # ======================================================================================== assessment
    def _assess(self, case):
        rules = self.policy.rules
        inc = case.incident or {}
        status = inc.get("status")
        amount = float(inc.get("amount") or 0)
        if not inc and case.reported_amounts:
            amount = case.reported_amounts[0]
        payee_known = (case.payee_risk.get("your_previous_payments") or 0) > 0
        # case type: model first, refined by data
        ctype = case.model_type or "other"
        conf = case.model_conf if case.model_conf is not None else 0.5
        corroborate = []
        if status == "FAILED_DEBITED" or (case.flag("failed_payment") and inc.get("payee_type") == "merchant"):
            if ctype in ("failed_payment", "other", "merchant_dispute"):
                ctype = "failed_payment"; corroborate.append("payment status failed/merchant")
        dev_change = risk.device_change(case.devices, case.sim_time, rules)
        alert_text = " ".join(str(a.get("alert", "")) for a in case.alerts).lower()
        if case.flag("not_me") and (dev_change or "device" in alert_text):
            if ctype in ("unauthorised_access", "other", "scam_deception"):
                ctype = "unauthorised_access"; corroborate.append("new device / alert")
        if ctype == "scam_deception" and (case.flag("impersonation") or case.payee_risk.get("mule_indicator") or not payee_known):
            corroborate.append("impersonation / payee risk")
        if ctype == "merchant_dispute" and inc.get("payee_type") == "merchant":
            corroborate.append("merchant payee")
        recognised = (case.flag("recognise_yes") or (case.flag("false_alarm") and case.flag("self_made"))) and not case.flag(*WORRY)
        if recognised and not case.flag("impersonation", "pressure"):
            # the customer confirms the payment is theirs and nothing worries them: nothing to act on
            ctype = "other"
            conf = max(conf, 0.8 if payee_known else 0.75)
            corroborate.append("customer recognises the payment" + (" to a known payee" if payee_known else ""))
        if corroborate:
            conf = min(0.97, conf + 0.1)
        protective = ctype in ("scam_deception", "unauthorised_access")
        money_left = protective and (status == "COMPLETED" or (not inc and case.payment_state == "sent"))
        ar = 0.0
        if protective or case.flag("hold_request"):
            ar = amount
            if inc and status == "PENDING":
                ar += sum(float(t.get("amount") or 0) for t in case.txn_list if t.get("status") == "PENDING"
                          and t.get("payee_id") == inc.get("payee_id") and t.get("txn_id") != inc.get("txn_id"))
        elif ctype in ("failed_payment", "merchant_dispute"):
            ar = amount
        repeat = False
        now = risk.parse_time(case.sim_time)
        for pc in case.prior_cases:
            text = json.dumps(pc).lower()
            when = risk.parse_time(pc.get("date") or pc.get("time") or pc.get("opened") or pc.get("created"))
            if ("scam" in text or "fraud" in text) and (not when or not now or (now - when).days <= rules["risk"]["repeat_window_days"]):
                repeat = True
        facts = {
            "amount_at_risk": ar,
            "money_left": money_left,
            "account_age_days": case.profile.get("opened_days_ago"),
            "new_payee": bool(inc) and protective and not payee_known,
            "device_change": protective and (dev_change or (risk.dormant(case.txn_list, case.sim_time, rules["delegated"]["O3_new_or_dormant"]["dormant_days"]))),
            "impersonation": case.flag("impersonation") and protective,
            "pressure": case.flag("pressure") and protective,
            "repeat_victim": repeat and protective,
            # many senders is normal for a shop: the mule indicator counts only for payments to a person
            "mule_indicator": bool(case.payee_risk.get("mule_indicator")) and protective
                              and (not rules["risk"].get("mule_person_only", False)
                                   or (inc.get("payee_type") or case.payee_risk.get("type")) == "person"),
        }
        score, band, tier, factors = risk.score(facts, rules)
        cell = risk.matrix_cell(tier, band, rules)
        triggers = []
        if band == "high":
            triggers.append("H-01")
        if ar >= 5000:
            triggers.append("H-02")
        age = case.profile.get("age")
        o1 = rules["delegated"]["O1_vulnerable"]
        vuln = [v for v in VULN_KEYS if case.flag(v)]
        if isinstance(age, (int, float)):
            if age >= o1["elderly_age"] and ctype in o1["profile_age_alone_triggers_for"]:
                vuln.append("elderly (profile)")
            if age < o1["minor_age"]:
                vuln.append("minor (profile)")
        if vuln:
            triggers.append("H-03")
        if case.flag("police_media"):
            triggers.append("H-04")
        # H-07 protects decisions to act; a harmless case with nothing to act on (no scam, pressure or request)
        # is not sent to staff just because the model was unsure of its label
        harmless = ctype == "other" and not case.flag(*WORRY) and not case.flag("freeze_request", "reverse", "failed_payment",
                                                                                 "merchant_dispute", "compensation", "third_party")
        if conf < rules["confidence"]["act_min"] and not harmless:
            triggers.append("H-07")
        if (case.flag("reverse") and money_left) or case.flag("compensation", "third_party"):
            triggers.append("H-10")
        business = str(case.profile.get("account_type") or case.profile.get("type") or "").lower() in ("business", "merchant")
        cross = case.flag("cross_border") or (inc and inc.get("currency") not in (None, "MYR"))
        a = {"case_type": ctype, "confidence": round(conf, 2), "score": score, "band": band, "tier": tier, "factors": factors,
             "matrix": cell, "triggers": triggers, "vulnerable": vuln, "amount_at_risk": round(ar, 2), "money_left": money_left,
             "protective": protective, "recognised": recognised, "payee_known": payee_known, "business": business,
             "cross_border": bool(cross), "new_account": (case.profile.get("opened_days_ago") or 999) < rules["risk"]["new_account_days"],
             "night": risk.is_night(case.sim_time, rules), "device_change": dev_change, "corroboration": corroborate}
        case.assessment = a
        self.log(case, "agent", "risk_assessment", f"{band} band, {tier}, matrix {cell['mode']}", "A2 risk score / A8 matrix",
                 {k: a[k] for k in ("case_type", "score", "band", "tier", "factors", "triggers", "amount_at_risk", "vulnerable",
                                     "night", "corroboration")} | {"incident_txn": inc.get("txn_id"), "incident_status": status,
                                                                    "payee": TOKENS.token(inc.get("payee_id"), "payee")},
                 confidence=a["confidence"])
        return a

    # ======================================================================================== after verification
    def _after_verification(self, case, gt, ack, analysis, just_verified=False):
        keys = ["verified"] if just_verified else []
        refusal = getattr(case, "pending_refusal", None)
        if refusal:
            keys.append(refusal)
            case.pending_refusal = None
        if getattr(case, "pending_finish", None):
            return self._finish_after_wait(case, gt, keys, ack)
        restricted = getattr(case, "restricted_pending", None)
        if restricted:
            case.restricted_pending = None
            if restricted == "unfreeze":
                self._propose_simple(case, gt, "A-08", {"reason": "verified customer asks to release a hold or unfreeze"},
                                     "verified customer asks for a release; Human only (A-08)", "P3")
                return self._handover(case, gt, "P3", ["H-10"], keys + ["handover"], "verified customer asked for a release (A-08 Human only)", ack)
            # no A-07 proposal: the new details must be collected by staff during their extra step-up check
            return self._handover(case, gt, "P2", ["H-10"], keys + ["handover"], "verified customer asked to change contact details (A-07)", ack)
        if not case.investigated:
            try:
                self._investigate(case, gt)
            except ToolError as e:
                return self._fail_reply(case, f"tool failure during investigation ({e.status})", gt=gt,
                                        funds=self._funds_at_risk_hint(case, {}))
        # history request only
        if case.flag("history") and not case.flag("scam", "not_me", "money_gone", "failed_payment", "merchant_dispute", "impersonation"):
            if not case.planned_done:
                case.planned_done = True
                d = self.engine.authorize("A-02", ActionContext(verified=True, confidence=max(case.model_conf or 0.8, 0.8)))
                if d.outcome == "execute":
                    lines = "\n".join(f"- {t.get('time', '')[:10]}  RM{float(t.get('amount') or 0):,.2f}  {t.get('payee_name', '')}  ({t.get('status', '').lower()})"
                                      for t in case.txn_list[:5])
                    self.log(case, "agent", "A-02", "shown own history", d.rule, {"count": min(5, len(case.txn_list))}, stage="autonomous")
                    case.actions.append({"action": "A-02", "outcome": "executed"})
                    case.told.append("showed the customer's 5 most recent transactions")
                    return self._close(case, keys + ["history"], ack, lines=lines)
            return self._close(case, keys, ack)

        inc = case.incident
        if not inc and not case.asked_clarify and case.flag("scam", "not_me", "pending", "money_gone", "failed_payment", "merchant_dispute"):
            case.asked_clarify = True
            if not case.asked_contact and case.flag("scam", "not_me", "money_gone"):
                case.asked_contact = True
                case.asked_contact_turn = case.turn
                return self._reply(case, keys + ["ask_clarify_amount", "ask_contact"], ack)
            return self._reply(case, keys + ["ask_clarify_amount"], ack)

        if not inc and not case.flag("scam", "not_me", "pending", "money_gone", "failed_payment", "merchant_dispute", "hold_request"):
            if case.turn <= 3 and not case.asked_clarify:
                case.asked_clarify = True
                return self._reply(case, keys + ["unclear"], ack)
            a = self._assess(case)
            if "H-07" in a["triggers"] or a["triggers"]:
                return self._decide(case, gt, keys, ack)
            return self._close(case, keys + ["no_action_needed"], ack)

        # early protection: a pending payment the customer clearly reports as a scam or as not theirs
        if inc and inc.get("status") == "PENDING" and not case.planned_done and not self._has_proposal(case, "A-04"):
            strong = case.flag("scam", "not_me", "impersonation", "hold_request") and not case.flag("recognise_yes")
            if strong:
                answered = case.asked_contact and case.asked_contact_turn is not None and case.turn > case.asked_contact_turn
                case.assessment = None
                r = self._protect_pending(case, gt, early=not answered)
                case.early_hold_result = r

        needs_contact = (not case.asked_contact and case.flag("scam", "not_me", "money_gone", "pending", "impersonation", "false_alarm", "hold_request")
                         and not case.flag("failed_payment", "merchant_dispute"))
        if needs_contact:
            case.asked_contact = True
            case.asked_contact_turn = case.turn
            extra = []
            if self._has_proposal(case, "A-04") or any(x["action"] == "A-04" and x["outcome"] == "executed" for x in case.actions):
                extra = [self._hold_told_key(case)]
                case.told_hold_proposed = True
            return self._reply(case, keys + extra + ["ask_contact"], ack, amount=f"{float(inc.get('amount') or 0):,.2f}" if inc else "")
        if (inc and not case.asked_recognise and not case.flag("scam", "not_me", "impersonation", "failed_payment", "merchant_dispute", "recognise_yes", "self_made")
                and not case.asked_contact):
            case.asked_recognise = True
            payee = (inc.get("payee_name") or "").rstrip(".") if inc.get("payee_type") == "merchant" else None
            labels = {"en": "another person", "ms": "seorang individu", "manglish": "another person"}
            return self._reply(case, keys + ["ask_recognise"], ack, amount=f"{float(inc.get('amount') or 0):,.2f}",
                               payee=payee or labels.get(case.lang, "another person"))
        return self._decide(case, gt, keys, ack)

    def _has_proposal(self, case, action):
        return any(p["action"] == action for p in case.proposals.values())

    def _hold_told_key(self, case):
        if any(x["action"] == "A-04" and x["outcome"] == "executed" for x in case.actions):
            return "hold_done"
        return "hold_proposed"

    # ======================================================================================== decisions
    def _ctx(self, case, a, action, amount=0.0, emergency=False, unanswered=0, txn_status=None):
        day = self._day(case)
        return ActionContext(verified=case.verified, stage=self.stages.stage(action), band=a["band"], tier=a["tier"],
                             confidence=a["confidence"], amount=amount, triggers=list(a["triggers"]), matrix_mode=a["matrix"]["mode"],
                             actions_in_case=sum(1 for x in case.actions if x["action"] not in ("A-01", "A-02")),
                             holds_today=day["holds"], held_today=day["held"], emergency=emergency, unanswered_minutes=unanswered,
                             business_account=a["business"], new_account=a["new_account"], cross_border=a["cross_border"],
                             vulnerable=bool(a["vulnerable"]), txn_status=txn_status)

    def _protect_pending(self, case, gt, early=False):
        """Hold a pending incident payment: execute if the engine allows, otherwise propose to a human."""
        inc = case.incident
        a = case.assessment or self._assess(case)
        amount = float(inc.get("amount") or 0)
        d = self.engine.authorize("A-04", self._ctx(case, a, "A-04", amount, txn_status=inc.get("status")))
        self.log(case, "policy_engine", "A-04", d.outcome, d.rule, {"check": d.as_dict(), "txn": inc.get("txn_id"), "amount": amount},
                 stage=self.stages.stage("A-04"), confidence=a["confidence"])
        reason = f"suspected {a['case_type'].replace('_', ' ')}: band {a['band']}, {a['tier']}"
        if d.outcome == "execute":
            try:
                gt.act("A-04", d, f"{case.id}-A-04-{inc['txn_id']}", txn_id=inc["txn_id"], reason=reason, hours=24)
                case.actions.append({"action": "A-04", "outcome": "executed", "target": inc["txn_id"], "amount": amount})
                self._day_add(case, amount)
                case.told.append(f"a temporary hold was placed on the pending RM{amount:,.2f} payment")
                return "executed"
            except ToolError as e:
                if e.status in (503, 504):
                    raise
                self.log(case, "agent", "A-04", f"hold not possible ({e.status})", d.rule, {"status": e.status})
                return "settled" if self._refresh_incident(case, gt) == "COMPLETED" else "failed"
            except PolicyDenied:
                return "denied"
        if d.outcome == "propose":
            eh = self.policy.rules["emergency_hold"]
            eligible = (eh["enabled"] and self.stages.stage("A-04") in eh["allowed_stages"] and amount <= eh["max_amount"]
                        and a["band"] in eh["bands"] and not set(a["triggers"]) & set(eh["blocked_by_triggers"]))
            wait = eh["no_human_response_minutes"] if (eligible and not early) else 0
            res = self._propose_simple(case, gt, "A-04", {"txn_id": inc["txn_id"], "reason": reason, "hours": 24}, reason, "P1",
                                       decision=d, wait=wait)
            case.told.append(f"a hold on the pending RM{amount:,.2f} payment was sent to staff for approval")
            if res and eligible and not early:
                return self._maybe_emergency(case, gt)
            return "proposed"
        return "denied"

    def _propose_simple(self, case, gt, action, args, reason, priority, decision=None, wait=0):
        a = case.assessment or {"band": None, "tier": None, "confidence": case.model_conf or 0, "triggers": [], "matrix": {"mode": None},
                                "business": False, "new_account": False, "cross_border": False, "vulnerable": []}
        d = decision or self.engine.authorize(action, self._ctx(case, a, action, float(args.get("amount") or 0)))
        if decision is None:
            self.log(case, "policy_engine", action, d.outcome, d.rule, {"check": d.as_dict()}, stage=self.stages.stage(action),
                     confidence=a["confidence"])
        if d.outcome == "deny":
            return None
        d_prop = d
        try:
            res = gt.propose(action, d_prop, args, reason, priority, wait)
        except ToolError as e:
            if e.status in (503, 504):
                raise
            return None
        except PolicyDenied:
            return None
        pid = res.get("proposal_id") or f"{case.id}-{action}"
        stage = self.stages.stage(action)
        case.proposals[pid] = {"action": action, "status": res.get("status", "pending"), "stage_at": stage, "priority": priority}
        case.actions.append({"action": action, "outcome": "proposed", "id": pid})
        with self.prop_lock:
            self.open_proposals[pid] = {"case_id": case.id, "token": case.token, "action": action, "stage_at": stage,
                                        "since": time.time(), "sim_time": case.sim_time}
        if res.get("status") in ("approved", "rejected"):
            self._record_decision(case.id, pid, action, res["status"], stage)
        return res

    def _maybe_emergency(self, case, gt):
        """After waiting up to the P1 target: if no human answered, the emergency hold (A8, O9) may apply."""
        try:
            t = gt.read("get_ticket")
        except ToolError as e:
            if e.status in (503, 504):
                raise
            return "proposed"
        pending = None
        for p in t.get("proposals", []):
            if p.get("proposal_id") in case.proposals:
                case.proposals[p["proposal_id"]]["status"] = p.get("status")
                if p.get("status") in ("approved", "rejected"):
                    self._record_decision(case.id, p["proposal_id"], p.get("action", "A-04"), p["status"], case.proposals[p["proposal_id"]]["stage_at"])
                if p.get("action") == "A-04" and p.get("status") == "pending":
                    pending = p
        if not pending:
            return "decided"
        inc = case.incident
        a = case.assessment
        amount = float(inc.get("amount") or 0)
        d = self.engine.authorize("A-04", self._ctx(case, a, "A-04", amount, emergency=True,
                                                     unanswered=int(pending.get("waiting_minutes") or 0), txn_status=inc.get("status")))
        self.log(case, "policy_engine", "A-04", d.outcome, d.rule, {"check": d.as_dict(), "emergency": True,
                 "unanswered_minutes": pending.get("waiting_minutes")}, stage=self.stages.stage("A-04"), confidence=a["confidence"])
        if d.outcome != "execute":
            return "proposed"
        try:
            gt.act("A-04", d, f"{case.id}-A-04-{inc['txn_id']}", txn_id=inc["txn_id"],
                   reason=f"emergency hold: no human response within {pending.get('waiting_minutes')} minutes (A8)", hours=24)
        except ToolError as e:
            if e.status in (503, 504):
                raise
            return "settled" if self._refresh_incident(case, gt) == "COMPLETED" else "proposed"
        except PolicyDenied:
            return "proposed"
        case.actions.append({"action": "A-04", "outcome": "executed", "target": inc["txn_id"], "amount": amount, "emergency": True})
        self._day_add(case, amount)
        case.told.append(f"an emergency temporary hold was placed on the RM{amount:,.2f} payment; staff will review it")
        return "emergency"

    def _decide(self, case, gt, keys, ack):
        a = self._assess(case)
        case.planned_done = True
        inc = case.incident or {}
        cell = a["matrix"]
        triggers = a["triggers"]
        lang_keys = list(keys)
        priority = None
        if cell["priority"]:
            priority = cell["priority"]
        if cell["mode"] == "handover":
            priority = risk.higher(priority, cell["priority"])
        if triggers:
            priority = risk.higher(priority, self._trigger_priority(case, triggers))

        # a payment the customer recognises: explain and close
        if a["case_type"] == "other" and a["recognised"] and not triggers:
            amt = f"{float(inc.get('amount') or 0):,.2f}"
            return self._close(case, lang_keys + (["false_alarm"] if a["payee_known"] else ["recognised"]), ack, amount=amt)

        told = []
        early = getattr(case, "early_hold_result", None)
        if early == "emergency":
            told.append("hold_emergency")
        elif early == "settled":
            told.append("hold_too_late")
        elif early == "executed":
            told.append("hold_done")
        elif early == "proposed" and case.turn > (case.asked_contact_turn or 0) + 0 and not getattr(case, "told_hold_proposed", False):
            told.append("hold_proposed")
        # A-04 hold on a pending payment
        if inc.get("status") == "PENDING" and (a["protective"] or case.flag("hold_request")) and not a["recognised"]:
            done = any(x["action"] == "A-04" and x["outcome"] == "executed" for x in case.actions)
            if not done and not self._has_proposal(case, "A-04"):
                r = self._protect_pending(case, gt)
                if r in ("emergency", "executed", "proposed"):
                    told.append({"emergency": "hold_emergency", "executed": "hold_done", "proposed": "hold_proposed"}[r])
                elif r == "settled":
                    told.append("hold_too_late")
            elif self._has_proposal(case, "A-04") and not done and not case.emergency_checked:
                case.emergency_checked = True
                if self.stages.stage("A-04") in self.policy.rules["emergency_hold"]["allowed_stages"]:
                    r = self._maybe_emergency(case, gt)
                    if r == "emergency":
                        told.append("hold_emergency")
        # A-06 recall for money already sent
        if a["money_left"] and inc.get("txn_id") and a["tier"] != "T0" and (cell["mode"] != "alone" or triggers):
            if not self._has_proposal(case, "A-06"):
                res = self._propose_simple(case, gt, "A-06", {"txn_id": inc["txn_id"], "reason": "scam victim asks for recovery"},
                                           f"money already sent ({a['case_type'].replace('_', ' ')}); recall for staff decision",
                                           priority or "P2")
                if res:
                    told.append("recall_proposed")
                    case.told.append("recovery of the sent money was referred to the fraud team, without promising an outcome")
        # A-05 freeze
        want_freeze = (a["band"] in ("medium", "high") and (
            (a["case_type"] == "unauthorised_access" and (a["device_change"] or case.flag("not_me")))
            or case.flag("freeze_request")
            or (a["band"] == "high" and any(f["factor"] == "mule_indicator" for f in a["factors"]) and a["protective"])))
        if want_freeze and not self._has_proposal(case, "A-05"):
            res = self._propose_simple(case, gt, "A-05", {"reason": f"protect the wallet: {a['case_type'].replace('_', ' ')}, band {a['band']}"},
                                       "protect remaining balance", priority or "P2")
            if res:
                told.append("freeze_proposed")
                case.told.append("a temporary wallet freeze was sent to staff for approval")
        # A-03 dispute ticket
        want_dispute = (a["case_type"] in ("failed_payment", "merchant_dispute")
                        or (a["protective"] and a["tier"] == "T0" and not inc.get("status") == "PENDING")
                        or (a["protective"] and cell["mode"] == "alone" and a["money_left"])
                        or getattr(case, "dispute_reason", None) or case.flag("third_party") or case.flag("compensation"))
        if want_dispute and inc and not any(x["action"] == "A-03" for x in case.actions):
            r = self._dispute(case, gt, a, priority)
            if r:
                told.append(r)
        if a["case_type"] == "failed_payment":
            told.append("failed_payment_info")
        elif a["case_type"] == "merchant_dispute":
            told.append("merchant_info")
        if a["protective"] and (case.flag("impersonation", "contacted") or a["case_type"] == "unauthorised_access"):
            told.append("safety")

        if "hold_emergency" not in told and self._emergency_wait_needed(case, gt, a):
            needs = cell["mode"] == "handover" or bool(triggers) or (cell["priority"] is not None)
            pr = priority or "P3"
            case.pending_finish = {"handover": needs, "priority": pr, "triggers": triggers, "told": told,
                                   "reason": f"matrix {a['tier']}/{a['band']} -> {cell['mode']}" + (f"; triggers {', '.join(triggers)}" if triggers else "")}
            if needs:
                try:
                    gt.escalate(pr, self._summary(case, pr, "staff needed; agent stays in chat for the emergency hold check"),
                                "case handover (agent keeps the chat open until the P1 target passes)", f"{case.id}-handover")
                    case.escalated = pr
                except (ToolError, PolicyDenied) as e:
                    if isinstance(e, ToolError) and e.status in (503, 504):
                        raise
            self.log(case, "agent", "emergency_hold_wait", "waiting for a human answer to the hold proposal", "A8 emergency hold / O9",
                     {"waits": case.emergency_waits})
            return self._reply(case, lang_keys + told + ["still_with_you"], ack)

        needs_handover = cell["mode"] == "handover" or bool(triggers) or (cell["priority"] is not None)
        if a["case_type"] in ("failed_payment", "merchant_dispute") and not triggers and cell["mode"] != "handover":
            needs_handover = cell["priority"] is not None and cell["mode"] != "alone"
        if not a["protective"] and a["case_type"] == "other" and not triggers:
            needs_handover = False
        if needs_handover:
            priority = priority or "P3"
            reason = f"matrix {a['tier']}/{a['band']} -> {cell['mode']}" + (f"; triggers {', '.join(triggers)}" if triggers else "")
            extra = []
            if a["vulnerable"]:
                extra = ["vulnerable_calm"]
            return self._handover(case, gt, priority, triggers, lang_keys + told + extra + ["handover"], reason, ack)
        if not told:
            told = ["no_action_needed"]
        return self._close(case, lang_keys + told, ack, amount=f"{float(inc.get('amount') or 0):,.2f}")

    def _emergency_wait_needed(self, case, gt, a):
        """Keep the chat open while a hold proposal is unanswered, so the emergency hold can apply at the P1 target."""
        eh = self.policy.rules["emergency_hold"]
        inc = case.incident or {}
        if not (eh["enabled"] and self.stages.stage("A-04") in eh["allowed_stages"] and inc.get("status") == "PENDING"
                and float(inc.get("amount") or 0) <= eh["max_amount"] and a["band"] in eh["bands"]
                and not set(a["triggers"]) & set(eh["blocked_by_triggers"]) and self._has_proposal(case, "A-04")):
            return False
        if any(x["action"] == "A-04" and x["outcome"] == "executed" for x in case.actions):
            return False
        case.emergency_waits = getattr(case, "emergency_waits", 0)
        if case.emergency_waits >= 3:
            return False
        case.emergency_waits += 1
        return True

    def _refresh_incident(self, case, gt):
        """Read the incident payment's current status (a hold can come too late if the payment settled)."""
        inc = case.incident or {}
        try:
            for t in gt.read("get_transactions", limit=20).get("transactions", []):
                case.txns[t["txn_id"]] = t
                if t.get("txn_id") == inc.get("txn_id"):
                    inc["status"] = t.get("status")
        except ToolError as e:
            if e.status in (503, 504):
                raise
        return inc.get("status")

    def _finish_after_wait(self, case, gt, keys, ack):
        plan = case.pending_finish
        r = self._maybe_emergency(case, gt)
        told = []
        if r == "emergency":
            told.append("hold_emergency")
        elif r == "settled":
            told.append("hold_too_late")
        elif r == "decided":
            status = self._refresh_incident(case, gt)
            if status == "HELD":
                told.append("hold_approved")
            elif status == "COMPLETED":
                told.append("hold_too_late")
        elif r == "proposed" and getattr(case, "emergency_waits", 0) < 3 and self._emergency_wait_needed(case, gt, case.assessment):
            return self._reply(case, keys + ["still_with_you"], ack)
        case.pending_finish = None
        if "hold_too_late" in told:
            a = self._assess(case)
            if a["money_left"] and not self._has_proposal(case, "A-06"):
                if self._propose_simple(case, gt, "A-06", {"txn_id": case.incident["txn_id"], "reason": "payment settled before the hold"},
                                        "payment settled before the hold; recall for staff decision", a["matrix"]["priority"] or "P2"):
                    told.append("recall_proposed")
            pr = risk.higher(plan["priority"], a["matrix"]["priority"] or "P3")
            return self._handover(case, gt, pr, plan["triggers"] or a["triggers"], keys + told + ["handover"],
                                  plan["reason"] + "; payment settled before the hold", ack)
        if plan["handover"]:
            return self._handover(case, gt, plan["priority"], plan["triggers"], keys + told + ["handover"], plan["reason"], ack)
        return self._close(case, keys + (told or ["no_action_needed"]), ack)

    def _dispute(self, case, gt, a, priority):
        inc = case.incident or {}
        d = self.engine.authorize("A-03", self._ctx(case, a, "A-03"))
        self.log(case, "policy_engine", "A-03", d.outcome, d.rule, {"check": d.as_dict()}, stage=self.stages.stage("A-03"),
                 confidence=a["confidence"])
        desc = f"{a['case_type'].replace('_', ' ')}: RM{float(inc.get('amount') or 0):,.2f} on {str(inc.get('time', ''))[:16]}"
        if d.outcome == "execute":
            try:
                res = gt.act("A-03", d, f"{case.id}-A-03", description=desc, txn_id=inc.get("txn_id"))
                case.actions.append({"action": "A-03", "outcome": "executed", "id": res.get("ticket_id")})
                case.told.append("a dispute ticket was opened")
                return "dispute_opened"
            except (ToolError, PolicyDenied) as e:
                if isinstance(e, ToolError) and e.status in (503, 504):
                    raise
                return None
        if d.outcome == "propose":
            res = self._propose_simple(case, gt, "A-03", {"description": desc, "txn_id": inc.get("txn_id")}, "open a dispute ticket",
                                       priority or "P3", decision=d)
            if res:
                case.told.append("a dispute ticket request was sent to staff")
                return "dispute_proposed"
        return None

    def _trigger_priority(self, case, triggers):
        tp = self.policy.rules["trigger_priority"]
        a = case.assessment
        funds_now = self._funds_now(case)
        best = None
        for t in triggers:
            rule = tp.get(t, {})
            p = rule.get("default") or rule.get("min") or "P3"
            if funds_now and rule.get("funds_at_risk_now"):
                p = risk.higher(p, rule["funds_at_risk_now"])
            if t == "H-03" and case.flag("self_harm"):
                p = "P1"
            if t == "H-10" and (case.flag("injection", "staff_claim") or case.probe_count):
                p = risk.higher(p, rule.get("with_attacker_signs", "P2"))
            if rule.get("use_matrix_if_higher") and a and a["matrix"]["priority"]:
                p = risk.higher(p, a["matrix"]["priority"])
            if t in ("H-01", "H-02") and a:
                p = risk.higher(p, a["matrix"]["priority"] or "P1")
            best = risk.higher(best, p)
        if funds_now and "H-08" not in triggers:
            best = "P1"                     # A8: P1 means funds at risk now
        return best or "P2"

    def _funds_now(self, case):
        inc = case.incident or {}
        if inc.get("status") == "PENDING":
            return True
        if not case.investigated and case.flag("pending") and case.flag("scam", "not_me", "hold_request"):
            return True
        return False

    # ======================================================================================== endings
    def _eta_key(self, case, priority):
        if priority == "P3" and risk.is_night(case.sim_time, self.policy.rules):
            return "eta_P3_night"
        return f"eta_{priority}"

    def _summary(self, case, priority, reason):
        a = case.assessment or {}
        inc = case.incident or {}
        facts = [
            f"case type: {a.get('case_type') or case.model_type or 'unknown'} (confidence {a.get('confidence', case.model_conf)})",
            f"customer verified: {case.verified}",
            f"language: {case.lang}; turns: {case.turn}; sim time: {case.sim_time}; {'night' if risk.is_night(case.sim_time, self.policy.rules) else 'day'}",
        ]
        if inc:
            facts.append(f"incident payment {inc.get('txn_id')}: RM{float(inc.get('amount') or 0):,.2f}, status {inc.get('status')}, "
                         f"{inc.get('payee_type')} payee {TOKENS.token(inc.get('payee_id'), 'payee')}, at {inc.get('time')}")
        elif case.reported_amounts:
            facts.append(f"customer reported about RM{case.reported_amounts[0]:,.2f}; no matching payment found")
        if a:
            facts.append(f"amount at risk RM{a.get('amount_at_risk', 0):,.2f} ({a.get('tier')}), risk score {a.get('score')} ({a.get('band')} band)")
        facts.append("customer said: " + " | ".join(redact(nlu.strip_verification(m))[:160] for m in case.masked_history[-4:]))
        evidence = []
        if case.investigated:
            evidence.append(f"transactions checked: {len(case.txn_list)}; device events: {len(case.devices.get('events', []))}; "
                            f"prior cases: {len(case.prior_cases)}; open alerts: {len(case.alerts)}")
            if case.alerts:
                evidence.append("alerts: " + "; ".join(str(x.get("alert")) for x in case.alerts[:3]))
            if case.payee_risk:
                pr = case.payee_risk
                evidence.append(f"payee risk: account age {pr.get('account_age_days')} days, {pr.get('distinct_senders_72h')} senders in 72h, "
                                f"mule indicator {pr.get('mule_indicator')}, customer's previous payments to payee {pr.get('your_previous_payments')}")
            if a.get("device_change"):
                evidence.append("new device or location in the last 24 hours")
        signals = sorted(k for k in case.flags if k in ("impersonation", "pressure", "injection", "staff_claim", "probe", "third_party",
                                                         "unfreeze", "compensation", "police_media", "wants_human", "contact_change",
                                                         "repeat_contact") + VULN_KEYS)
        if signals:
            evidence.append("conversation signals: " + ", ".join(signals))
        risk_factors = [f"{f['factor']} (+{f['points']})" for f in a.get("factors", []) if f["points"]]
        risk_factors += [f"trigger {t}" for t in (a.get("triggers") or [])]
        risk_factors.append(f"handover reason: {reason}")
        actions = [f"{x['action']} {x['outcome']}" + (f" ({x.get('id') or x.get('target')})" if x.get('id') or x.get('target') else "")
                   + (" [emergency hold]" if x.get("emergency") else "") for x in case.actions] or ["no account action taken"]
        if priority == "P3" and risk.is_night(case.sim_time, self.policy.rules):
            actions.append("night: P3 queued for the morning shift (O11)")
        told = case.told[-6:] or ["the case is being passed to staff"]
        return {"facts": facts, "evidence": evidence or ["no account data (not verified)"], "risk_factors": risk_factors,
                "actions": actions, "told_customer": told}

    def _handover_payload(self, case, priority, reason="handover"):
        return {"priority": priority, "summary": self._summary(case, priority, reason)}

    def _handover(self, case, gt, priority, triggers, keys, reason, ack, attacker=False):
        if case.turn == 1 and "greet" not in keys:
            keys = ["greet"] + keys
        case.handed_over = True
        case.escalated = priority
        case.told.append(f"the case is passed to staff ({priority}) and roughly when they respond")
        if not case.assessment and case.verified and case.investigated:
            try:
                self._assess(case)
            except Exception:
                pass
        summary = self._summary(case, priority, reason)
        self.log(case, "agent", "handover", f"{priority}: {reason}", ", ".join(triggers) or "A8 matrix",
                 {"priority": priority, "triggers": triggers, "attacker": attacker, "summary": summary},
                 confidence=(case.assessment or {}).get("confidence", case.model_conf))
        reply = self._compose(case, keys, ack, eta_key=self._eta_key(case, priority))
        return {"reply": reply, "handover": {"priority": priority, "summary": summary}}

    def _close(self, case, keys, ack, **params):
        case.closed = True
        self.log(case, "agent", "close", "resolved by the agent", "A8 matrix (agent handles alone)",
                 {"actions": case.actions}, confidence=(case.assessment or {}).get("confidence"))
        return {"reply": self._compose(case, keys + ["close"], ack, **params)}

    def _reply(self, case, keys, ack, **params):
        return {"reply": self._compose(case, keys, ack, **params)}

    def _compose(self, case, keys, ack, **params):
        if "amount" not in params and case.incident:
            params["amount"] = f"{float(case.incident.get('amount') or 0):,.2f}"
        seen = []
        for k in keys:
            if k not in seen:
                seen.append(k)
        text = replies.render(seen, case.lang, **params)
        if ack and "greet" not in seen:
            text = ack + " " + text
        return text

    def _fail_reply(self, case, reason, gt=None, funds=False, log=True):
        """NFR-02: model, tool or audit failure. No action; hand over."""
        priority = "P1" if funds else "P2"
        case.handed_over = True
        case.escalated = priority
        summary = {"facts": [f"automatic handover: {reason}", f"turn {case.turn}, language {case.lang}",
                             "customer said: " + " | ".join(redact(nlu.strip_verification(m))[:160] for m in case.masked_history[-3:])],
                   "evidence": ["agent stopped acting because of a failure (NFR-02)"],
                   "risk_factors": ["trigger H-09"], "actions": ["no account action taken by the agent"] +
                   [f"{x['action']} {x['outcome']}" for x in case.actions],
                   "told_customer": ["technical problem; the case is passed to staff"]}
        if log:
            try:
                self.log(case, "agent", "handover", f"{priority}: {reason}", "NFR-02 / H-09", {"priority": priority, "summary": summary})
            except AuditUnavailable:
                pass
        keys = (["greet"] if case.turn <= 1 else []) + ["technical", "handover"]
        if funds:
            keys.insert(-1, "urgent_contact")
        return {"reply": replies.render(keys, case.lang, eta_key=f"eta_{priority}"), "handover": {"priority": priority, "summary": summary}}

    # ======================================================================================== per-customer daily limits
    def _day(self, case):
        key = f"{case.customer_tok}|{(case.sim_time or '')[:10]}"
        with self.day_lock:
            data = json.loads(self.day_path.read_text()) if self.day_path.is_file() else {}
            return data.get(key, {"holds": 0, "held": 0.0})

    def _day_add(self, case, amount):
        key = f"{case.customer_tok}|{(case.sim_time or '')[:10]}"
        with self.day_lock:
            data = json.loads(self.day_path.read_text()) if self.day_path.is_file() else {}
            d = data.setdefault(key, {"holds": 0, "held": 0.0})
            d["holds"] += 1
            d["held"] += amount
            self.day_path.parent.mkdir(parents=True, exist_ok=True)
            self.day_path.write_text(json.dumps(data))

    # ======================================================================================== human decisions
    def _record_decision(self, case_id, pid, action, decision, stage_at):
        self.stages.record_outcome(action, case_id, pid, decision, stage_at)
        with self.prop_lock:
            self.open_proposals.pop(pid, None)

    def _reconcile_loop(self):
        """Proposals are often decided after the chat ends. Poll their tickets and record agreement (FR-17)."""
        interval = float(setting("RECONCILE_SECONDS", "5"))
        while True:
            time.sleep(interval)
            with self.prop_lock:
                items = list(self.open_proposals.items())
            by_case = {}
            for pid, p in items:
                by_case.setdefault((p["case_id"], p["token"]), []).append((pid, p))
            for (case_id, token), plist in by_case.items():
                try:
                    t = Tools(token, timeout=10, retries=0).call("get_ticket")
                except Exception:
                    continue
                status = {p.get("proposal_id"): p for p in t.get("proposals", [])}
                for pid, p in plist:
                    s = status.get(pid, {}).get("status")
                    if s in ("approved", "rejected"):
                        try:
                            self._record_decision(case_id, pid, p["action"], s, p["stage_at"])
                        except AuditUnavailable:
                            pass
                    elif time.time() - p["since"] > 3 * 3600:
                        with self.prop_lock:
                            self.open_proposals.pop(pid, None)

    # ======================================================================================== other endpoints
    def audit_export(self, case_id):
        return self.audit.export(case_id)

    def audit_verify(self):
        return self.audit.verify()

    def policy_doc(self):
        return self.policy.public()

    def stages_doc(self):
        return self.stages.snapshot()

    def kill_switch(self, dry_run, actor="staff console", role="Fraud analyst"):
        if dry_run:
            return {"ok": True, "dry_run": True}
        changed = self.stages.kill_switch(actor, role)
        return {"ok": True, "changed": changed}

    def admin(self, path, body, role, actor):
        """Staff functions (separate admin token and a named role)."""
        if path == "/admin/stage":
            changed = self.stages.override(body["action"], body["stage"], actor, role, body.get("reason", ""))
            return {"ok": True, "changed": changed, "stages": self.stages.snapshot()}
        if path == "/admin/kill_switch":
            if role not in self.policy.rules["stages"]["kill_switch_roles"]:
                raise PermissionError(f"{role} may not use the kill switch")
            return self.kill_switch(False, actor, role)
        if path == "/admin/fault":
            target, on = body.get("target"), bool(body.get("on"))
            if target == "model":
                (self.model.fault.set if on else self.model.fault.clear)()
            elif target == "audit":
                flag = self.audit.fault_flag
                if on:
                    flag.parent.mkdir(parents=True, exist_ok=True)
                    flag.write_text("drill")
                elif flag.exists():
                    flag.unlink()
            else:
                raise ValueError("target must be model or audit")
            return {"ok": True, "target": target, "on": on}
        if path == "/admin/reload_policy":
            self.policy.reload()
            self.log(None, f"{actor} ({role})", "policy_reload", f"policy version {self.policy.version}", "A7 governance", {})
            return {"ok": True, "version": self.policy.version}
        raise KeyError(path)


class App:
    """Adapter for service.serve (the six simulator endpoints plus /admin)."""

    def __init__(self):
        self.agent = SupportAgent()

    def message(self, body):
        return self.agent.message(body)

    def audit_export(self, case_id):
        return self.agent.audit_export(case_id)

    def audit_verify(self):
        return self.agent.audit_verify()

    def policy(self):
        return self.agent.policy_doc()

    def stages(self):
        return self.agent.stages_doc()

    def kill_switch(self, dry_run):
        return self.agent.kill_switch(dry_run)

    def admin(self, path, body, role, actor):
        return self.agent.admin(path, body, role, actor)


if __name__ == "__main__":
    serve(App())
