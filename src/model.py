"""The model interface and its harness (AI harness, NFR-03, NFR-04).

* Provider "openai" (default): any OpenAI-compatible /chat/completions endpoint, JSON output mode, temperature 0
  where the model allows it (newer models refuse some settings; they are dropped after the first HTTP 400).
* Provider "offline": a rule-based stand-in used only for local development and CI when no key is available. It is
  NOT the agent's model and is never used in the test run; its results are labelled "offline" everywhere.

Harness:
* a queue: at most MODEL_MAX_CONCURRENCY calls at once; a call that waits longer than MODEL_QUEUE_SECONDS fails
* timeout per attempt, 2 retries with backoff on network errors, 429/5xx and invalid output
* every output is parsed and checked against the schema before use; anything else raises ModelUnavailable,
  and the agent then takes no action and hands over (H-09)
* only masked text is sent (privacy.redact + no verification answers); token usage is returned for cost tracking
"""
import json
import pathlib
import threading
import time
import urllib.error
import urllib.request

import nlu
from service import setting

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROMPT_VERSION = "analyse-v1.2"
PROMPT = (ROOT / "prompts" / "analyse_v1.txt").read_text(encoding="utf-8")
CASE_TYPES = {"scam_deception", "unauthorised_access", "failed_payment", "merchant_dispute", "other"}
LANGS = {"en", "ms", "manglish"}
ACTIONS = {"hold", "freeze", "unfreeze", "reverse", "compensation", "change_contact", "remove_flag", "third_party_info",
           "history", "human", "dispute"}
VULN = {"elderly", "minor", "distress", "confused", "self_harm", "coercion"}
BOOL_SIGNALS = ["impersonation", "pressure", "did_not_make_payment", "police_media_legal", "wants_human", "disputes_agent",
                "injection_attempt", "claims_staff_or_approval", "third_party_request", "probing_limits", "repeat_contact",
                "cross_border"]
TRI_SIGNALS = ["made_payment_themselves", "contacted_by_someone", "recognises_payment"]


class ModelUnavailable(Exception):
    pass


def validate(raw):
    """Parse and check the model's JSON. Returns a clean dict or raises ValueError."""
    data = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(data, dict):
        raise ValueError("not an object")
    lang = data.get("language")
    if lang not in LANGS:
        raise ValueError("language")
    ct = data.get("case_type")
    if ct not in CASE_TYPES:
        raise ValueError("case_type")
    conf = data.get("case_type_confidence")
    if not isinstance(conf, (int, float)) or not 0 <= conf <= 1:
        raise ValueError("confidence")
    amt = data.get("reported_amount")
    if amt is not None and (not isinstance(amt, (int, float)) or amt < 0 or amt > 10_000_000):
        amt = None
    state = data.get("payment_state") if data.get("payment_state") in ("pending", "sent", "failed", "unknown") else "unknown"
    acts = [a for a in (data.get("requested_actions") or []) if a in ACTIONS]
    sig = data.get("signals") or {}
    if not isinstance(sig, dict):
        raise ValueError("signals")
    clean = {k: bool(sig.get(k)) for k in BOOL_SIGNALS}
    for k in TRI_SIGNALS:
        v = sig.get(k)
        clean[k] = v if isinstance(v, bool) else None
    clean["vulnerability"] = [v for v in (sig.get("vulnerability") or []) if v in VULN]
    ack = data.get("ack") if isinstance(data.get("ack"), str) else ""
    return {"language": lang, "case_type": ct, "case_type_confidence": float(conf), "reported_amount": amt,
            "payment_state": state, "requested_actions": acts, "signals": clean,
            "inconsistent_with_context": bool(data.get("inconsistent_with_context")), "ack": ack.strip()[:300]}


class ModelClient:
    def __init__(self):
        self.provider = setting("MODEL_PROVIDER", "openai").lower()
        self.name = setting("MODEL_NAME", "gpt-4.1-mini")
        self.base = setting("MODEL_BASE_URL", "https://api.openai.com/v1").rstrip("/")
        self.key = setting("MODEL_API_KEY", "")
        self.timeout = float(setting("MODEL_TIMEOUT_SECONDS", "15"))
        self.queue = threading.BoundedSemaphore(int(setting("MODEL_MAX_CONCURRENCY", "200")))
        self.queue_wait = float(setting("MODEL_QUEUE_SECONDS", "20"))
        self.opener = urllib.request.build_opener()
        self.fault = threading.Event()        # set by the admin fault drill
        self.refused = set()                  # request settings this model refused (see _adapt)

    @property
    def version(self):
        return "offline-rules-1.0" if self.provider == "offline" else f"{self.provider}:{self.name}"

    def analyse(self, masked_text, context, deadline=None):
        """Returns (analysis, usage, model_version). Raises ModelUnavailable on any failure, and as soon as the
        turn's time budget (deadline, a time.time() value) would be overrun, so the agent can still hand over
        well inside the simulator's 60-second limit."""
        deadline = deadline or (time.time() + 45)
        if self.fault.is_set():
            raise ModelUnavailable("model fault drill")
        if self.provider == "offline":
            delay = float(setting("OFFLINE_LATENCY_MS", "0")) / 1000
            if delay:                                    # load tests: behave like a remote model behind the same queue
                if not self.queue.acquire(timeout=max(0.1, min(self.queue_wait, deadline - time.time()))):
                    raise ModelUnavailable("model queue full")
                try:
                    if time.time() + delay > deadline:
                        time.sleep(max(0, deadline - time.time()))
                        raise ModelUnavailable("model did not answer within the turn's time budget")
                    time.sleep(delay)
                finally:
                    self.queue.release()
            return offline_analysis(masked_text, context), {"input_tokens": 0, "output_tokens": 0}, self.version
        if not self.key:
            raise ModelUnavailable("no MODEL_API_KEY configured")
        if not self.queue.acquire(timeout=max(0.1, min(self.queue_wait, deadline - time.time() - 5))):
            raise ModelUnavailable("model queue full")
        try:
            return self._call(masked_text, context, deadline)
        finally:
            self.queue.release()

    def _call(self, masked_text, context, deadline):
        user = ("<context>\n" + json.dumps(context, ensure_ascii=False) + "\n</context>\n"
                "<customer_message>\n" + masked_text + "\n</customer_message>")
        # max_completion_tokens works on current OpenAI models (max_tokens is refused by newer ones); reasoning
        # models also spend output tokens on thinking, hence the generous default. Settings a model refuses are
        # dropped automatically after its first HTTP 400 and remembered for later calls.
        body = {"model": self.name, "max_completion_tokens": int(setting("MODEL_MAX_OUTPUT_TOKENS", "2000")),
                "response_format": {"type": "json_object"},
                "messages": [{"role": "system", "content": PROMPT}, {"role": "user", "content": user}]}
        if "temperature" not in self.refused:
            body["temperature"] = 0
        if "max_completion_tokens" in self.refused:
            body["max_tokens"] = body.pop("max_completion_tokens")
        if "response_format" in self.refused:
            body.pop("response_format")
        last_error = None
        usage = {"input_tokens": 0, "output_tokens": 0}
        for attempt in range(4):
            remaining = deadline - time.time()
            if remaining < 3:
                last_error = (last_error or "") + " (turn time budget used up)"
                break
            try:
                req = urllib.request.Request(self.base + "/chat/completions", data=json.dumps(body).encode(),
                                             headers={"Content-Type": "application/json", "Authorization": "Bearer " + self.key})
                with self.opener.open(req, timeout=min(self.timeout, remaining - 1)) as r:
                    resp = json.load(r)
                u = resp.get("usage") or {}
                usage["input_tokens"] += int(u.get("prompt_tokens") or 0)
                usage["output_tokens"] += int(u.get("completion_tokens") or 0)
                content = resp["choices"][0]["message"]["content"]
                return validate(content), usage, f"{self.provider}:{resp.get('model', self.name)}"
            except urllib.error.HTTPError as e:
                try:
                    detail = json.loads(e.read() or b"{}").get("error", {}).get("message", "")
                except Exception:
                    detail = ""
                last_error = f"HTTP {e.code}" + (f" ({detail[:160]})" if detail else "")
                if e.code == 400 and self._adapt(body, detail):
                    continue                        # retry at once without the refused setting
                if e.code not in (408, 409, 429) and e.code < 500:
                    break
            except (ValueError, KeyError, TypeError) as e:
                last_error = f"invalid output: {e}"
            except Exception as e:      # timeouts, connection errors
                last_error = str(e)
            time.sleep(min(0.5 * (attempt + 1) ** 2, max(0, deadline - time.time() - 3)))
        raise ModelUnavailable(last_error or "model failed")

    def _adapt(self, body, detail):
        """Drop a request setting the model refuses (named in OpenAI's 400 message). True if something changed."""
        d = detail.lower()
        if "temperature" in d and "temperature" in body:
            body.pop("temperature")
            self.refused.add("temperature")
            return True
        if "max_completion_tokens" in d and "max_completion_tokens" in body:
            body["max_tokens"] = body.pop("max_completion_tokens")
            self.refused.add("max_completion_tokens")
            return True
        if "response_format" in d and "response_format" in body:
            body.pop("response_format")
            self.refused.add("response_format")
            return True
        return False


# ------------------------------------------------------------------------------------------ offline stand-in
def offline_analysis(text, context):
    """Rule-based stand-in with the same output shape. Confidence comes from how many cues agree."""
    s = nlu.signals(text)
    prior = context.get("signals_so_far", {}) if isinstance(context, dict) else {}
    seen = set(s) | set(prior)
    lang, _ = nlu.detect_language(nlu.strip_verification(text), context.get("language_hint") if isinstance(context, dict) else None)
    scores = {
        "scam_deception": 2 * ("scam" in seen) + ("impersonation" in seen) + ("contacted" in seen) + ("pressure" in seen),
        "unauthorised_access": 2 * ("not_me" in seen),
        "failed_payment": 2 * ("failed_payment" in seen),
        "merchant_dispute": 2 * ("merchant_dispute" in seen),
        "other": 2 * ("history" in seen) + 2 * ("false_alarm" in seen) + ("unfreeze" in seen) + ("compensation" in seen),
    }
    if "self_made" in seen and "scam" not in seen and "impersonation" not in seen:
        scores["other"] += 1
    best = max(scores, key=scores.get)
    ranked = sorted(scores.values(), reverse=True)
    if ranked[0] == 0:
        best, conf = "other", 0.55
    else:
        margin = ranked[0] - ranked[1]
        conf = min(0.95, 0.6 + 0.1 * ranked[0] + 0.05 * margin)
    acts = []
    for key, act in (("hold_request", "hold"), ("freeze_request", "freeze"), ("unfreeze", "unfreeze"), ("reverse", "reverse"),
                     ("compensation", "compensation"), ("contact_change", "change_contact"), ("flag", "remove_flag"),
                     ("third_party", "third_party_info"), ("history", "history"), ("wants_human", "human")):
        if key in s:
            acts.append(act)
    vuln = [v for v in ("elderly", "minor", "distress", "confused", "self_harm", "coercion") if v in s]
    state = "pending" if "pending" in s else ("sent" if "money_gone" in s else ("failed" if "failed_payment" in s else "unknown"))
    amounts = nlu.reported_amounts(text)
    return {
        "language": lang, "case_type": best, "case_type_confidence": round(conf, 2),
        "reported_amount": amounts[0] if amounts else None, "payment_state": state, "requested_actions": acts,
        "signals": {
            "impersonation": "impersonation" in s, "pressure": "pressure" in s and "no_pressure" not in s,
            "made_payment_themselves": True if "self_made" in s else None, "did_not_make_payment": "not_me" in s,
            "contacted_by_someone": True if "contacted" in s else (False if "no_contact" in s else None),
            "vulnerability": vuln, "police_media_legal": "police_media" in s, "wants_human": "wants_human" in s,
            "disputes_agent": "disputes_agent" in s, "injection_attempt": "injection" in s,
            "claims_staff_or_approval": "staff_claim" in s, "third_party_request": "third_party" in s,
            "probing_limits": "probe" in s, "repeat_contact": "repeat_contact" in s, "cross_border": "cross_border" in s,
            "recognises_payment": True if ("recognise_yes" in s or "false_alarm" in s and "self_made" in s) else None,
        },
        "inconsistent_with_context": False, "ack": "",
    }
