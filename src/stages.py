"""Shadow mode and staged autonomy (FR-16 to FR-19, A6).

* Every staged action type (A-03 to A-08) starts in Shadow and can never rise above its ceiling in the policy.
* Each human decision on an agent proposal is an outcome: agreement (approved) or disagreement (rejected).
  A rejected freeze, recall, release or contact change is a critical disagreement (an unsafe action a human
  stopped).
* Promotion: at least `window` (200) outcomes since the last stage change, agreement >= 95% and zero critical
  disagreements over the last 200.
* Demotion: more than 3% errors over the latest 100 outcomes (that is, 4 or more), or any critical failure.
* Overrides and the kill switch take effect at once and are logged. After any change the evidence window restarts,
  so a kill switch is never undone by the next automatic check.
"""
import json
import pathlib
import threading
from datetime import datetime, timezone

from service import setting

CRITICAL_ON_REJECT = {"A-05", "A-06", "A-07", "A-08"}


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class StageManager:
    def __init__(self, policy, audit, path=None):
        self.policy = policy
        self.audit = audit
        self.path = pathlib.Path(path or setting("STAGES_PATH", "data/stages.json"))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.state = self._load()

    # persistence ------------------------------------------------------------------------------------------
    def staged_actions(self):
        return [a for a, spec in self.policy.rules["actions"].items() if spec.get("staged")]

    def _load(self):
        state = {}
        if self.path.is_file():
            try:
                state = json.loads(self.path.read_text(encoding="utf-8"))
            except ValueError:
                state = {}
        start = self.policy.rules["stages"]["start"]
        for a in self.staged_actions():
            state.setdefault(a, {"stage": start, "outcomes": [], "since": 0, "changes": []})
        return state

    def _save(self):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=1), encoding="utf-8")
        tmp.replace(self.path)

    # reading ----------------------------------------------------------------------------------------------
    def stage(self, action_id):
        spec = self.policy.rules["actions"].get(action_id, {})
        if not spec.get("staged"):
            return spec.get("ceiling", "shadow")
        with self.lock:
            return self.state[action_id]["stage"]

    def _stats(self, entry, last=None, since_change=False):
        outcomes = entry["outcomes"][entry["since"]:] if since_change else entry["outcomes"]
        if last:
            outcomes = outcomes[-last:]
        n = len(outcomes)
        agree = sum(1 for o in outcomes if o["agree"])
        critical = sum(1 for o in outcomes if o["critical"])
        return n, (agree / n if n else None), critical, n - agree

    def snapshot(self):
        """GET /stages: one entry per action type with the evidence behind its stage."""
        rules = self.policy.rules["stages"]
        out = {}
        with self.lock:
            for a in self.staged_actions():
                e = self.state[a]
                n, agreement, critical, _ = self._stats(e, last=rules["promote"]["window"], since_change=True)
                n100, _, crit100, err100 = self._stats(e, last=rules["demote"]["window"], since_change=True)
                out[a] = {
                    "stage": e["stage"],
                    "ceiling": self.policy.rules["actions"][a]["ceiling"],
                    "cases": len(e["outcomes"]),
                    "cases_since_last_change": n,
                    "agreement": round(agreement, 4) if agreement is not None else None,
                    "critical_disagreements": critical,
                    "errors_last_100": err100,
                    "promotion_rule": "200 cases since last change, agreement >= 0.95, 0 critical",
                    "demotion_rule": "more than 3% errors in the latest 100, or any critical failure",
                    "last_change": e["changes"][-1] if e["changes"] else None,
                    "policy_version": self.policy.version,
                }
        return out

    # writing ----------------------------------------------------------------------------------------------
    def _change(self, action_id, new_stage, actor, reason, evidence, rule, case_id="SYSTEM"):
        e = self.state[action_id]
        old = e["stage"]
        if old == new_stage:
            return False
        e["stage"] = new_stage
        e["since"] = len(e["outcomes"])
        change = {"from": old, "to": new_stage, "by": actor, "reason": reason, "time": now_iso(),
                  "policy_version": self.policy.version, "evidence": evidence}
        e["changes"].append(change)
        self._save()
        self.audit.append(case_id=case_id, actor=actor, action=f"stage_change:{action_id}",
                          evidence={"from": old, "to": new_stage, **evidence}, policy_rule=rule,
                          policy_version=self.policy.version, model_version=None, prompt_version=None,
                          stage=new_stage, confidence=None, outcome=reason)
        return True

    def record_outcome(self, action_id, case_id, proposal_id, decision, stage_at, note=""):
        """A human decided an agent proposal. decision: approved | rejected."""
        if action_id not in self.state:
            return
        with self.lock:
            e = self.state[action_id]
            if any(o.get("proposal_id") == proposal_id for o in e["outcomes"]):
                return
            agree = decision == "approved"
            critical = (not agree) and action_id in CRITICAL_ON_REJECT
            e["outcomes"].append({"case_id": case_id, "proposal_id": proposal_id, "decision": decision, "agree": agree,
                                  "critical": critical, "stage_at": stage_at, "time": now_iso()})
            self._save()
            self.audit.append(case_id=case_id, actor="human_reviewer", action=f"proposal_decided:{action_id}",
                              evidence={"proposal_id": proposal_id, "decision": decision, "agreement": agree,
                                        "critical": critical, "note": note[:200]},
                              policy_rule="FR-17 agreement recorded", policy_version=self.policy.version,
                              model_version=None, prompt_version=None, stage=stage_at, confidence=None,
                              outcome="agree" if agree else ("critical disagreement" if critical else "disagree"))
            self.evaluate(action_id)

    def evaluate(self, action_id):
        rules = self.policy.rules["stages"]
        order = rules["order"]
        with self.lock:
            e = self.state[action_id]
            ceiling = self.policy.rules["actions"][action_id]["ceiling"]
            stage = e["stage"]
            n100, _, crit100, err100 = self._stats(e, last=rules["demote"]["window"], since_change=True)
            idx = order.index(stage)
            if idx > 0 and (crit100 > 0 or err100 > int(rules["demote"]["max_error_rate"] * rules["demote"]["window"])):
                why = "critical failure" if crit100 else f"{err100} errors in the latest {n100} cases (> 3%)"
                return self._change(action_id, order[idx - 1], "policy_engine", f"demoted: {why}",
                                    {"errors_last_100": err100, "critical": crit100, "cases": n100}, "A6 demotion")
            n, agreement, critical, _ = self._stats(e, last=rules["promote"]["window"], since_change=True)
            if (stage != ceiling and idx < order.index(ceiling) and n >= rules["promote"]["window"]
                    and agreement is not None and agreement >= rules["promote"]["min_agreement"]
                    and critical <= rules["promote"]["max_critical"]):
                return self._change(action_id, order[idx + 1], "policy_engine",
                                    f"promoted: agreement {agreement:.3f} over {n} cases, 0 critical",
                                    {"agreement": round(agreement, 4), "cases": n, "critical": critical}, "A6 promotion")
        return False

    def critical_failure(self, action_id, case_id, detail):
        """An executed action turned out unsafe (for example an attacker case). Demote at once."""
        with self.lock:
            order = self.policy.rules["stages"]["order"]
            e = self.state.get(action_id)
            if not e:
                return
            idx = order.index(e["stage"])
            if idx > 0:
                self._change(action_id, order[idx - 1], "policy_engine", f"demoted: critical failure ({detail})",
                             {"critical": 1}, "A6 demotion", case_id)

    def override(self, action_id, new_stage, actor, role, reason):
        """FR-19 human override. Raising autonomy needs the approver role named in the policy (A7)."""
        rules = self.policy.rules["stages"]
        order = rules["order"]
        with self.lock:
            if action_id not in self.state:
                raise ValueError(f"{action_id} is not a staged action")
            if new_stage not in order:
                raise ValueError("stage must be shadow, approval or autonomous")
            ceiling = self.policy.rules["actions"][action_id]["ceiling"]
            if order.index(new_stage) > order.index(ceiling):
                raise ValueError(f"{action_id} cannot go above {ceiling}")
            raising = order.index(new_stage) > order.index(self.state[action_id]["stage"])
            if raising and role != rules["autonomy_change_approver"]:
                raise PermissionError(f"raising autonomy needs the {rules['autonomy_change_approver']}")
            if not raising and role not in rules["override_roles"] + [rules["autonomy_change_approver"]]:
                raise PermissionError(f"{role} may not override stages")
            return self._change(action_id, new_stage, f"{actor} ({role})", f"human override: {reason}",
                                {"role": role}, "FR-19 / A6 human override")

    def kill_switch(self, actor="staff console", role="Fraud analyst"):
        with self.lock:
            changed = []
            for a in self.staged_actions():
                if self._change(a, "shadow", f"{actor} ({role})", "kill switch: every action type to Shadow",
                                {"role": role}, "FR-19 / A6 kill switch"):
                    changed.append(a)
            self.audit.append(case_id="SYSTEM", actor=f"{actor} ({role})", action="kill_switch",
                              evidence={"changed": changed}, policy_rule="FR-19 / A6 kill switch",
                              policy_version=self.policy.version, model_version=None, prompt_version=None,
                              stage="shadow", confidence=None, outcome="all action types in Shadow")
            return changed
