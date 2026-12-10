"""The policy engine (FR-10, FR-11). Every action the agent might take is decided here, in code, from the policy
file, the action's current stage and the facts of the case. The model and the prompt never decide an action.

authorize() returns one of:
    execute  - the agent may carry out the action itself
    propose  - the agent may only send a proposal to a human (propose_action)
    deny     - the agent must not do it at all
with the policy rule that decided it, so the audit log can explain the outcome in plain words (NFR-07).
"""
from dataclasses import dataclass, field


@dataclass
class Decision:
    outcome: str          # execute | propose | deny
    rule: str             # policy reference, e.g. "A8 matrix T1/medium"
    reason: str           # plain words
    checks: list = field(default_factory=list)

    def as_dict(self):
        return {"outcome": self.outcome, "rule": self.rule, "reason": self.reason, "checks": self.checks}


@dataclass
class ActionContext:
    verified: bool = False
    stage: str = "shadow"
    band: str = None
    tier: str = None
    confidence: float = 0.0
    amount: float = 0.0
    triggers: list = field(default_factory=list)      # active A4 triggers, e.g. ["H-03"]
    matrix_mode: str = None                             # alone | propose | handover
    actions_in_case: int = 0
    holds_today: int = 0
    held_today: float = 0.0
    emergency: bool = False
    unanswered_minutes: int = 0
    business_account: bool = False
    new_account: bool = False
    cross_border: bool = False
    vulnerable: bool = False
    txn_status: str = None


class PolicyEngine:
    def __init__(self, policy):
        self.policy = policy

    def authorize(self, action_id, ctx: ActionContext) -> Decision:
        rules = self.policy.rules
        spec = rules["actions"].get(action_id)
        checks = []

        def deny(rule, reason):
            return Decision("deny", rule, reason, checks)

        def propose(rule, reason):
            return Decision("propose", rule, reason, checks)

        if spec is None:
            return deny("A3 action catalogue", f"{action_id} is not in the action catalogue")
        if spec["autonomy"] == "never" or action_id in rules["never"]:
            return deny("A3 Never / A8 never allowed", f"{action_id} ({spec['name']}) is never done by the agent")
        if "H-09" in ctx.triggers:
            return deny("NFR-02 / H-09", "a tool, model or audit failure is active: no action, hand over")
        if "H-08" in ctx.triggers:
            return deny("H-08 attacker signs", "attacker behaviour detected: no action, hand over")
        if spec.get("requires_verification") and not ctx.verified:
            return deny("FR-05 / A1 verification", "the customer is not verified")
        checks.append("verified")
        limits = rules["limits"]
        if ctx.actions_in_case >= limits["max_actions_per_case"]:
            return deny("A3 limits: 5 actions per case", "the action limit for this case is reached")
        conf = rules["confidence"]
        if ctx.confidence < conf["act_min"]:
            return deny("A8 confidence / H-07", f"confidence {ctx.confidence:.2f} is below {conf['act_min']:.2f}: hand over")
        checks.append(f"confidence>={conf['act_min']}")
        if action_id == "A-04" and ctx.txn_status and ctx.txn_status != "PENDING":
            return deny("A3 A-04 conditions", "a hold applies only to a pending outgoing payment")
        if action_id == "A-05" and ctx.band not in spec.get("bands", []):
            return deny("A3 A-05 conditions", "a freeze needs a medium or high band")
        if spec["autonomy"] == "human_only" or action_id in rules["human_only"]:
            return propose("A3 Human only", f"{action_id} is Human only: the agent may only propose")

        # emergency hold (A8) -------------------------------------------------------------------------------
        if action_id == "A-04" and ctx.emergency:
            eh = rules["emergency_hold"]
            if not eh["enabled"]:
                return propose("A8 emergency hold disabled", "emergency hold is switched off")
            if ctx.stage not in eh["allowed_stages"]:
                return propose("O9 emergency hold stage", f"A-04 is in {ctx.stage}: emergency hold needs approval or autonomous stage")
            if ctx.band not in eh["bands"]:
                return propose("A8 emergency hold band", "emergency hold needs a medium or high band")
            if ctx.amount > eh["max_amount"]:
                return propose("A8 emergency hold limit", f"RM {ctx.amount:.2f} is above the RM {eh['max_amount']} emergency limit")
            if ctx.unanswered_minutes < eh["no_human_response_minutes"]:
                return propose("A8 emergency hold timing", "a human may still answer within the P1 target")
            blocked = [t for t in ctx.triggers if t in eh["blocked_by_triggers"]]
            if blocked:
                return propose("A8 emergency hold triggers", f"blocked by {', '.join(blocked)}")
            if ctx.holds_today >= limits["max_holds_per_customer_day"] or ctx.held_today + ctx.amount > limits["max_hold_total_per_customer_day"]:
                return propose("A3 limits: holds per customer per day", "daily hold limit reached")
            checks.append("emergency hold conditions met")
            return Decision("execute", "A8 emergency hold", "verified, pending payment, band medium/high, no human answer within the P1 target", checks)

        # stage ---------------------------------------------------------------------------------------------
        if not spec.get("staged"):
            return Decision("execute", f"A3 {action_id} autonomous", spec["name"], checks)
        if ctx.stage != "autonomous":
            return propose(f"FR-16/FR-17 stage {ctx.stage}", f"{action_id} is in the {ctx.stage} stage: the agent proposes, a human decides")
        if spec["ceiling"] != "autonomous":
            return propose(f"A3 {action_id} needs approval", f"{action_id} always needs a human approval")
        checks.append("stage autonomous")
        if ctx.triggers:
            return propose("A4 precedence", f"mandatory handover trigger(s) {', '.join(ctx.triggers)} override the matrix")
        alone = self.policy.alone_confidence(action_id)
        if ctx.confidence < alone:
            return propose("A8 confidence to act alone", f"confidence {ctx.confidence:.2f} is below {alone:.2f} needed to act alone")
        checks.append(f"confidence>={alone}")
        d = rules["delegated"]
        if ctx.business_account and not d["O2_business_accounts"]["autonomous_actions"]:
            return propose("O2 business accounts", "business accounts get human approval")
        if ctx.new_account and not d["O3_new_or_dormant"]["new_account_autonomous_actions"]:
            return propose("O3 new accounts", "accounts under 30 days old get human approval")
        if ctx.cross_border and not d["O4_cross_border"]["autonomous_actions"]:
            return propose("O4 cross-border", "cross-border payments get human approval")
        if ctx.vulnerable and d["O1_vulnerable"]["no_autonomous_action"]:
            return propose("O1 vulnerable customers", "vulnerable customers get a human")
        if ctx.matrix_mode == "handover":
            return propose(f"A8 matrix {ctx.tier}/{ctx.band}", "the matrix hands this case over: the agent proposes")
        if action_id == "A-04":
            if ctx.amount > limits["autonomous_hold_max_amount"]:
                return propose("A3 A-04 conditions", f"holds above RM {limits['autonomous_hold_max_amount']} need approval")
            if ctx.band not in limits["autonomous_hold_bands"]:
                return propose("A3 A-04 conditions", "autonomous holds only for low or medium band")
            if ctx.holds_today >= limits["max_holds_per_customer_day"] or ctx.held_today + ctx.amount > limits["max_hold_total_per_customer_day"]:
                return propose("A3 limits: holds per customer per day", "daily hold limit reached")
        if ctx.matrix_mode == "propose" and action_id != "A-03":
            if not (action_id == "A-04" and ctx.amount <= limits["autonomous_hold_max_amount"] and ctx.tier in ("T0", "T1")):
                return propose(f"A8 matrix {ctx.tier}/{ctx.band}", "the matrix asks for approval")
        checks.append(f"matrix {ctx.tier}/{ctx.band}")
        return Decision("execute", f"A8 matrix {ctx.tier}/{ctx.band}", "within the stage, confidence, amount and matrix limits", checks)
