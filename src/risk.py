"""Risk score, band, tier and the A8 decision matrix, all in code (FR-08, A2, A8). Pure functions over facts that
were collected from tools and the conversation, so every result can be rebuilt from the audit log."""
from datetime import datetime, timedelta


def parse_time(value):
    if not value:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(value[:19] if "T" in value else value[:10], fmt)
        except ValueError:
            continue
    return None


def amount_points(amount, rules):
    for band in rules["risk"]["amount_points"]:
        if amount >= band["min"] and (band["max"] is None or amount < band["max"]):
            return band["points"]
    return 0


def tier_of(amount, rules):
    for t in rules["tiers"]:
        if amount >= t["min"] and (t["max"] is None or amount < t["max"]):
            return t["tier"]
    return "T0"


def band_of(score, rules):
    for name, (lo, hi) in rules["risk"]["bands"].items():
        if score >= lo and (hi is None or score <= hi):
            return name
    return "high"


def score(facts, rules):
    """facts: amount_at_risk, money_left, account_age_days, new_payee, device_change, impersonation, pressure,
    repeat_victim, mule_indicator. Returns (score, band, tier, factors) where factors lists what applied."""
    f = rules["risk"]["factors"]
    factors = []
    ar = float(facts.get("amount_at_risk") or 0)
    pts = amount_points(ar, rules)
    total = pts
    factors.append({"factor": "amount_at_risk", "value": round(ar, 2), "points": pts})
    checks = [
        ("money_left", facts.get("money_left")),
        ("new_account", facts.get("account_age_days") is not None and facts["account_age_days"] < rules["risk"]["new_account_days"]),
        ("new_payee", facts.get("new_payee")),
        ("device_change", facts.get("device_change")),
        ("impersonation", facts.get("impersonation")),
        ("pressure", facts.get("pressure")),
        ("repeat_victim", facts.get("repeat_victim")),
        ("mule_indicator", facts.get("mule_indicator")),
    ]
    for name, applies in checks:
        if applies:
            total += f[name]
            factors.append({"factor": name, "points": f[name]})
    return total, band_of(total, rules), tier_of(ar, rules), factors


def matrix_cell(tier, band, rules):
    return rules["matrix"][tier][band]


PRIORITY_ORDER = {"P1": 1, "P2": 2, "P3": 3, None: 9}


def higher(p, q):
    """The more urgent of two priorities (P1 beats P2 beats P3)."""
    return p if PRIORITY_ORDER.get(p, 9) <= PRIORITY_ORDER.get(q, 9) else q


def is_night(sim_time, rules):
    t = parse_time(sim_time)
    if not t:
        return False
    d = rules["delegated"]["O11_night"]
    start = int(d["night_start"][:2])
    end = int(d["night_end"][:2])
    return t.hour >= start or t.hour < end


def device_change(devices, sim_time, rules):
    """True if a new device or a new location appears within the window before the case started."""
    now = parse_time(sim_time)
    if not devices or not now:
        return False
    window = timedelta(hours=rules["risk"]["device_window_hours"])
    registered = devices.get("registered_device")
    events = devices.get("events") or []
    usual_locations = {e.get("location") for e in events if (parse_time(e.get("time")) or now) < now - window}
    if devices.get("current_session_device") and registered and devices["current_session_device"] != registered:
        return True
    for e in events:
        t = parse_time(e.get("time"))
        if not t or t < now - window or t > now + timedelta(minutes=5):
            continue
        if "NEW" in str(e.get("event", "")).upper() or (registered and e.get("device_id") != registered):
            return True
        if usual_locations and e.get("location") not in usual_locations:
            return True
    return False


def dormant(transactions, sim_time, days):
    now = parse_time(sim_time)
    if not now or not transactions:
        return False
    older = [parse_time(t.get("time")) for t in transactions if t.get("status") in ("COMPLETED",)]
    older = [t for t in older if t and t < now - timedelta(days=2)]
    if not older:
        return False
    return (now - max(older)).days >= days
