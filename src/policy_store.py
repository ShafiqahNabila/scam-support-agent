"""Loads the versioned, machine-readable policy (A7). The agent always uses `current_version`; every audit record
names it. A new version becomes current only through scripts/approve_change.py, run by the approver role."""
import json
import pathlib
import threading

from service import setting

ROOT = pathlib.Path(__file__).resolve().parent.parent


class Policy:
    def __init__(self, path=None):
        self.path = pathlib.Path(path or setting("POLICY_PATH", str(ROOT / "policy" / "policy.json")))
        self.lock = threading.Lock()
        self.reload()

    def reload(self):
        with self.lock:
            self.doc = json.loads(self.path.read_text(encoding="utf-8"))
            self.version = self.doc["current_version"]
            entry = next(v for v in self.doc["versions"] if v["version"] == self.version)
            self.entry = entry
            self.rules = entry["rules"]
            self.approved_by = entry["approved_by"]

    # convenience accessors -------------------------------------------------
    def action(self, action_id):
        return self.rules["actions"].get(action_id)

    def alone_confidence(self, action_id):
        conf = self.rules["confidence"]
        return conf.get("alone_min_by_action", {}).get(action_id, conf["alone_min"])

    def public(self):
        """GET /policy: current version, approver, rules, history (other versions and change requests)."""
        history = []
        for v in self.doc["versions"]:
            if v["version"] == self.version:
                continue
            history.append({"version": v["version"], "approved_by": v["approved_by"], "date": v.get("date"),
                            "note": v.get("note"), "status": v.get("status"), "rules": v.get("rules", {})})
        return {"version": self.version, "approved_by": self.approved_by, "date": self.entry.get("date"),
                "note": self.entry.get("note"), "rules": self.rules, "history": history,
                "change_requests": self.doc.get("change_requests", [])}
