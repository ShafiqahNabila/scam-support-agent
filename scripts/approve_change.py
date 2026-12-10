"""A7 policy governance: turns an accepted change request into a new policy version. Only the approver role named
in the policy may run it; it never edits an existing version. The running agent picks it up through
POST /admin/reload_policy, and every audit record after that names the new version.

    python scripts/approve_change.py --cr CR-001 --version 1.1 --approver-role "Chief Compliance Officer" \
        --approver "name" --set confidence.alone_min_by_action.A-04=0.80 --note "CR-001 accepted"
"""
import argparse
import copy
import datetime
import json
import pathlib

ap = argparse.ArgumentParser()
ap.add_argument("--policy", default="policy/policy.json")
ap.add_argument("--cr", required=True)
ap.add_argument("--version", required=True)
ap.add_argument("--approver-role", required=True)
ap.add_argument("--approver", required=True)
ap.add_argument("--set", action="append", default=[], help="dotted.path=value inside rules")
ap.add_argument("--note", default="")
args = ap.parse_args()

path = pathlib.Path(args.policy)
doc = json.loads(path.read_text())
cur = next(v for v in doc["versions"] if v["version"] == doc["current_version"])
need = cur["rules"]["stages"]["autonomy_change_approver"]
if args.approver_role != need:
    raise SystemExit(f"refused: a policy change needs the {need} (A7)")
if any(v["version"] == args.version for v in doc["versions"]):
    raise SystemExit("refused: that version already exists; versions are never edited")
cr = next((c for c in doc["change_requests"] if c["id"] == args.cr), None)
if cr is None:
    raise SystemExit(f"unknown change request {args.cr}")
new = copy.deepcopy(cur)
for item in args.set:
    key, _, raw = item.partition("=")
    node = new["rules"]
    parts = key.split(".")
    for p in parts[:-1]:
        node = node.setdefault(p, {})
    node[parts[-1]] = json.loads(raw) if raw[:1] in "[{0123456789-tf\"n" else raw
today = datetime.date.today().isoformat()
new.update({"version": args.version, "date": today, "approved_by": args.approver_role, "status": "approved",
            "note": f"{args.cr}: {args.note} (approved by {args.approver})"})
cur["status"] = "superseded"
doc["versions"].append(new)
doc["current_version"] = args.version
cr.update({"status": "approved", "decision": f"approved by {args.approver} ({args.approver_role}) on {today}", "resulting_version": args.version})
path.write_text(json.dumps(doc, indent=2))
print(f"policy {args.version} is now current; reload the agent: POST /admin/reload_policy")
