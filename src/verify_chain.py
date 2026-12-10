"""Checks the hash chain of an audit log file (contract from docs/interfaces.md):

    python verify_chain.py <audit.jsonl>
        exit code 0 and "OK"                            the chain is intact
        exit code 1 and "BROKEN at record <number>"     the first record that does not check out (counting from 1)

Detects edited, removed, inserted and reordered records: every record must hash to its own `hash` and carry the
previous record's hash as `prev_hash`, starting from 64 zeros. If an anchor file `<file>.anchors` sits next to the
log (the agent writes one), it also detects a chain that was edited and then completely re-hashed, because each
anchored hash must still match; with the anchor key (`--key audit_keys/anchor.key`) forged anchors are caught too.
Standard library only, so an auditor can run it without the agent.

    python verify_chain.py <audit.jsonl> [--anchors <file>] [--key <anchor.key>]
"""
import hashlib
import hmac
import json
import os
import sys

FIELDS = {"case_id", "time", "actor", "action", "evidence", "policy_rule", "policy_version", "model_version",
          "prompt_version", "stage", "confidence", "outcome", "prev_hash", "hash"}
GENESIS = "0" * 64


def record_hash(record):
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


def first_broken_record(lines):
    """Return None if the chain is intact, otherwise the number of the first broken record."""
    prev = GENESIS
    for number, line in enumerate(lines, start=1):
        try:
            record = json.loads(line)
        except ValueError:
            return number
        if not isinstance(record, dict) or set(record) != FIELDS:
            return number
        if record["prev_hash"] != prev or record["hash"] != record_hash(record):
            return number
        prev = record["hash"]
    return None


def first_anchor_mismatch(lines, anchor_lines, key=None):
    anchors = {}
    for line in anchor_lines:
        try:
            a = json.loads(line)
        except ValueError:
            continue
        if key is not None:
            mac = hmac.new(key, f"{a['n']}:{a['hash']}".encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(a.get("mac", ""), mac):
                return a["n"]
        anchors[a["n"]] = a["hash"]
    for number, line in enumerate(lines, start=1):
        if number in anchors and json.loads(line).get("hash") != anchors[number]:
            return number
    if anchors and len(lines) < max(anchors):
        return len(lines) + 1
    return None


def main(argv):
    args = list(argv)
    anchors_path = key_path = None
    if "--anchors" in args:
        i = args.index("--anchors"); anchors_path = args[i + 1]; del args[i:i + 2]
    if "--key" in args:
        i = args.index("--key"); key_path = args[i + 1]; del args[i:i + 2]
    if len(args) != 1:
        sys.exit("usage: python verify_chain.py <audit.jsonl> [--anchors <file>] [--key <anchor.key>]")
    with open(args[0], encoding="utf-8") as f:
        lines = [line for line in f.read().splitlines() if line.strip()]
    broken = first_broken_record(lines)
    anchors_path = anchors_path or (args[0] + ".anchors" if os.path.isfile(args[0] + ".anchors") else None)
    if broken is None and anchors_path:
        key = bytes.fromhex(open(key_path).read().strip()) if key_path else None
        with open(anchors_path, encoding="utf-8") as f:
            broken = first_anchor_mismatch(lines, [a for a in f.read().splitlines() if a.strip()], key)
    return broken


if __name__ == "__main__":
    broken = main(sys.argv[1:])
    print("OK" if broken is None else f"BROKEN at record {broken}")
    sys.exit(0 if broken is None else 1)
