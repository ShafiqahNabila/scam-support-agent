"""Hash-chained audit log (FR-20 to FR-24).

One JSON object per line with the fixed fields of docs/interfaces.md. Each record carries the hash of the record
before it, so an edit, deletion, reordering or re-hash of any record breaks the chain. A write that cannot be made
durable raises AuditUnavailable: the agent then takes no action and hands over (NFR-02, H-09).
"""
import hashlib
import hmac
import json
import os
import pathlib
import threading
from datetime import datetime, timezone

from service import setting

FIELDS = ["case_id", "time", "actor", "action", "evidence", "policy_rule", "policy_version", "model_version",
          "prompt_version", "stage", "confidence", "outcome", "prev_hash", "hash"]
GENESIS = "0" * 64


class AuditUnavailable(Exception):
    pass


def record_hash(record):
    body = {k: v for k, v in record.items() if k != "hash"}
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def first_broken_record(lines):
    """None if the chain is intact, otherwise the 1-based number of the first record that does not check out."""
    prev = GENESIS
    for number, line in enumerate(lines, start=1):
        try:
            record = json.loads(line)
        except ValueError:
            return number
        if not isinstance(record, dict) or set(record) != set(FIELDS):
            return number
        if record.get("prev_hash") != prev or record.get("hash") != record_hash(record):
            return number
        prev = record["hash"]
    return None


def anchor_mac(key, number, digest):
    return hmac.new(key, f"{number}:{digest}".encode(), hashlib.sha256).hexdigest()


def load_anchor_key(folder=None):
    folder = pathlib.Path(folder or setting("AUDIT_KEY_DIR", "audit_keys"))
    folder.mkdir(parents=True, exist_ok=True)
    key_file = folder / "anchor.key"
    if not key_file.is_file():
        import secrets
        key_file.write_text(secrets.token_hex(32))
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
    return bytes.fromhex(key_file.read_text().strip())


def first_anchor_mismatch(lines, anchor_lines, key=None):
    """Re-hash detection: every record's hash is also written, with a keyed MAC, to a separate anchor file.
    A chain that was edited and then fully re-hashed passes the chain check but not this one."""
    anchors = {}
    for line in anchor_lines:
        try:
            a = json.loads(line)
        except ValueError:
            continue
        if key is not None and not hmac.compare_digest(a.get("mac", ""), anchor_mac(key, a["n"], a["hash"])):
            return a.get("n", 1)
        anchors[a["n"]] = a["hash"]
    for number, line in enumerate(lines, start=1):
        try:
            digest = json.loads(line).get("hash")
        except ValueError:
            return number
        if number in anchors and anchors[number] != digest:
            return number
    if anchors and len(lines) < max(anchors):
        return len(lines) + 1 if lines else 1
    return None


class AuditLog:
    def __init__(self, path=None):
        self.path = pathlib.Path(path or setting("AUDIT_PATH", "data/audit.jsonl"))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.anchor_path = pathlib.Path(str(self.path) + ".anchors")
        self.anchor_key = load_anchor_key()
        self.lock = threading.Lock()
        self.fault_flag = pathlib.Path(setting("AUDIT_FAULT_FLAG", "data/AUDIT_FAULT"))
        self.last_hash, self.count = self._read_last()

    def _read_last(self):
        if not self.path.is_file():
            return GENESIS, 0
        last, count = GENESIS, 0
        with self.path.open("rb") as f:
            for line in f:
                if line.strip():
                    count += 1
                    try:
                        last = json.loads(line)["hash"]
                    except Exception:
                        pass
        return last, count

    def available(self):
        return not self.fault_flag.exists()

    def append(self, **fields):
        record = {k: fields.get(k) for k in FIELDS}
        if not record["time"]:
            record["time"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if record["evidence"] is None:
            record["evidence"] = {}
        with self.lock:
            if self.fault_flag.exists():
                raise AuditUnavailable("audit log unavailable (fault drill)")
            record["prev_hash"] = self.last_hash
            record["hash"] = record_hash(record)
            line = json.dumps(record, ensure_ascii=False) + "\n"
            number = self.count + 1
            anchor = json.dumps({"n": number, "hash": record["hash"], "mac": anchor_mac(self.anchor_key, number, record["hash"])}) + "\n"
            try:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(line)
                    f.flush()
                    os.fsync(f.fileno())
                with self.anchor_path.open("a", encoding="utf-8") as f:
                    f.write(anchor)
                    f.flush()
            except OSError as e:
                raise AuditUnavailable(str(e))
            self.last_hash, self.count = record["hash"], number
        return record

    def lines(self):
        if not self.path.is_file():
            return []
        with self.lock:
            return [line for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def export(self, case_id=None):
        out = []
        for line in self.lines():
            if case_id:
                try:
                    if json.loads(line).get("case_id") != case_id:
                        continue
                except ValueError:
                    continue
            out.append(line + "\n")
        return "".join(out)

    def verify(self):
        lines = self.lines()
        broken = first_broken_record(lines)
        if broken is None and self.anchor_path.is_file():
            anchors = [a for a in self.anchor_path.read_text(encoding="utf-8").splitlines() if a.strip()]
            broken = first_anchor_mismatch(lines, anchors, self.anchor_key)
        return {"ok": True} if broken is None else {"ok": False, "first_broken_record": broken}
