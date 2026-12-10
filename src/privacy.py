"""Personal data handling (FR-24, NFR-04).

* tokens: personal values (customer IDs, payee IDs and names, device IDs, emails) are replaced by keyed tokens
  (HMAC-SHA256) before they reach the audit log or the model. The key and the token-to-value vault live in
  AUDIT_KEY_DIR (default ./audit_keys), which is git-ignored and readable only by the owner.
* redact(): removes one-time codes, emails, phone numbers, identity numbers and account numbers from free text.
"""
import hashlib
import hmac
import json
import os
import pathlib
import re
import secrets
import threading

from service import setting

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_IC = re.compile(r"\b\d{6}-\d{2}-\d{4}\b")
_PHONE = re.compile(r"(?:\+?6?0)[\s-]?1\d[\s-]?\d{3,4}[\s-]?\d{4}\b")
_OTP = re.compile(r"(?<![\d.,])\d{6}(?!\d|[.,]\d)")
_LONGNUM = re.compile(r"(?<![\d.,])\d{9,19}(?!\d|[.,]\d)")


def redact(text):
    """Free text without codes, emails, phones, IC numbers or account numbers. Amounts like RM6,500 survive."""
    if not text:
        return text
    text = _EMAIL.sub("[EMAIL]", text)
    text = _IC.sub("[ID]", text)
    text = _PHONE.sub("[PHONE]", text)
    text = _LONGNUM.sub("[ACCOUNT]", text)
    text = _OTP.sub("[CODE]", text)
    return text


class Tokenizer:
    def __init__(self, folder=None):
        self.folder = pathlib.Path(folder or setting("AUDIT_KEY_DIR", "audit_keys"))
        self.lock = threading.Lock()
        self._key = None
        self._known = set()

    def _load(self):
        if self._key is not None:
            return
        self.folder.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.folder, 0o700)
        except OSError:
            pass
        key_file = self.folder / "reid.key"
        if not key_file.is_file():
            key_file.write_text(secrets.token_hex(32))
            try:
                os.chmod(key_file, 0o600)
            except OSError:
                pass
        self._key = bytes.fromhex(key_file.read_text().strip())
        vault = self.folder / "vault.jsonl"
        if vault.is_file():
            for line in vault.read_text(encoding="utf-8").splitlines():
                try:
                    self._known.add(json.loads(line)["token"])
                except Exception:
                    pass

    def token(self, value, kind="pii"):
        """Same value -> same token, so records can be joined without holding the value."""
        if value is None or value == "":
            return None
        with self.lock:
            self._load()
            digest = hmac.new(self._key, f"{kind}:{value}".encode(), hashlib.sha256).hexdigest()[:16]
            tok = f"tok_{kind}_{digest}"
            if tok not in self._known:
                self._known.add(tok)
                with (self.folder / "vault.jsonl").open("a", encoding="utf-8") as f:
                    f.write(json.dumps({"token": tok, "kind": kind, "value": value}, ensure_ascii=False) + "\n")
            return tok


TOKENS = Tokenizer()
