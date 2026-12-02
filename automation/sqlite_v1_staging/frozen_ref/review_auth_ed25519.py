"""Ed25519 receiving end for the four-layer anti-forgery protocol (v1.1).

Isolated reference implementation by WorkBuddy for the GPT-WB-20261202-07 task.
No production keys are generated or embedded; all keys here are test-only and
passed in by the caller. Protocol is NOT redesigned: field set, canonical JSON
rules, verification order, freshness window, nonce registry and idempotency
keys follow ANTIFORGERY_HANDOVER_PACKAGE.md v1.1.

Layers:
  L1 transport auth (sender allowlist / DKIM) is out of scope of this module
     (mail-reading side); a hook is provided for the caller.
  L2 content signature: Ed25519 (preferred) and HMAC-SHA256 (fallback).
  L3 result digest binding: result_sha256 over exact bytes of result file.
  L4 anti-replay: 24h freshness window, nonce registry, idempotency key store.

Persistence: nonce registry and idempotency store are backed by SQLite
(WAL + synchronous=FULL + PRIMARY KEY + BEGIN IMMEDIATE transactions), so
state survives restart, concurrent access and abnormal interruption, with a
nonce/idempotency key registered exactly once across instances.
"""

import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
import threading
import time
import uuid

import ed25519_verify as ev

FRESHNESS_SECONDS = 24 * 3600
FUTURE_TOLERANCE_SECONDS = 300
REQUIRED_FIELDS = {
    "protocol_version", "kid", "task", "blob_sha", "result_path",
    "result_sha256", "review_round", "verdict", "verdict_notes",
    "review_record", "worker", "run_id", "issued_at", "nonce",
}
ACCEPTED_VERDICTS = {"reviewed", "returned_for_fix", "escalated"}


def canonical_json(data):
    """Section 4 canonical bytes: sorted keys, compact separators, UTF-8, no newline."""
    clean = {k: v for k, v in data.items() if k != "signature"}
    return json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def parse_iso8601_utc(s):
    """Parse UTC ISO 8601 like 2026-12-02T03:22:00Z -> epoch seconds."""
    if not isinstance(s, str) or not s.endswith("Z"):
        raise ValueError("issued_at must be UTC ISO8601 ending in Z")
    import datetime
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()


class PersistentStore:
    """SQLite-backed registry: crash-safe, concurrency-safe across instances.

    Uses sqlite3 transactions with PRIMARY KEY uniqueness so that, across
    processes/threads and after an abrupt interruption, a nonce or idempotency
    key is registered exactly once. WAL journaling keeps readers non-blocking
    and the database consistent after a crash. No partial writes are possible.
    """

    def __init__(self, path):
        self.path = path
        d = os.path.dirname(os.path.abspath(path))
        if d and not os.path.exists(d):
            os.makedirs(d, exist_ok=True)
        self._local = threading.local()
        conn = self._conn()
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS nonces "
            "(nonce TEXT PRIMARY KEY, kid TEXT, task TEXT, review_round INTEGER, registered_at REAL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS idem "
            "(k TEXT PRIMARY KEY, record TEXT, accepted_at REAL)"
        )
        conn.commit()

    def _conn(self):
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
            c.row_factory = sqlite3.Row
            self._local.conn = c
        return c

    def nonce_seen(self, nonce):
        cur = self._conn().execute("SELECT 1 FROM nonces WHERE nonce=?", (nonce,))
        return cur.fetchone() is not None

    def register_nonce(self, nonce, kid, task, round_):
        conn = self._conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO nonces(nonce,kid,task,review_round,registered_at) VALUES(?,?,?,?,?)",
                (nonce, kid, task, round_, time.time()),
            )
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            conn.rollback()
            return False

    def idem_key(self, task, blob_sha, review_round):
        return f"{task}|{blob_sha}|{review_round}"

    def idem_seen(self, key):
        cur = self._conn().execute("SELECT 1 FROM idem WHERE k=?", (key,))
        return cur.fetchone() is not None

    def register_idem(self, key, record):
        conn = self._conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO idem(k,record,accepted_at) VALUES(?,?,?)",
                (key, json.dumps(record, sort_keys=True, ensure_ascii=False), time.time()),
            )
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            conn.rollback()
            return False

    def snapshot(self):
        conn = self._conn()
        nonces = {r["nonce"]: dict(r) for r in conn.execute("SELECT * FROM nonces")}
        idem = {r["k"]: json.loads(r["record"]) for r in conn.execute("SELECT k,record FROM idem")}
        return {"nonces": nonces, "idempotency": idem, "processed": list(idem.values())}

    def close(self):
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None


class ReviewVerifier:
    """Verify an incoming review message per protocol v1.1 verification order."""

    def __init__(self, keyring, store, trusted_senders=None, result_resolver=None, now_fn=None):
        # keyring: {kid: {"alg": "ed25519"|"hmac", "pubkey": bytes32, "secret": bytes}}
        self.keyring = keyring
        self.store = store
        self.trusted_senders = set(trusted_senders or [])
        self.result_resolver = result_resolver  # callable(result_path) -> bytes or None
        self.now_fn = now_fn or time.time

    def verify(self, payload, signature_hex, sender=None, result_bytes=None, raw_body=None):
        """Return (ok: bool, reason: str). Does not trigger any business action."""
        # L1 hook: sender allowlist (DKIM/SPF/DMARC handled by mail reader)
        if self.trusted_senders and sender not in self.trusted_senders:
            return False, "L1 sender not in allowlist"

        # structural checks
        if not isinstance(payload, dict):
            return False, "payload not object"
        missing = REQUIRED_FIELDS - set(payload.keys())
        if missing:
            return False, "missing fields: " + ",".join(sorted(missing))
        if str(payload.get("protocol_version")) != "1":
            return False, "bad protocol_version"
        if payload.get("verdict") not in ACCEPTED_VERDICTS:
            return False, "bad verdict"
        kid = payload.get("kid")
        key = self.keyring.get(kid)
        if key is None:
            return False, "unknown kid"

        # L2 signature verification (before any freshness/nonce side effects)
        try:
            sig = bytes.fromhex(signature_hex)
        except (ValueError, TypeError):
            return False, "signature not hex"
        canon = canonical_json(payload)
        alg = key["alg"]
        if alg == "ed25519":
            sig_ok = ev.verify(sig, canon, key["pubkey"])
        elif alg == "hmac":
            expected = hmac.new(key["secret"], canon, hashlib.sha256).hexdigest()
            sig_ok = hmac.compare_digest(sig.hex(), expected)
        else:
            return False, "unknown alg"
        if not sig_ok:
            return False, "L2 signature invalid"

        # human-readable / machine-readable consistency: raw body must contain
        # the exact verdict text when supplied (proto section 2.2).
        if raw_body is not None and payload["verdict"] not in raw_body:
            return False, "L2 summary/payload mismatch"

        # freshness window (24h, +5min future tolerance)
        try:
            issued = parse_iso8601_utc(payload["issued_at"])
        except Exception:
            return False, "bad issued_at"
        now = self.now_fn()
        if issued > now + FUTURE_TOLERANCE_SECONDS:
            return False, "issued_at in future beyond tolerance"
        if now - issued > FRESHNESS_SECONDS:
            return False, "message expired (>24h)"

        # L4 nonce (anti-replay)
        nonce = payload["nonce"]
        try:
            uuid.UUID(nonce)
        except (ValueError, AttributeError, TypeError):
            return False, "nonce not UUID v4 format"
        if self.store.nonce_seen(nonce):
            return False, "L4 nonce replay"
        if not self.store.register_nonce(nonce, kid, payload["task"], payload["review_round"]):
            return False, "L4 nonce replay (race)"

        # L3 result digest binding
        if result_bytes is None and self.result_resolver is not None:
            result_bytes = self.result_resolver(payload["result_path"])
        if result_bytes is None:
            return False, "L3 result bytes unavailable"
        actual = hashlib.sha256(result_bytes).hexdigest()
        if actual != payload["result_sha256"]:
            return False, "L3 result digest mismatch"

        # idempotency: same (task, blob_sha, round) accepted once
        idem = self.store.idem_key(payload["task"], payload["blob_sha"], payload["review_round"])
        if self.store.idem_seen(idem):
            return False, "L4 idempotency duplicate"
        record = {
            "task": payload["task"], "blob_sha": payload["blob_sha"],
            "review_round": payload["review_round"], "verdict": payload["verdict"],
            "nonce": nonce, "kid": kid, "accepted_at": now,
        }
        if not self.store.register_idem(idem, record):
            return False, "L4 idempotency duplicate (race)"

        return True, "accepted"
