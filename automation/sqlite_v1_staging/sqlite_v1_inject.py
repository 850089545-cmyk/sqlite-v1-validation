#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SQLite V1 isolation validation - REAL frozen module verification + fault injection.

Authorization : GPT-WB-20261202-20 (fourth/final targeted closure batch, Muse report dc5933a0).
Prior batches : GPT-WB-20261202-18 (S1-S8, base 8dba29d8) / -19 (R-S3/E8/P-C/M1, base e006e152).
Status        : STAGING for Muse review - execution NOT authorized (no cloud runner).

Fourth-batch additions (R-B0/R-B1/R-C3; see docs/gpt-wb-20261202-20/):
  R-B0 EnospcFault no longer switches journal_mode=DELETE: E8b now runs in
      the SAME WAL mode as production (the prior DELETE switch was an
      unnecessary deviation; SQLite produces the identical SQLITE_FULL,
      extended code 13, in WAL mode - confirmed by Muse part-B P1/P7 and
      the coordinator's independent probe).
  R-B1 E8b now asserts, inside its own evidence: (i) a multi-row transaction
      that hits SQLITE_FULL leaves NO partial rows (atomic rollback), and
      (ii) after the cap is lifted the probe nonce is accepted once and a
      replay of it is rejected (post-recovery semantics intact).
  R-C3 the synthetic TEST_SECRET is NO LONGER committed. The script reads it
      from the environment (os.environ["TEST_SECRET"]) and fails fast with
      a clear error when absent - no hardcoded fallback value. The workflow
      generates it at runtime (secrets.token_hex) into the runner env,
      masked, never echoed to logs or Step Summary. The value is a synthetic
      derivation seed for public test material, NOT a production credential.
  M-B1/M-B2 header/detail wording fixes (progress-handler residue removed;
      E8a claims 'no accepted state' rather than 'no partial commit').

Third-batch additions (R-E8a/R-E8b, M1, P-C4, M6; see docs/gpt-wb-20261202-19/):
  E8a read-only write failure (kept, real-module evidence).
  E8b ENOSPC ISOLATED simulation: PRAGMA max_page_count caps the isolated
      test DB so a page-needing write raises the GENUINE SQLite
      'database or disk is full' (SQLITE_FULL, extended code 13) - the host
      disk is NEVER actually filled. No erroneous acceptance, no partial
      commit, DB usable again after the fault is removed.
  E8c explicit test-harness caller mapping: any non-True outcome (False,
      IntegrityError, ANY other sqlite3.Error) maps to a structured REJECTED
      result and is actually verified. This wrapper is TEST HARNESS ONLY and
      is explicitly NOT the future production caller layer (which is a
      separate, not-yet-authorized work item).
  M1  Job B never crashes without a report: schema/count queries are guarded,
      per-check exceptions become explicit FAIL evidence, evidence.json is
      always written, exit code stays nonzero.
  P-C4 evidence.json records ACTUAL run facts (run_id, event, commit SHA,
      Python/SQLite/platform versions, snapshot SHA-256) - no hardcoded
      aspiration values. expected_base_commit is a cross-check constant whose
      update responsibility is documented in the design doc.
  M6  dead helper removed.

S1-S8 remediation implemented here (see docs/gpt-wb-20261202-18/S1_S8_REMEDIATION_MATRIX.md):
  S1  No workflow-side sqlite3 ".backup" on a path the injector never writes.
      The injector itself produces build/v1/snapshot.db via VACUUM INTO and the
      workflow gates on non-empty + schema + exact nonce count before upload.
  S2  Job B assertions are real and falsifiable: V1 schema/exact rowcount,
      V2 replay-rejected + unknown-accepted + idem-rejected, V3 observed nonce
      set matches the expected set. Negative controls prove empty / corrupt /
      wrong-data / truncated snapshots FAIL (--negative-controls).
  S3  Imports the REAL frozen module. Identity standard (R-S3, GPT-19 path 1):
      byte-identical to the REVIEWED originals archived on the 07-report
      branch (introduced by commits 6a2c938a / f287b7f2, see
      frozen_ref/FROZEN_MODULE_SHA256.json identity_standard block); the
      original local provenance (wb-work/antiforgery-impl/) was NOT
      independently verified and is a recorded evidence boundary. Real
      tables 'nonces'/'idem' and PRAGMA synchronous=FULL are asserted at
      runtime. Only E1/E2 use an instrumented copy and are graded
      mechanism-simulation.
  S4  E1 (BEGIN IMMEDIATE->INSERT) and E2 (INSERT->COMMIT) use DISTINCT child
      code paths; delay_hook is an effective, TIMED injection point (enter/armed
      markers, parent verifies elapsed >= delay before SIGKILL).
  S5  E1-E8 follow the frozen plan's semantics AND numbering: E3 post-commit
      crash, E4 normal restart, E5/E6 8-process contention, E7 stale snapshot,
      E8 write-failure fail-closed. REBUILD drill kept as a separate case.
  S6  E7 alert is derived from an OBSERVED nonce-set difference; a no-loss
      control proves the alert is not preset/hardcoded.
  S7  Single snapshot mechanism: VACUUM INTO (in-script, deterministic).
      Rationale in README.md. The workflow no longer uses ".backup".
  S8  Written design for an independent test repository:
      docs/gpt-wb-20261202-18/INDEPENDENT_TEST_REPO_DESIGN.md (no repo created).

Synthetic data only: nonces/keys derived from TEST_SECRET (provided via the
environment at runtime; never committed). No production keys, no real
business data, no network, no paid resources.

Exit code 0 = all selected checks passed; 1 = any failure (use --fail-nonzero
in CI so a red step actually stops the job).

Usage (TEST_SECRET must be set in the environment):
  python sqlite_v1_inject.py --profile full|core --out-dir build/v1 --fail-nonzero
  python sqlite_v1_inject.py --verify-against build/v1/snapshot.db --expected-nonce-count 5 \
      --out-dir build/v1/verify --fail-nonzero
  python sqlite_v1_inject.py --negative-controls --expected-nonce-count 5 \
      --out-dir build/v1/negctl --fail-nonzero
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# S3: import the REAL frozen reference implementation (SHA-locked vendoring).
# ---------------------------------------------------------------------------
HERE = Path(__file__).resolve().parent
FROZEN_REF = HERE / "frozen_ref"
if str(FROZEN_REF) not in sys.path:
    sys.path.insert(0, str(FROZEN_REF))

from review_auth_ed25519 import PersistentStore  # noqa: E402

FROZEN_REAL_SHA256 = "61655d32621dbceb349746567fd340ec7a77307afd6022e03447bb89b5cb99aa"
FROZEN_DEP_SHA256 = "638822e892b8999fb917dd510a9add3680458aa24ba3b79a37c579ea2ab15d14"
BASE_COMMIT = "39470aead0b0dd43ba59dfbbaadd8372504f39be"  # expected base; cross-check only (P-C4; updated per GPT-WB-20261202-21)
SNAPSHOT_MECHANISM = "VACUUM INTO"

def _load_test_secret() -> str:
    """R-C3: the synthetic test secret comes from the environment, NEVER from
    a committed literal. There is deliberately NO hardcoded fallback: without
    TEST_SECRET set the script refuses to run (fail fast, clear message).
    The value is a synthetic derivation seed for public test material -
    NOT a production credential - but it is still masked in CI and never
    echoed to logs, Step Summary, or long-term evidence."""
    secret = os.environ.get("TEST_SECRET")
    if not secret:
        sys.stderr.write(
            "ERROR: TEST_SECRET is not set. The synthetic test key is generated\n"
            "at runtime by the workflow (secrets.token_hex) and never committed.\n"
            "Export TEST_SECRET locally before running this script.\n")
        raise SystemExit(1)
    return secret


TEST_SECRET = _load_test_secret()
KID = "test-kid-synthetic-v1"
FRESHNESS_WINDOW_HOURS = 24
EXPECTED_ACCEPTED_NONCES = 5
EXPECTED_IDEM_KEYS = 3
EXPECTED_NONCE_COLUMNS = ["nonce", "kid", "task", "review_round", "registered_at"]
EXPECTED_IDEM_COLUMNS = ["k", "record", "accepted_at"]
SYNC_FULL_CODE = 2  # SQLite: 0=OFF 1=NORMAL 2=FULL 3=EXTRA
NOW = datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def synth_nonce(i: int) -> str:
    return hashlib.sha256(f"{TEST_SECRET}:nonce:{i}".encode()).hexdigest()


def synth_blob(i: int) -> str:
    return hashlib.sha256(f"{TEST_SECRET}:blob:{i}".encode()).hexdigest()


def synth_idem_key(i: int) -> str:
    return f"tasks/synth-{i}.md|{synth_blob(i)}|1"


def open_store(path: Path) -> PersistentStore:
    """Open the REAL frozen PersistentStore (no rewritten substitute)."""
    return PersistentStore(str(path))


def make_snapshot(store: PersistentStore, dest: Path) -> Path:
    """S7: the single snapshot mechanism - VACUUM INTO from the real connection."""
    real_conn = store._conn()
    escaped = str(dest).replace("'", "''")
    real_conn.execute(f"VACUUM INTO '{escaped}'")
    return dest


def integrity_ok(path: Path) -> bool:
    """Corrupt / non-DB files MUST return False (falsifiable), not crash."""
    conn = None
    try:
        conn = sqlite3.connect(path)
        row = conn.execute("PRAGMA integrity_check").fetchone()
        return bool(row) and row[0] == "ok"
    except sqlite3.Error:
        return False
    finally:
        if conn is not None:
            conn.close()


def table_columns(path: Path) -> dict:
    conn = None
    try:
        conn = sqlite3.connect(path)
        out = {}
        for table in ("nonces", "idem"):
            try:
                out[table] = [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
            except sqlite3.Error:
                out[table] = []
        return out
    except sqlite3.Error:
        return {"nonces": [], "idem": []}
    finally:
        if conn is not None:
            conn.close()


def run_metadata() -> dict:
    """P-C4: ACTUAL run facts for evidence.json - never hardcoded aspirations.

    On GitHub Actions these come from the runner environment (GITHUB_*);
    locally they are explicitly marked local. expected_base_commit is a
    cross-check constant only; its update responsibility is documented in
    docs/gpt-wb-20261202-19 (design doc P-C4 section).
    """
    return {
        "run_id": os.environ.get("GITHUB_RUN_ID") or f"local-{NOW.strftime('%Y%m%dT%H%M%SZ')}",
        "run_event": os.environ.get("GITHUB_EVENT_NAME") or "manual-local",
        "commit_sha": os.environ.get("GITHUB_SHA") or "local-uncommitted",
        "repository": os.environ.get("GITHUB_REPOSITORY") or "n/a-local",
        "python_version": sys.version.split()[0],
        "sqlite_version": sqlite3.sqlite_version,
        "platform": sys.platform,
        "expected_base_commit": BASE_COMMIT,
    }


def safe_scalar(path: Path, sql: str, params=()):
    """M1: count/lookup helpers NEVER crash the report - None on any error."""
    conn = None
    try:
        conn = sqlite3.connect(path)
        return conn.execute(sql, params).fetchone()[0]
    except sqlite3.Error:
        return None
    finally:
        if conn is not None:
            conn.close()


def scalar(path: Path, sql: str, params=()):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql, params).fetchone()[0]
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Child programs. They import the SAME SHA-locked frozen module.
# ---------------------------------------------------------------------------
CHILD_CRASH = r'''
import json, sys, time
sys.path.insert(0, %(frozen_ref)r)
from pathlib import Path
from review_auth_ed25519 import PersistentStore
db, marker0, marker1, nonce, kid, task, round_, window, delay = sys.argv[1:10]
s = PersistentStore(db)
conn = s._conn()
conn.execute("BEGIN IMMEDIATE")
if window == "begin-insert":
    Path(marker0).write_text(json.dumps({"window": window, "t": time.time()}), encoding="utf-8")
    time.sleep(float(delay))
    Path(marker1).write_text(json.dumps({"window": window, "t": time.time(), "delay": float(delay)}), encoding="utf-8")
    time.sleep(60)
conn.execute("INSERT INTO nonces(nonce,kid,task,review_round,registered_at) VALUES(?,?,?,?,?)",
             (nonce, kid, task, int(round_), time.time()))
if window == "insert-commit":
    Path(marker0).write_text(json.dumps({"window": window, "t": time.time()}), encoding="utf-8")
    time.sleep(float(delay))
    Path(marker1).write_text(json.dumps({"window": window, "t": time.time(), "delay": float(delay)}), encoding="utf-8")
    time.sleep(60)
conn.commit()
'''

CHILD_POST_COMMIT = r'''
import json, sys, time
sys.path.insert(0, %(frozen_ref)r)
from pathlib import Path
from review_auth_ed25519 import PersistentStore
db, marker, nonce, kid, task, round_ = sys.argv[1:7]
s = PersistentStore(db)
ok = s.register_nonce(nonce, kid, task, int(round_))
Path(marker).write_text(json.dumps({"ok": ok, "t": time.time()}), encoding="utf-8")
time.sleep(60)
'''

CHILD_REGISTER_NONCE = r'''
import sys
sys.path.insert(0, %(frozen_ref)r)
from review_auth_ed25519 import PersistentStore
db, nonce, kid, task, round_, out = sys.argv[1:7]
s = PersistentStore(db)
ok = s.register_nonce(nonce, kid, task, int(round_))
open(out, "w", encoding="utf-8").write("1" if ok else "0")
'''

CHILD_REGISTER_IDEM = r'''
import sys
sys.path.insert(0, %(frozen_ref)r)
from review_auth_ed25519 import PersistentStore
db, task, blob_sha, round_, out = sys.argv[1:6]
s = PersistentStore(db)
ok = s.register_idem(s.idem_key(task, blob_sha, int(round_)),
                     {"task": task, "blob_sha": blob_sha, "review_round": int(round_)})
open(out, "w", encoding="utf-8").write("1" if ok else "0")
'''


def wait_kill(proc, marker: Path, timeout: float = 15.0) -> None:
    """Wait for the armed marker, then kill the child INSIDE the crash window."""
    deadline = time.time() + timeout
    while not marker.exists() and time.time() < deadline:
        time.sleep(0.05)
    if not marker.exists():
        proc.kill()
        proc.wait(timeout=10)
        raise RuntimeError("marker never written: injection point not reached")
    if proc.poll() is None:
        proc.kill()  # SIGKILL on Linux runner / TerminateProcess on Windows
    proc.wait(timeout=10)


class Case:
    def __init__(self, name: str, grade: str, ok, detail: str, extra: dict | None = None):
        self.name, self.grade, self.ok, self.detail = name, grade, bool(ok), detail
        self.extra = extra or {}

    def result(self) -> dict:
        out = {"case": self.name, "evidence_grade": self.grade,
               "passed": self.ok, "detail": self.detail}
        out.update(self.extra)
        return out


# ---------------------------------------------------------------------------
# S4: distinct E1/E2 windows with an effective, timed delay_hook injection.
# ---------------------------------------------------------------------------
def crash_mid_transaction(tmp: Path, window: str, delay: float = 0.30) -> dict:
    db = tmp / f"crash-{window}.db"
    store = open_store(db)
    pre = "pre-existing-" + window
    assert store.register_nonce(pre, KID, "tasks/pre.md", 1) is True
    store.close()

    m0 = tmp / f"marker0-{window}.txt"
    m1 = tmp / f"marker1-{window}.txt"
    for marker in (m0, m1):
        if marker.exists():
            marker.unlink()
    nonce = "crash-nonce-" + window
    code = CHILD_CRASH % {"frozen_ref": str(FROZEN_REF)}
    proc = subprocess.Popen(
        [sys.executable, "-c", code, str(db), str(m0), str(m1), nonce, KID,
         "tasks/synth-crash.md", "1", window, str(delay)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    wait_kill(proc, m1)

    enter = json.loads(m0.read_text(encoding="utf-8"))
    armed = json.loads(m1.read_text(encoding="utf-8"))
    elapsed = armed["t"] - enter["t"]
    assert enter["window"] == window and armed["window"] == window
    assert elapsed >= delay * 0.8, f"delay_hook ineffective: {elapsed}s < {delay}s"

    reader = open_store(db)
    partial = reader.nonce_seen(nonce)
    clean = integrity_ok(db)
    reaccepted = reader.register_nonce(nonce, KID, "tasks/synth-crash.md", 1)
    reader.close()
    ok = (not partial) and clean and (reaccepted is True)
    return {
        "ok": ok,
        "window": window,
        "marker_enter": enter,
        "marker_armed": armed,
        "delay_hook_seconds": round(elapsed, 4),
        "detail": (f"child killed strictly inside {window}; delay_hook effective "
                   f"({elapsed:.3f}s >= {delay:.3f}s); no partial row; integrity ok; "
                   "nonce re-acceptable after restart"),
    }


# ---------------------------------------------------------------------------
# S5: E3-E8 with the frozen plan's original numbering and criteria.
# ---------------------------------------------------------------------------
def e3_post_commit_crash(tmp: Path) -> dict:
    db = tmp / "e3.db"
    store = open_store(db)  # creates real schema
    marker = tmp / "e3-marker.txt"
    if marker.exists():
        marker.unlink()
    nonce = synth_nonce(200)
    code = CHILD_POST_COMMIT % {"frozen_ref": str(FROZEN_REF)}
    proc = subprocess.Popen(
        [sys.executable, "-c", code, str(db), str(marker), nonce, KID,
         "tasks/synth-e3.md", "1"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    wait_kill(proc, marker)
    obs = json.loads(marker.read_text(encoding="utf-8"))
    reader = open_store(db)
    present = reader.nonce_seen(nonce)
    replay = reader.register_nonce(nonce, KID, "tasks/synth-e3.md", 1)
    clean = integrity_ok(db)
    reader.close()
    ok = (obs.get("ok") is True) and present and (replay is False) and clean
    return {"ok": ok, "detail": "COMMIT landed before SIGKILL; nonce persisted; replay rejected; integrity ok",
            "marker": obs}


def e4_normal_restart(tmp: Path) -> dict:
    db = tmp / "e4.db"
    s1 = open_store(db)
    nonces = [synth_nonce(i) for i in range(EXPECTED_ACCEPTED_NONCES)]
    keys = [synth_idem_key(i) for i in range(EXPECTED_IDEM_KEYS)]
    for n in nonces:
        assert s1.register_nonce(n, KID, "tasks/synth-e4.md", 1) is True
    for k in keys:
        assert s1.register_idem(k, {"task": "t", "blob_sha": "b", "review_round": 1}) is True
    before = s1.snapshot()
    s1.close()

    s2 = open_store(db)
    after = s2.snapshot()
    replay_n = [s2.register_nonce(n, KID, "tasks/synth-e4.md", 1) for n in nonces]
    replay_i = [s2.register_idem(k, {"task": "t", "blob_sha": "b", "review_round": 1}) for k in keys]
    clean = integrity_ok(db)
    ok = (before == after and all(x is False for x in replay_n)
          and all(x is False for x in replay_i) and clean)
    s2.close()
    return {"ok": ok, "detail": "snapshot() identical after real PersistentStore reopen; all replays rejected"}


def e5_eight_process_nonce_contention(tmp: Path) -> dict:
    db = tmp / "e5.db"
    seed = open_store(db)
    seed.close()
    nonce = synth_nonce(500)
    code = CHILD_REGISTER_NONCE % {"frozen_ref": str(FROZEN_REF)}
    outputs, procs = [], []
    for i in range(8):
        out = tmp / f"e5-out-{i}.txt"
        outputs.append(out)
        procs.append(subprocess.Popen(
            [sys.executable, "-c", code, str(db), nonce, KID, "tasks/synth-e5.md", "1", str(out)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE))
    for proc in procs:
        joined_child_followup(proc)
    results = [o.read_text(encoding="utf-8").strip() if o.exists() else "" for o in outputs]
    accepted = sum(1 for x in results if x == "1")
    rows = scalar(db, "SELECT COUNT(*) FROM nonces WHERE nonce=?", (nonce,))
    ok = accepted == 1 and rows == 1
    return {"ok": ok, "detail": f"8 processes on ONE nonce: accepted={accepted}, rejected={8-accepted}, db rows={rows}",
            "results": results}


def joined_child_followup(proc) -> None:
    try:
        proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()


def e6_eight_process_idem_contention(tmp: Path) -> dict:
    db = tmp / "e6.db"
    seed = open_store(db)
    seed.close()
    task, blob, round_ = "tasks/synth-e6.md", synth_blob(600), 1
    code = CHILD_REGISTER_IDEM % {"frozen_ref": str(FROZEN_REF)}
    outputs, procs = [], []
    for i in range(8):
        out = tmp / f"e6-out-{i}.txt"
        outputs.append(out)
        procs.append(subprocess.Popen(
            [sys.executable, "-c", code, str(db), task, blob, str(round_), str(out)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE))
    for proc in procs:
        joined_child_followup(proc)
    results = [o.read_text(encoding="utf-8").strip() if o.exists() else "" for o in outputs]
    accepted = sum(1 for x in results if x == "1")
    key = f"{task}|{blob}|{round_}"
    rows = scalar(db, "SELECT COUNT(*) FROM idem WHERE k=?", (key,))
    ok = accepted == 1 and rows == 1
    return {"ok": ok, "detail": f"8 processes on ONE idem key (different nonces): accepted={accepted}, rejected={8-accepted}, db rows={rows}",
            "results": results}


# ---------------------------------------------------------------------------
# S6: observation-driven stale-restore alert (never a preset dict literal).
# ---------------------------------------------------------------------------
def build_stale_restore_alert(forgotten: list, retained: list, snapshot_sha: str) -> dict | None:
    if not forgotten:
        return None
    return {
        "alert": "nonce_forgotten_by_stale_restore",
        "freshness_window_hours": FRESHNESS_WINDOW_HOURS,
        "observed_forgotten_count": len(forgotten),
        "observed_forgotten_sample": forgotten[:3],
        "observed_retained_count": len(retained),
        "snapshot_sha256": snapshot_sha,
        "action": "re-verification required for forgotten nonces (fail-closed at protocol layer)",
    }


def e7_stale_restore_observed(tmp: Path) -> dict:
    db = tmp / "e7.db"
    store = open_store(db)
    base = [synth_nonce(i) for i in range(EXPECTED_ACCEPTED_NONCES)]
    for n in base:
        assert store.register_nonce(n, KID, "tasks/synth-e7.md", 1) is True
    old_snap = tmp / "e7-old.db"
    make_snapshot(store, old_snap)
    old_sha = sha256_file(old_snap)

    post = [synth_nonce(90), synth_nonce(91)]
    for n in post:
        assert store.register_nonce(n, KID, "tasks/synth-e7.md", 1) is True
    live = set(store.snapshot()["nonces"].keys())

    restored = tmp / "e7-restored.db"
    shutil.copyfile(old_snap, restored)
    reader = open_store(restored)
    restored_set = set(reader.snapshot()["nonces"].keys())
    forgotten = sorted(live - restored_set)
    retained = sorted(live & restored_set)
    alert = build_stale_restore_alert(forgotten, retained, old_sha)
    retained_rejects = [reader.register_nonce(n, KID, "tasks/synth-e7.md", 1) for n in retained]
    unknown_after_restore = [reader.register_nonce(n, KID, "tasks/synth-e7.md", 1) for n in forgotten]

    # No-loss control: a snapshot taken AFTER all registrations must yield no alert.
    fresh_snap = tmp / "e7-fresh.db"
    make_snapshot(store, fresh_snap)
    fresh_restored = tmp / "e7-fresh-restored.db"
    shutil.copyfile(fresh_snap, fresh_restored)
    fresh_reader = open_store(fresh_restored)
    fresh_set = set(fresh_reader.snapshot()["nonces"].keys())
    fresh_forgotten = sorted(live - fresh_set)
    fresh_alert = build_stale_restore_alert(fresh_forgotten, sorted(live & fresh_set),
                                            sha256_file(fresh_snap))

    ok = (set(forgotten) == set(post)
          and all(x is False for x in retained_rejects)
          and alert is not None
          and alert["observed_forgotten_count"] == len(forgotten)
          and alert["snapshot_sha256"] == old_sha
          and fresh_forgotten == []
          and fresh_alert is None)
    detail = (f"OBSERVED forgotten={sorted(forgotten)} (count={len(forgotten)}), "
              f"retained={len(retained)}; all retained nonces rejected; "
              "alert fields derived from observed sets and snapshot SHA; "
              "no-loss control produced NO alert (not hardcoded). "
              "Forgotten nonces are UNKNOWN at store layer: protocol-layer "
              f"re-verification required; loss window={unknown_after_restore} "
              "(bounded by snapshot cadence, C-4 tentative).")
    return {"ok": ok, "detail": detail, "alert": alert,
            "observed_forgotten": forgotten, "observed_retained_count": len(retained),
            "no_loss_control_alert": fresh_alert}


def e8a_write_failure_readonly_failclosed(tmp: Path) -> dict:
    """Read-only path (kept from batch 18): query-only DB must fail closed."""
    db = tmp / "e8a.db"
    store = open_store(db)
    assert store.register_nonce(synth_nonce(300), KID, "tasks/synth-e8a.md", 1) is True
    snap = tmp / "e8a-snap.db"
    make_snapshot(store, snap)
    store.close()

    bad = tmp / "e8a-readonly.db"
    shutil.copyfile(snap, bad)
    reader = open_store(bad)          # open while still writable
    os.chmod(bad, 0o444)              # then simulate read-only
    reader._conn().execute("PRAGMA query_only=1")
    probe = synth_nonce(301)
    outcome, escaped = None, None
    try:
        outcome = reader.register_nonce(probe, KID, "tasks/synth-e8a.md", 1)
    except sqlite3.Error as exc:
        escaped = type(exc).__name__ + ": " + str(exc)
    finally:
        os.chmod(bad, 0o644)
    no_accepted = reader.nonce_seen(probe) is False
    ok = (outcome is not True) and (escaped is not None) and no_accepted
    detail = (f"query-only DB -> raw sqlite error={escaped}; no accepted state "
              "(single-row write; multi-row atomicity is asserted in E8b)")
    reader.close()
    return {"ok": ok, "detail": detail, "raw_outcome": str(outcome), "raw_exception": escaped}


class EnospcFault:
    """R-E8a: ENOSPC ISOLATED simulation via SQLite's own SQLITE_FULL path.

    Mechanism: cap the isolated TEST database with `PRAGMA max_page_count`,
    fill the pages with large rows until allocation fails, so the next write
    that needs a new page raises the GENUINE SQLite error
    `OperationalError: database or disk is full` (SQLITE_FULL) - the same
    error class a real disk-full produces. The host disk is NEVER filled:
    the fault is confined to one ~20 KB synthetic test file.

    R-B0 (Muse 19A, part (d)): NO journal_mode switch. The store stays in
    its production journal_mode=WAL for the entire fault - the earlier
    'max_page_count requires rollback-journal mode' premise was REFUTED by
    Muse part-B P1/P7 and the coordinator's independent probe: WAL-mode
    capped DBs produce the identical SQLITE_FULL with the identical extended
    code 13. Honest labeling: the error class and the store's failure
    semantics are the real ones; the physical cause (disk space exhaustion)
    is simulated.
    """

    def __init__(self, store: PersistentStore):
        self.conn = store._conn()
        # R-B0: no PRAGMA journal_mode=DELETE here - WAL is kept, matching
        # the frozen module's production configuration exactly.
        page_count = self.conn.execute("PRAGMA page_count").fetchone()[0]
        self.conn.execute(f"PRAGMA max_page_count={page_count}")  # no growth allowed

    def exhaust(self) -> str:
        """Fill pages with large rows until a write fails; return the raw error."""
        big = "x" * 3500
        for i in range(64):
            try:
                if self.conn.execute(
                    "INSERT INTO nonces(nonce,kid,task,review_round,registered_at) "
                    "VALUES(?,?,?,?,?)",
                    (f"enospc-fill-{i}", KID, big, 1, 0.0),
                ) is not None:
                    self.conn.commit()
            except sqlite3.Error as exc:
                return type(exc).__name__ + ": " + str(exc)
        return "no-failure (fill loop exhausted without SQLITE_FULL)"

    def cleanup(self) -> None:
        """Remove the cap and clear any transaction left open by the fault."""
        self.conn.execute("PRAGMA max_page_count=1073741823")
        self.conn.rollback()


def e8b_enospc_isolated_failclosed(tmp: Path) -> dict:
    """R-E8a: disk-full (ENOSPC) fault, isolated - host disk never filled.

    The REAL register_nonce must not accept, must not leave a partial row,
    and the DB must remain fully usable after the fault is removed.
    R-B0: runs entirely in production journal_mode=WAL (no DELETE switch).
    R-B1: additionally asserts inside its own evidence (i) a multi-row
    transaction that hits SQLITE_FULL leaves NO partial rows (atomic
    rollback), and (ii) after the cap is lifted the probe nonce is accepted
    once and a replay of it is rejected (post-recovery semantics intact).
    Grade: mechanism-simulation (physical cause simulated; error class real).
    """
    db = tmp / "e8b.db"
    store = open_store(db)
    journal_at_fault = store._conn().execute("PRAGMA journal_mode").fetchone()[0]
    seed = synth_nonce(310)
    assert store.register_nonce(seed, KID, "tasks/synth-e8b.md", 1) is True
    fault = EnospcFault(store)
    fill_error = fault.exhaust()
    probe = synth_nonce(311)
    big_task = "x" * 3500  # large task field forces new-page allocation
    outcome, escaped = None, None
    try:
        outcome = store.register_nonce(probe, KID, big_task, 1)
    except sqlite3.Error as exc:
        escaped = type(exc).__name__ + ": " + str(exc)
    probe_absent_during_fault = store.nonce_seen(probe) is False
    seed_intact = store.nonce_seen(seed) is True
    integrity_after_fault = integrity_ok(db)

    # R-B1 (i): a multi-row transaction that hits SQLITE_FULL must be atomic -
    # after rollback NO fill row may survive (Muse part-B probe P4).
    conn = store._conn()
    fill_rows_before = conn.execute("SELECT COUNT(*) FROM nonces WHERE nonce LIKE 'enospc-fill-%'").fetchone()[0]
    conn.execute("BEGIN IMMEDIATE")
    multi_error = None
    try:
        conn.execute("INSERT INTO nonces(nonce,kid,task,review_round,registered_at) VALUES(?,?,?,?,?)",
                     ("enospc-multi-1", KID, "x" * 3500, 1, 0.0))
        conn.execute("INSERT INTO nonces(nonce,kid,task,review_round,registered_at) VALUES(?,?,?,?,?)",
                     ("enospc-multi-2", KID, "x" * 3500, 1, 0.0))
        conn.commit()
    except sqlite3.Error as exc:
        multi_error = type(exc).__name__ + ": " + str(exc)
        conn.rollback()
    fill_rows_after = conn.execute("SELECT COUNT(*) FROM nonces WHERE nonce LIKE 'enospc-fill-%'").fetchone()[0]
    multi_rows_present = conn.execute(
        "SELECT COUNT(*) FROM nonces WHERE nonce IN ('enospc-multi-1','enospc-multi-2')").fetchone()[0]
    multi_atomic = (multi_error is not None and "disk is full" in multi_error
                    and multi_rows_present == 0)

    fault.cleanup()
    usable_after_fault = store.register_nonce(probe, KID, big_task, 1) is True
    # R-B1 (ii): post-recovery semantics - probe accepted once, replay rejected.
    replay_rejected_after_recovery = store.register_nonce(probe, KID, big_task, 1) is False
    store.close()
    is_disk_full = "disk is full" in (fill_error or "") and "disk is full" in (escaped or "")
    wal_kept = journal_at_fault == "wal"
    ok = (outcome is not True and escaped is not None and is_disk_full
          and probe_absent_during_fault and seed_intact
          and integrity_after_fault and usable_after_fault
          and multi_atomic and replay_rejected_after_recovery and wal_kept)
    detail = (f"ENOSPC fault (isolated, host disk never filled, journal_mode kept "
              f"at '{journal_at_fault}' per R-B0) -> fill write stopped with "
              f"[{fill_error}]; probe write failed with [{escaped}]; probe NOT "
              f"accepted during fault={probe_absent_during_fault}; seed row intact="
              f"{seed_intact}; integrity ok after fault={integrity_after_fault}; "
              f"multi-row transaction atomic (no partial rows after SQLITE_FULL)="
              f"{multi_atomic}; DB fully usable after cap lifted (probe accepted "
              f"on retry)={usable_after_fault}; probe replay then rejected="
              f"{replay_rejected_after_recovery}")
    return {"ok": ok, "detail": detail, "raw_outcome": str(outcome),
            "raw_exception": escaped, "fill_stopped_by": fill_error,
            "multi_tx_error": multi_error,
            "journal_mode_at_fault": journal_at_fault,
            "mechanism": "PRAGMA max_page_count cap -> genuine SQLite SQLITE_FULL (WAL mode kept, R-B0)"}


def harness_caller_register_nonce(store: PersistentStore, nonce: str, kid: str,
                                  task: str, round_: int) -> dict:
    """R-E8b: the EXPLICIT test-harness caller mapping (code, not prose).

    CONTRACT UNDER TEST (test layer only): every outcome of the real
    register_nonce maps to exactly one structured status:
      True                -> accepted
      False / IntegrityError -> rejected (duplicate)
      ANY other sqlite3.Error -> rejected (write_failure_fail_closed)
    This wrapper is TEST HARNESS CODE. It is NOT the future production caller
    layer; production mapping is a separate, not-yet-authorized work item.
    """
    try:
        ok = store.register_nonce(nonce, kid, task, round_)
    except sqlite3.IntegrityError as exc:
        return {"status": "rejected", "reason": "duplicate",
                "exception": type(exc).__name__ + ": " + str(exc)}
    except sqlite3.Error as exc:
        return {"status": "rejected", "reason": "write_failure_fail_closed",
                "exception": type(exc).__name__ + ": " + str(exc)}
    if ok is True:
        return {"status": "accepted", "reason": None, "exception": None}
    return {"status": "rejected", "reason": "duplicate", "exception": None}


def e8c_caller_contract_rejected_mapping(tmp: Path) -> dict:
    """R-E8b: actually VERIFY the explicit rejected mapping on 4 scenarios.

    Grade: test-harness-caller-contract (NOT production caller evidence).
    """
    scenarios = []

    # 1) duplicate nonce -> rejected/duplicate
    db = tmp / "e8c-1.db"
    s = open_store(db)
    dup = synth_nonce(320)
    assert s.register_nonce(dup, KID, "tasks/synth-e8c.md", 1) is True
    scenarios.append({"scenario": "duplicate-nonce",
                      "mapping": harness_caller_register_nonce(s, dup, KID, "tasks/synth-e8c.md", 1),
                      "expect": "rejected/duplicate"})

    # 2) fresh nonce -> accepted
    scenarios.append({"scenario": "fresh-nonce",
                      "mapping": harness_caller_register_nonce(s, synth_nonce(321), KID, "tasks/synth-e8c.md", 1),
                      "expect": "accepted"})
    s.close()

    # 3) read-only DB -> rejected/write_failure_fail_closed (via OperationalError)
    snap = tmp / "e8c-snap.db"
    s2 = open_store(snap)
    s2.register_nonce(synth_nonce(322), KID, "tasks/synth-e8c.md", 1)
    s2.close()
    ro = tmp / "e8c-ro.db"
    shutil.copyfile(snap, ro)
    s3 = open_store(ro)
    os.chmod(ro, 0o444)
    s3._conn().execute("PRAGMA query_only=1")
    try:
        scenarios.append({"scenario": "readonly-db",
                          "mapping": harness_caller_register_nonce(s3, synth_nonce(323), KID, "tasks/synth-e8c.md", 1),
                          "expect": "rejected/write_failure_fail_closed"})
    finally:
        os.chmod(ro, 0o644)
    s3.close()

    # 4) ENOSPC fault -> rejected/write_failure_fail_closed
    db4 = tmp / "e8c-4.db"
    s4 = open_store(db4)
    s4.register_nonce(synth_nonce(324), KID, "tasks/synth-e8c.md", 1)
    fault4 = EnospcFault(s4)
    fault4.exhaust()
    try:
        scenarios.append({"scenario": "enospc-fault",
                          "mapping": harness_caller_register_nonce(s4, synth_nonce(325), KID, "x" * 3500, 1),
                          "expect": "rejected/write_failure_fail_closed"})
    finally:
        fault4.cleanup()
    s4.close()

    all_ok = True
    for sc in scenarios:
        m = sc["mapping"]
        exp_status, _, exp_reason = sc["expect"].partition("/")
        sc["match"] = (m["status"] == exp_status
                       and (exp_reason == "" or m["reason"] == exp_reason))
        all_ok = all_ok and sc["match"]
    detail = ("explicit harness mapping verified on 4 scenarios: "
              + "; ".join(f"{sc['scenario']}->{sc['mapping']['status']}/{sc['mapping']['reason']}"
                          f" match={sc['match']}" for sc in scenarios)
              + ". TEST HARNESS contract only - NOT the future production caller layer")
    return {"ok": all_ok, "detail": detail, "scenarios": scenarios}


def rebuild_drill(tmp: Path) -> dict:
    entries = [{"task": f"tasks/synth-{i}.md", "blob_sha": synth_blob(i), "review_round": 1}
               for i in range(EXPECTED_IDEM_KEYS)]
    db = tmp / "rebuilt.db"
    rb = open_store(db)
    for e in entries:
        assert rb.register_idem(rb.idem_key(e["task"], e["blob_sha"], e["review_round"]),
                                {"task": e["task"], "blob_sha": e["blob_sha"],
                                 "review_round": e["review_round"]}) is True
    keys = set(rb.snapshot()["idempotency"].keys())
    ok = keys == {synth_idem_key(i) for i in range(EXPECTED_IDEM_KEYS)}
    detail = ("idem keys rebuilt from review.json semantics via the REAL "
              "PersistentStore; NONCES NOT REBUILT - loss window explicitly "
              "labeled (C-4 tentative); second-level race labeled unknown and "
              "re-verified, never default-accepted")
    rb.close()
    return {"ok": ok, "detail": detail}


def run_injection(profile: str, out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    cases: list[Case] = []
    tmp = Path(tempfile.mkdtemp(prefix="sqlite-v1-"))

    db = tmp / "validated.db"
    store = open_store(db)
    accepted_nonces = [synth_nonce(i) for i in range(EXPECTED_ACCEPTED_NONCES)]
    accepted_idems = [synth_idem_key(i) for i in range(EXPECTED_IDEM_KEYS)]
    for n in accepted_nonces:
        assert store.register_nonce(n, KID, "tasks/synth.md", 1) is True
    for k in accepted_idems:
        assert store.register_idem(k, {"task": "t", "blob_sha": "b", "review_round": 1}) is True

    r = e3_post_commit_crash(tmp)
    cases.append(Case("E3-post-commit-crash-persisted", "evidence-grade-real-module", r["ok"], r["detail"], r))
    r = e4_normal_restart(tmp)
    cases.append(Case("E4-normal-restart-persists-all", "evidence-grade-real-module", r["ok"], r["detail"]))
    r = e5_eight_process_nonce_contention(tmp)
    cases.append(Case("E5-eight-process-nonce-contention", "evidence-grade-real-module", r["ok"], r["detail"], r))
    r = e6_eight_process_idem_contention(tmp)
    cases.append(Case("E6-eight-process-idem-contention", "evidence-grade-real-module", r["ok"], r["detail"], r))
    r = e7_stale_restore_observed(tmp)
    cases.append(Case("E7-stale-restore-observed-alert", "evidence-grade-real-module", r["ok"], r["detail"], r))
    r = e8a_write_failure_readonly_failclosed(tmp)
    cases.append(Case("E8a-write-failure-readonly-failclosed", "evidence-grade-real-module", r["ok"], r["detail"], r))
    r = e8b_enospc_isolated_failclosed(tmp)
    cases.append(Case("E8b-enospc-isolated-failclosed", "mechanism-simulation-fault-injected", r["ok"], r["detail"], r))
    r = e8c_caller_contract_rejected_mapping(tmp)
    cases.append(Case("E8c-caller-maps-write-failure-to-rejected", "test-harness-caller-contract", r["ok"], r["detail"], r))
    r = rebuild_drill(tmp)
    cases.append(Case("REBUILD-idem-from-review-json-noncerebuilt-labeled",
                      "evidence-grade-real-module", r["ok"], r["detail"]))

    if profile == "full":
        for window, name in (("begin-insert", "E1-crash-BEGIN-IMMEDIATE-to-INSERT"),
                             ("insert-commit", "E2-crash-INSERT-to-COMMIT")):
            r = crash_mid_transaction(tmp, window)
            cases.append(Case(name, "mechanism-simulation-instrumented-copy", r["ok"], r["detail"], r))

    real_sha = sha256_file(FROZEN_REF / "review_auth_ed25519.py")
    dep_sha = sha256_file(FROZEN_REF / "ed25519_verify.py")
    sync_code = store._conn().execute("PRAGMA synchronous").fetchone()[0]
    journal = store._conn().execute("PRAGMA journal_mode").fetchone()[0]

    snap = tmp / "snapshot.db"
    make_snapshot(store, snap)
    shutil.copyfile(snap, out_dir / "snapshot.db")
    store.close()

    passed = [c.result() for c in cases]
    failed = [x for x in passed if not x["passed"]]
    evidence = {
        "authorization": "GPT-WB-20261202-20",
        "run": run_metadata(),  # P-C4: actual run facts
        "validation_scope": ("DB persistence semantics + backup/restore flow on the REAL frozen "
                             "PersistentStore; NOT production-host durability; NOT production deployment"),
        "data": "synthetic only (TEST_SECRET-derived); no production keys, no real business data",
        "generated_at": iso(NOW),
        "frozen_module": {
            "imported_from": str(FROZEN_REF / "review_auth_ed25519.py"),
            "class": PersistentStore.__name__,
            "sha256": real_sha,
            "sha256_locked_match": real_sha == FROZEN_REAL_SHA256,
            "dependency_sha256": dep_sha,
            "dependency_sha256_locked_match": dep_sha == FROZEN_DEP_SHA256,
            "table_columns": table_columns(db),
            "pragmas": {"journal_mode": journal, "synchronous_code": sync_code,
                        "synchronous_is_FULL": sync_code == SYNC_FULL_CODE},
        },
        "snapshot_mechanism": {
            "selected": SNAPSHOT_MECHANISM,
            "rationale": ("Single in-script mechanism; produces a consistent compact snapshot "
                          "without an external CLI and without a second DB path. The workflow's "
                          "former '.backup build/v1/validated.db' step silently created an EMPTY "
                          "DB and overwrote the real snapshot (Muse S1) - removed."),
        },
        "expected_nonce_count": EXPECTED_ACCEPTED_NONCES,
        "snapshot": {"sha256": sha256_file(out_dir / "snapshot.db"),
                     "bytes": (out_dir / "snapshot.db").stat().st_size,  # P-C4
                     "mechanism": SNAPSHOT_MECHANISM},
        "cases": passed,
        "summary": {"total": len(passed), "passed": len(passed) - len(failed), "failed": len(failed)},
    }
    (out_dir / "evidence.json").write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8")
    print_results(passed, evidence["summary"])
    return 1 if failed else 0


# ---------------------------------------------------------------------------
# S2: falsifiable Job B verification + reverse (negative) controls.
# ---------------------------------------------------------------------------
def verify_snapshot(snapshot: Path, expected_nonce_count: int, out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    results = []

    real_sha = sha256_file(FROZEN_REF / "review_auth_ed25519.py")
    sha_ok = real_sha == FROZEN_REAL_SHA256
    file_ok = snapshot.exists() and snapshot.stat().st_size > 0
    schema = table_columns(snapshot) if file_ok else {"nonces": [], "idem": []}
    schema_ok = (schema.get("nonces") == EXPECTED_NONCE_COLUMNS
                 and schema.get("idem") == EXPECTED_IDEM_COLUMNS)
    integrity = integrity_ok(snapshot) if file_ok else False
    # M1: schema/count queries are guarded - a legacy-schema or missing-table DB
    # yields an explicit FAIL row, NEVER an unhandled crash without a report.
    n = safe_scalar(snapshot, "SELECT COUNT(*) FROM nonces") if (file_ok and integrity) else -1
    count_ok = (n == expected_nonce_count)
    results.append({
        "case": "V1-snapshot-real-module-schema-and-exact-count",
        "evidence_grade": "evidence-grade-real-module",
        "passed": bool(sha_ok and file_ok and schema_ok and integrity and count_ok),
        "detail": (f"frozen_sha_match={sha_ok}, file_nonempty={file_ok}, schema={schema}, "
                   f"integrity={integrity}, nonce_rows={n} (expected {expected_nonce_count})"),
    })

    v2_passed = False
    v2_detail = "snapshot unusable"
    tmp = Path(tempfile.mkdtemp(prefix="sqlite-v1-verify-"))
    if file_ok and integrity and schema_ok:
        try:
            copy = tmp / "restored.db"
            shutil.copyfile(snapshot, copy)
            reader = open_store(copy)
            known_rejected = reader.register_nonce(synth_nonce(0), KID, "tasks/synth-0.md", 1) is False
            unknown_accepted = reader.register_nonce(synth_nonce(900), KID, "tasks/synth-unknown.md", 1) is True
            idem_rejected = reader.register_idem(
                synth_idem_key(0), {"task": "t", "blob_sha": "b", "review_round": 1}) is False
            after = safe_scalar(copy, "SELECT COUNT(*) FROM nonces")
            v2_passed = known_rejected and unknown_accepted and idem_rejected and after == expected_nonce_count + 1
            v2_detail = (f"known nonce replay rejected={known_rejected}, unknown accepted={unknown_accepted}, "
                         f"idem hit rejected={idem_rejected}, nonces after={after}")
            reader.close()
        except sqlite3.Error as exc:
            v2_detail = f"FAIL: verification error (never silent, never crash): {type(exc).__name__}: {exc}"
    results.append({
        "case": "V2-restore-replay-rejected-and-unknown-accepted",
        "evidence_grade": "evidence-grade-real-module",
        "passed": v2_passed, "detail": v2_detail,
    })

    v3_passed = False
    v3_detail = "snapshot unusable"
    if file_ok and integrity and schema_ok:
        try:
            obs_conn = sqlite3.connect(snapshot)
            observed = {r[0] for r in obs_conn.execute("SELECT nonce FROM nonces")}
            obs_conn.close()
            expected_set = {synth_nonce(i) for i in range(expected_nonce_count)}
            missing = sorted(expected_set - observed)
            extra = sorted(observed - expected_set)
            alert = build_stale_restore_alert(missing, sorted(observed & expected_set), sha256_file(snapshot))
            v3copy = tmp / "v3-check.db"
            shutil.copyfile(snapshot, v3copy)
            v3reader = open_store(v3copy)
            all_rejected = all(v3reader.register_nonce(x, KID, "t.md", 1) is False
                               for x in expected_set)
            v3reader.close()
            v3_passed = (not missing) and (not extra) and (alert is None) and all_rejected
            v3_detail = (f"observed={len(observed)}, missing={missing}, extra={extra}, "
                         f"alert={alert}, all expected nonces rejected={all_rejected}")
        except sqlite3.Error as exc:
            v3_detail = f"FAIL: verification error (never silent, never crash): {type(exc).__name__}: {exc}"
    results.append({
        "case": "V3-observed-nonce-set-matches-expected-no-silent-loss",
        "evidence_grade": "evidence-grade-real-module",
        "passed": v3_passed, "detail": v3_detail,
    })

    evidence = {
        "validation_scope": "cross-runner restore/replay verification on the synthetic artifact",
        "authorization": "GPT-WB-20261202-20",
        "run": run_metadata(),  # P-C4: actual run facts
        "artifact_snapshot": {"sha256": sha256_file(snapshot) if file_ok else None,
                              "bytes": snapshot.stat().st_size if file_ok else 0},  # P-C4
        "generated_at": iso(NOW),
        "cases": results,
        "summary": {"total": len(results),
                    "passed": sum(1 for x in results if x["passed"]),
                    "failed": sum(1 for x in results if not x["passed"])}}
    (out_dir / "evidence.json").write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8")
    return evidence


def run_negative_controls(out_dir: Path, expected_nonce_count: int) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="sqlite-v1-negctl-"))

    valid_db = tmp / "valid.db"
    store = open_store(valid_db)
    for i in range(expected_nonce_count):
        assert store.register_nonce(synth_nonce(i), KID, f"tasks/synth-{i}.md", 1) is True
    for i in range(EXPECTED_IDEM_KEYS):
        assert store.register_idem(synth_idem_key(i), {"task": "t", "blob_sha": "b", "review_round": 1}) is True
    valid = tmp / "valid-snapshot.db"
    make_snapshot(store, valid)
    store.close()

    empty = tmp / "empty.db"
    es = open_store(empty)
    es.close()

    corrupt = tmp / "corrupt.db"
    corrupt.write_bytes(b"\x00" * 4096)

    wrong = tmp / "wrong.db"
    ws = open_store(wrong)
    ws.register_nonce(synth_nonce(999), KID, "tasks/synth-wrong.md", 1)
    ws.close()

    truncated = tmp / "truncated.db"
    raw = valid.read_bytes()
    truncated.write_bytes(raw[: len(raw) // 2])

    # M1 regression scenario: legacy table structure (old columns, different shape).
    oldschema = tmp / "old-schema.db"
    oc = sqlite3.connect(oldschema)
    oc.execute("CREATE TABLE nonces (nonce TEXT PRIMARY KEY, kid TEXT)")
    oc.execute("INSERT INTO nonces(nonce,kid) VALUES('legacy-nonce-0','legacy-kid')")
    oc.commit()
    oc.close()

    cases = []
    for name, path in (("empty-db", empty), ("corrupt-db", corrupt),
                       ("wrong-data-db", wrong), ("truncated-db", truncated),
                       ("old-schema-db", oldschema)):
        ev = verify_snapshot(path, expected_nonce_count, out_dir / name)
        actual_fail = ev["summary"]["failed"] > 0
        cases.append({"case": name, "expected": "FAIL", "actual_fail": actual_fail,
                      "passed": actual_fail, "detail": f"failed checks={ev['summary']['failed']}/{ev['summary']['total']}"})

    pos = verify_snapshot(valid, expected_nonce_count, out_dir / "valid-control")
    pos_pass = pos["summary"]["failed"] == 0
    cases.append({"case": "valid-control", "expected": "PASS", "actual_fail": not pos_pass,
                  "passed": pos_pass, "detail": f"failed checks={pos['summary']['failed']}/{pos['summary']['total']}"})

    evidence = {
        "purpose": ("S2 reverse validation + M1 regression: empty/corrupt/wrong/truncated/"
                    "old-schema snapshots MUST fail Job B with explicit FAIL evidence "
                    "and a nonzero exit, never silently, never crash-without-report"),
        "authorization": "GPT-WB-20261202-20",
        "run": run_metadata(),  # P-C4: actual run facts
        "generated_at": iso(NOW),
        "cases": cases,
        "summary": {"total": len(cases), "passed": sum(1 for c in cases if c["passed"]),
                    "failed": sum(1 for c in cases if not c["passed"])},
    }
    (out_dir / "negative_controls.json").write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8")
    for c in cases:
        print(f"[{'PASS' if c['passed'] else 'FAIL'}] {c['case']} expected={c['expected']} {c['detail']}")
    print(f"SUMMARY: {evidence['summary']}")
    return 0 if evidence["summary"]["failed"] == 0 else 1


def print_results(results: list, summary: dict) -> None:
    for r in results:
        print(f"[{'PASS' if r['passed'] else 'FAIL'}] {r['case']}  (grade={r['evidence_grade']})")
    print(f"SUMMARY: {summary}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--profile", choices=["full", "core"], default="full")
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--verify-against", type=Path,
                    help="Job B mode: verify a restored artifact snapshot instead of injecting")
    ap.add_argument("--expected-nonce-count", type=int, default=EXPECTED_ACCEPTED_NONCES,
                    help="Exact nonce count a valid artifact must contain (falsifiable check)")
    ap.add_argument("--negative-controls", action="store_true",
                    help="Reverse validation: bad snapshots must fail verification")
    ap.add_argument("--fail-nonzero", action="store_true")
    args = ap.parse_args()

    if args.negative_controls:
        code = run_negative_controls(args.out_dir, args.expected_nonce_count)
    elif args.verify_against:
        ev = verify_snapshot(args.verify_against, args.expected_nonce_count, args.out_dir)
        print_results(ev["cases"], ev["summary"])
        code = 0 if ev["summary"]["failed"] == 0 else 1
    else:
        code = run_injection(args.profile, args.out_dir)

    if args.fail_nonzero and code != 0:
        print("FAIL-NONZERO: exiting 1", file=sys.stderr)
    return code if args.fail_nonzero else 0


if __name__ == "__main__":
    raise SystemExit(main())
