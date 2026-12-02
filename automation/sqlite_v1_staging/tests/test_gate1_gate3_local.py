#!/usr/bin/env python3
"""Local REAL-execution harness for Gate 1 (D-C1-1) and Gate 3 (D-C1-2).

Authorization: GPT-WB-20261202-21 (Muse final report 746401e9, blocking items
D-C1-1 / D-C1-2). This harness ACTUALLY EXECUTES:

  (1) Gate 1 -- automation/sqlite_v1_staging/gate1_source_run_check.py,
      the exact helper the cross-run retrieval workflow invokes, against
      SYNTHETIC API samples whose structure matches the REAL GitHub API:
        - single-run endpoint response: field set taken verbatim from the
          live response of run 46797978007 (repo 850089545-cmyk/AIteam20261129,
          fetched 2026-12-02T04:1xZ; that response contains NO artifacts_count
          field - the root cause of D-C1-1);
        - artifacts-list endpoint response: top-level {total_count, artifacts[]}
          with artifact objects containing id / name / size_in_bytes / url /
          archive_download_url / expired / created_at / updated_at / expires_at
          / digest / workflow_run{id, repository_id, head_repository_id,
          head_branch, head_sha}, per the live API and the docs.github.com
          2022-11-28 schema (verified 2026-12-02).
      Positive AND negative scenarios are executed; exit codes are asserted.

  (2) Gate 3 / Job B -- the EXACT shell checksum commands from the two
      staging workflows, executed against a locally simulated flat artifact
      layout (pass / tampered / missing), plus a demonstration that the OLD
      build/v1-prefixed manifest genuinely failed on the flat layout (the
      D-C1-2 defect being fixed).

HONEST LABELING: these are LOCAL gate executions against synthetic samples.
They are NOT a cloud / GitHub Actions verification. No workflow run was
triggered. Cloud execution remains unauthorized and is labeled as such
wherever this evidence is cited.

Usage:  python automation/sqlite_v1_staging/tests/test_gate1_gate3_local.py \
            [--out-json PATH]
Exit 0 iff every scenario matches its expected outcome.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
STAGING = HERE.parent
GATE1 = STAGING / "gate1_source_run_check.py"

# Real API field set (single-run endpoint, run 46797978007, 2026-12-02).
# NOTE: deliberately NO "artifacts_count" key anywhere in this template.
RUN_META_FIELDS = [
    "actor", "artifacts_url", "cancel_url", "check_suite_id",
    "check_suite_node_id", "check_suite_url", "conclusion", "created_at",
    "display_title", "event", "head_branch", "head_commit", "head_repository",
    "head_sha", "html_url", "id", "jobs_url", "logs_url", "name", "node_id",
    "path", "previous_attempt_url", "pull_requests", "referenced_workflows",
    "repository", "rerun_url", "run_attempt", "run_number", "run_started_at",
    "status", "triggering_actor", "updated_at", "url", "workflow_id",
    "workflow_url",
]

SOURCE_RUN_ID = 46803951244          # synthetic source run id (real shape, synthetic mapping)
EXPECTED_HEAD_SHA = "39470aead0b0dd43ba59dfbbaadd8372504f39be"
ARTIFACT_NAME = "sqlite-v1-synthetic-artifacts"
WORKFLOW_NAME = "sqlite-v1-validation (isolated, manual only)"


def build_run_meta(*, conclusion="success", head_sha=EXPECTED_HEAD_SHA,
                   name=WORKFLOW_NAME) -> dict:
    meta = {f: None for f in RUN_META_FIELDS}
    meta.update({
        "id": SOURCE_RUN_ID,
        "name": name,
        "status": "completed",
        "conclusion": conclusion,
        "head_sha": head_sha,
        "event": "workflow_dispatch",
        "path": ".github/workflows/sqlite-v1-validation.yml",
        "workflow_id": 987654321,
        "artifacts_url": f"https://api.github.com/repos/o/r/actions/runs/{SOURCE_RUN_ID}/artifacts",
    })
    return meta


def build_artifacts_list(*, total_count=1, name=ARTIFACT_NAME, expired=False,
                         workflow_run_id=SOURCE_RUN_ID,
                         include_workflow_run=True) -> dict:
    art = {
        "id": 424242,
        "node_id": "MDg6QXJ0aWZhY3Q0MjQyNDI=",
        "name": name,
        "size_in_bytes": 20480 + 128,
        "url": f"https://api.github.com/repos/o/r/actions/artifacts/424242",
        "archive_download_url": f"https://api.github.com/repos/o/r/actions/artifacts/424242/zip",
        "expired": expired,
        "created_at": "2026-12-01T03:40:00Z",
        "updated_at": "2026-12-01T03:41:00Z",
        "expires_at": "2026-12-08T03:40:00Z",
        "digest": "sha256:" + "a1" * 32,
    }
    if include_workflow_run:
        art["workflow_run"] = {
            "id": workflow_run_id,
            "repository_id": 987654321,
            "head_repository_id": 987654321,
            "head_branch": "automation/v24-review-integration",
            "head_sha": EXPECTED_HEAD_SHA,
        }
    return {"total_count": total_count, "artifacts": [art] if total_count >= 1 else []}


def run_gate1(run_meta, artifacts_list, *, expected_head_sha=EXPECTED_HEAD_SHA,
              artifact_name=ARTIFACT_NAME, source_run_id=str(SOURCE_RUN_ID),
              expected_workflow_name=WORKFLOW_NAME,
              omit_workflow_name_arg=False) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as td:
        mpath = os.path.join(td, "meta.json")
        apath = os.path.join(td, "artifacts.json")
        Path(mpath).write_text(json.dumps(run_meta), encoding="utf-8")
        Path(apath).write_text(json.dumps(artifacts_list), encoding="utf-8")
        argv = [sys.executable, str(GATE1),
                "--run-meta", mpath, "--artifacts", apath,
                "--expected-head-sha", expected_head_sha,
                "--artifact-name", artifact_name,
                "--source-run-id", source_run_id]
        if not omit_workflow_name_arg:
            argv += ["--expected-workflow-name", expected_workflow_name]
        proc = subprocess.run(argv, capture_output=True, text=True)
        return proc.returncode, (proc.stdout + proc.stderr)


def gate1_scenarios() -> list[dict]:
    sc: list[dict] = []
    # P1: valid sample, REAL response shape (no artifacts_count field) -> pass
    code, _ = run_gate1(build_run_meta(), build_artifacts_list())
    sc.append({"id": "G1-P1-valid-real-shape-pass", "expect_exit": 0, "exit": code,
               "note": "sample has NO artifacts_count field anywhere (D-C1-1 fixed); "
                       "workflow name now REQUIRED and supplied"})
    # P2: explicit workflow-name assertion matches -> pass
    code, _ = run_gate1(build_run_meta(), build_artifacts_list(),
                        expected_workflow_name=WORKFLOW_NAME)
    sc.append({"id": "G1-P2-workflow-name-assert-pass", "expect_exit": 0, "exit": code})
    # N1: expired artifact -> reject
    code, _ = run_gate1(build_run_meta(), build_artifacts_list(expired=True))
    sc.append({"id": "G1-N1-expired-artifact-reject", "expect_exit": 1, "exit": code})
    # N2: artifact name mismatch -> reject
    code, _ = run_gate1(build_run_meta(), build_artifacts_list(name="other-artifact"))
    sc.append({"id": "G1-N2-name-mismatch-reject", "expect_exit": 1, "exit": code})
    # N3: artifact belongs to a different run -> reject
    code, _ = run_gate1(build_run_meta(), build_artifacts_list(workflow_run_id=999999999))
    sc.append({"id": "G1-N3-wrong-run-association-reject", "expect_exit": 1, "exit": code})
    # N4: no artifacts at all -> reject
    code, _ = run_gate1(build_run_meta(), build_artifacts_list(total_count=0))
    sc.append({"id": "G1-N4-total-count-zero-reject", "expect_exit": 1, "exit": code})
    # N5: source run conclusion failure -> reject
    code, _ = run_gate1(build_run_meta(conclusion="failure"), build_artifacts_list())
    sc.append({"id": "G1-N5-conclusion-failure-reject", "expect_exit": 1, "exit": code})
    # N6: head SHA mismatch -> reject
    code, _ = run_gate1(build_run_meta(head_sha="0" * 40), build_artifacts_list())
    sc.append({"id": "G1-N6-head-sha-mismatch-reject", "expect_exit": 1, "exit": code})
    # N7: workflow-name assertion mismatch -> reject
    code, _ = run_gate1(build_run_meta(name="some other workflow"), build_artifacts_list(),
                        expected_workflow_name=WORKFLOW_NAME)
    sc.append({"id": "G1-N7-workflow-name-mismatch-reject", "expect_exit": 1, "exit": code})
    # N8: workflow_run object missing entirely -> association unknown -> reject
    code, _ = run_gate1(build_run_meta(), build_artifacts_list(include_workflow_run=False))
    sc.append({"id": "G1-N8-missing-workflow-run-reject", "expect_exit": 1, "exit": code})
    # N9: expected workflow name EMPTY string -> mandatory-argument violation -> reject
    #     (GPT-WB-20261202-22-A: was "not asserted" in staging, now hard failure)
    code, out = run_gate1(build_run_meta(), build_artifacts_list(),
                          expected_workflow_name="")
    sc.append({"id": "G1-N9-empty-workflow-name-reject", "expect_exit": 1, "exit": code,
               "output_excerpt": "PROVIDED" if "PROVIDED" in out else out[:160]})
    # N10: --expected-workflow-name argument OMITTED entirely -> argparse rejects -> reject
    code, out = run_gate1(build_run_meta(), build_artifacts_list(),
                          omit_workflow_name_arg=True)
    sc.append({"id": "G1-N10-absent-workflow-name-arg-reject", "expect_exit": 2, "exit": code,
               "output_excerpt": "required" if "required" in out else out[:160]})
    # N11: whitespace-only workflow name -> reject (not treated as provided)
    code, _ = run_gate1(build_run_meta(), build_artifacts_list(),
                        expected_workflow_name="   ")
    sc.append({"id": "G1-N11-whitespace-workflow-name-reject", "expect_exit": 1, "exit": code})
    return sc


# ---- Gate 3 / Job B: real shell execution -----------------------------------

BASH = shutil.which("bash")


def run_shell(script: str, cwd: str) -> tuple[int, str]:
    proc = subprocess.run([BASH, "-c", script], capture_output=True, text=True, cwd=cwd)
    return proc.returncode, (proc.stdout + proc.stderr)


def gate3_scenarios() -> tuple[list[dict], str]:
    import hashlib
    results: list[dict] = []
    root = tempfile.mkdtemp(prefix="gate3_")
    build_v1 = os.path.join(root, "build", "v1")
    retrieved = os.path.join(root, "retrieved")
    os.makedirs(build_v1)
    os.makedirs(retrieved)

    # a synthetic snapshot-like file (bytes irrelevant to the checksum path)
    payload = os.urandom(20480)
    snap = os.path.join(build_v1, "snapshot.db")
    Path(snap).write_bytes(payload)
    real_sha = hashlib.sha256(payload).hexdigest()

    # (a) Job A NEW manifest command - exact workflow text (bare filename)
    code_a, out_a = run_shell("set -euo pipefail; sha256sum snapshot.db > SHA256SUMS && cat SHA256SUMS", build_v1)
    manifest_text = Path(os.path.join(build_v1, "SHA256SUMS")).read_text(encoding="utf-8")
    results.append({"id": "G3-A1-jobA-new-manifest-exit0", "expect_exit": 0, "exit": code_a,
                    "manifest_first_line": manifest_text.splitlines()[0] if manifest_text else ""})

    # simulate upload-artifact@v4 flat layout: files copied side by side
    shutil.copy2(snap, os.path.join(retrieved, "snapshot.db"))
    shutil.copy2(os.path.join(build_v1, "SHA256SUMS"), os.path.join(retrieved, "SHA256SUMS"))
    Path(os.path.join(retrieved, "synthetic-test-key.txt")).write_text("0" * 48 + "\n", encoding="ascii")

    # (b) Gate 3 exact command set on flat layout -> pass
    gate3_pass = (
        "set -euo pipefail; "
        "test -s retrieved/snapshot.db && "
        "test -s retrieved/SHA256SUMS && "
        "(cd retrieved && sha256sum -c SHA256SUMS)"
    )
    code, _ = run_shell(gate3_pass, root)
    results.append({"id": "G3-B1-gate3-flat-layout-pass", "expect_exit": 0, "exit": code})

    # (c) Job B exact command (bare manifest, flat layout) -> pass
    code, _ = run_shell("set -euo pipefail; cd build/v1 && sha256sum -c SHA256SUMS", root)
    results.append({"id": "G3-B2-jobB-flat-layout-pass", "expect_exit": 0, "exit": code})

    # (d) tampered snapshot -> Gate 3 must FAIL
    data = bytearray(payload)
    data[100] ^= 0xFF
    Path(os.path.join(retrieved, "snapshot.db")).write_bytes(bytes(data))
    code, out = run_shell(gate3_pass, root)
    results.append({"id": "G3-C1-tampered-snapshot-reject", "expect_exit": 1, "exit": code,
                    "output_excerpt": "FAILED" if "FAILED" in out else out[:120]})

    # (e) missing snapshot.db -> Gate 3 must FAIL (test -s)
    os.remove(os.path.join(retrieved, "snapshot.db"))
    code, _ = run_shell(gate3_pass, root)
    results.append({"id": "G3-C2-missing-snapshot-reject", "expect_exit": 1, "exit": code})

    # (f) DEFECT DEMONSTRATION: OLD build/v1-prefixed manifest on flat layout
    #     (the exact Job A command from commit 39470aea produced, on Linux,
    #     a two-space "<sha>  build/v1/snapshot.db" entry) -> fails. This is
    #     the D-C1-2 root cause being fixed, kept as negative evidence.
    #     (awk is used so the demo is independent of the local sha256sum
    #     text/binary separator: Git Bash emits "*snapshot.db", Linux CI
    #     emits "  snapshot.db"; the 39470aea artifact format is two-space.)
    Path(os.path.join(retrieved, "snapshot.db")).write_bytes(payload)  # restore after scenario (e) removal
    old_manifest_cmd = ("set -euo pipefail; "
                        "sha256sum snapshot.db | awk '{print $1 \"  build/v1/snapshot.db\"}' > SHA256SUMS_OLD && "
                        "sha256sum -c SHA256SUMS_OLD")
    code, out = run_shell(old_manifest_cmd, retrieved)
    results.append({"id": "G3-D1-old-prefixed-manifest-fails-defect-demo", "expect_exit": 1, "exit": code,
                    "note": "reproduces the 39470aea Job A manifest shape on the flat layout"})

    # cleanup
    shutil.rmtree(root, ignore_errors=True)
    return results, real_sha


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--out-json", default="")
    args = p.parse_args()

    if BASH is None:
        print("FATAL: bash not found; shell scenarios cannot run", file=sys.stderr)
        return 2

    g1 = gate1_scenarios()
    g3, real_sha = gate3_scenarios()
    all_sc = g1 + g3
    passed = sum(1 for s in all_sc if s["exit"] == s["expect_exit"])
    evidence = {
        "harness": "tests/test_gate1_gate3_local.py (SQLite V1 staging)",
        "authorization": "GPT-WB-20261202-21",
        "honest_labeling": "LOCAL gate execution against synthetic API samples; NOT a cloud/Actions verification; no workflow run triggered",
        "gate1_sample_basis": {
            "run_meta_field_set_source": "live GET /repos/850089545-cmyk/AIteam20261129/actions/runs/46797978007, 2026-12-02; contains NO artifacts_count field",
            "artifacts_list_shape_source": "live API (total_count/artifacts keys) + docs.github.com 2022-11-28 schema (artifact fields incl. expired, workflow_run.id), fetched 2026-12-02",
        },
        "gate1_scenarios": g1,
        "gate3_scenarios": g3,
        "gate3_synthetic_snapshot_sha256": real_sha,
        "totals": {"scenarios": len(all_sc), "as_expected": passed,
                   "unexpected": len(all_sc) - passed},
    }
    out = json.dumps(evidence, indent=2, ensure_ascii=False)
    if args.out_json:
        Path(args.out_json).write_bytes(out.encode("utf-8"))
    print(out)
    ok = passed == len(all_sc)
    print(f"\nSUMMARY: {passed}/{len(all_sc)} scenarios behaved as expected; overall {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
