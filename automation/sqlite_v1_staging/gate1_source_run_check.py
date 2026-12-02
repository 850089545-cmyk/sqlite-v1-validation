#!/usr/bin/env python3
"""Gate 1 source-run + artifacts-list validation helper (SQLite V1 cross-run retrieval).

D-C1-1 (GPT-WB-20261202-21, Muse report 746401e9): the former Gate 1 asserted
``artifacts_count >= 1`` against the SINGLE-RUN endpoint
``GET /repos/{owner}/{repo}/actions/runs/{run_id}`` -- a field that endpoint
NEVER returns (verified against the real API response of run 46797978007,
2026-12-02; Muse 20-A section 3.1).  That made Gate 1 fail on EVERY real
source run.

This helper implements the corrected gate:

  Input 1 -- run metadata (single-run endpoint response, fetched by the
             workflow via curl and passed here as a JSON file):
             - status == "completed"
             - conclusion == "success"
             - head_sha == expected_head_sha (case-insensitive)
             - workflow identity (MANDATORY as of GPT-WB-20261202-22-A):
               --expected-workflow-name is REQUIRED; an empty/absent value is
               itself a hard failure, and run "name" must equal it exactly
               (O-C1-1 defense-in-depth, hardened from optional to required)

  Input 2 -- artifacts LIST endpoint response
             (``GET /repos/{owner}/{repo}/actions/runs/{run_id}/artifacts``):
             - top-level total_count >= 1
             - at least one artifact whose "name" equals --artifact-name
               (artifact IDENTITY)
             - that artifact has expired == false (artifact VALIDITY /
               7-day retention window still open)
             - that artifact's workflow_run.id == --source-run-id
               (artifact <-> SOURCE-RUN ASSOCIATION)

NO dependence on the nonexistent ``artifacts_count`` field of the single-run
endpoint.  The artifacts list endpoint response shape follows the real
documented structure: top-level {total_count, artifacts[]} with artifact
objects containing name / expired / workflow_run.id (verified against the
live API of this repository and docs.github.com 2022-11-28 schema).

Fail-closed: ANY failed check exits 1.  There is NO fallback.

This file was migrated (GPT-WB-20261202-22-A) from
AIteam20261129 @ 853866373e0e3cd77e34dde56fe5299be820aef5 and lives in the
standalone repo `sqlite-v1-validation`. The only functional change on
migration is the hardening above (workflow name optional -> REQUIRED);
everything else is byte-identical to the reviewed original.
"""

from __future__ import annotations

import argparse
import json
import sys


def _check(name: str, ok: bool, detail: str = "") -> tuple[str, bool, str]:
    return (name, ok, detail)


def validate(run_meta: dict, artifacts_list: dict, expected_head_sha: str,
             artifact_name: str, source_run_id: str,
             expected_workflow_name: str = "") -> tuple[list[tuple[str, bool, str]], bool]:
    """Pure validation core. Returns (checks, all_ok)."""
    checks: list[tuple[str, bool, str]] = []

    checks.append(_check(
        "source run status == completed",
        run_meta.get("status") == "completed",
        f"status={run_meta.get('status')!r}",
    ))
    checks.append(_check(
        "source run conclusion == success",
        run_meta.get("conclusion") == "success",
        f"conclusion={run_meta.get('conclusion')!r}",
    ))
    expected_sha = (expected_head_sha or "").strip().lower()
    checks.append(_check(
        "source run head_sha == expected_head_sha",
        (run_meta.get("head_sha") or "").lower() == expected_sha,
        f"head_sha={run_meta.get('head_sha')!r}",
    ))
    # ---- REQUIRED workflow identity (GPT-WB-20261202-22-A) ---------------
    # Was optional in staging; in the standalone repo it is MANDATORY: a
    # missing/empty value is a hard failure on its own (not "not asserted"),
    # and a non-matching run name is a hard failure.
    wf_name = (expected_workflow_name or "").strip()
    checks.append(_check(
        "expected workflow name PROVIDED (now mandatory, empty = reject)",
        bool(wf_name),
        f"provided={bool(wf_name)} value={wf_name!r}",
    ))
    checks.append(_check(
        "source run workflow identity (run.name == expected workflow name)",
        bool(wf_name) and run_meta.get("name") == wf_name,
        f"run.name={run_meta.get('name')!r} expected={wf_name!r}",
    ))

    # ---- artifacts LIST endpoint validations (D-C1-1 core) ---------------
    # NOTE: intentionally does NOT read any "artifacts_count" field from
    # run_meta -- that field does not exist on the single-run endpoint.
    artifacts = artifacts_list.get("artifacts")
    if not isinstance(artifacts, list):
        artifacts = []
    total_count = artifacts_list.get("total_count")
    checks.append(_check(
        "artifacts list total_count >= 1",
        isinstance(total_count, int) and total_count >= 1,
        f"total_count={total_count!r}",
    ))

    matched = [a for a in artifacts if isinstance(a, dict) and a.get("name") == artifact_name]
    checks.append(_check(
        f"artifact identity: at least one artifact named {artifact_name!r}",
        len(matched) >= 1,
        f"matched={len(matched)} of {len(artifacts)} listed",
    ))

    if matched:
        try:
            expected_run_id = int(str(source_run_id).strip())
        except (TypeError, ValueError):
            expected_run_id = None
        assoc_ok = expected_run_id is not None and all(
            isinstance(a.get("workflow_run"), dict)
            and a["workflow_run"].get("id") == expected_run_id
            for a in matched
        )
        got_ids = [ (a.get("workflow_run") or {}).get("id") for a in matched ]
        checks.append(_check(
            "artifact source-run association (workflow_run.id == source_run_id)",
            assoc_ok,
            f"workflow_run.id={got_ids} expected={expected_run_id}",
        ))
        validity_ok = all(a.get("expired") is False for a in matched)
        expired_flags = [a.get("expired") for a in matched]
        checks.append(_check(
            "artifact validity (expired == false; 7-day window still open)",
            validity_ok,
            f"expired flags={expired_flags}",
        ))

    all_ok = all(ok for _, ok, _ in checks)
    return checks, all_ok


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Gate 1: source run + artifacts list validation")
    p.add_argument("--run-meta", required=True, help="path to single-run endpoint response JSON")
    p.add_argument("--artifacts", required=True, help="path to run artifacts-list endpoint response JSON")
    p.add_argument("--expected-head-sha", required=True)
    p.add_argument("--artifact-name", required=True)
    p.add_argument("--source-run-id", required=True)
    p.add_argument("--expected-workflow-name", required=True,
                   help="REQUIRED (GPT-WB-20261202-22-A): exact workflow name the "
                        "source run must belong to; empty value is rejected")
    args = p.parse_args(argv)

    try:
        with open(args.run_meta, encoding="utf-8") as f:
            run_meta = json.load(f)
    except (OSError, ValueError) as exc:
        print(f"::error::Gate 1: unreadable run metadata: {exc}")
        return 1
    try:
        with open(args.artifacts, encoding="utf-8") as f:
            artifacts_list = json.load(f)
    except (OSError, ValueError) as exc:
        print(f"::error::Gate 1: unreadable artifacts list: {exc}")
        return 1

    checks, all_ok = validate(
        run_meta, artifacts_list, args.expected_head_sha,
        args.artifact_name, args.source_run_id, args.expected_workflow_name,
    )
    for name, ok, detail in checks:
        print(f"  {'OK ' if ok else 'FAIL'} {name}  [{detail}]")
    if not all_ok:
        failed = [name for name, ok, _ in checks if not ok]
        print(f"::error::Gate 1 source-run validation failed: {failed}")
        return 1
    print("Gate 1 OK: run completed/success, head SHA matches, "
          "artifact identity/count/expiry/source-run association verified "
          "via the artifacts LIST endpoint (no artifacts_count dependence).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
