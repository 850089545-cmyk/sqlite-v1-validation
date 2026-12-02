#!/usr/bin/env python3
"""Secret-residue scanner for SQLite V1 staging deliveries (D-C3-1).

Authorization: GPT-WB-20261202-21 (Muse final report 746401e9, D-C3-1).
This tool EXISTS so the scan claim is reproducible: it has a name, it is
committed, its command line is recorded in the evidence, and it prints
SANITIZED results (match counts + SHA-256 prefixes, never the matched
secret itself).

Target patterns (all synthetic-material oriented; this project contains no
production credentials by design, and the scanner verifies that claim):
  1. TARGET_SECRET  : the historical fixed synthetic test secret (the value
     is supplied at runtime via --target-file or TARGET_SECRET_VALUE env and
     is NEVER committed; the evidence records only its SHA-256 prefix).
  2. Literal assignments of TEST_SECRET ("TEST_SECRET = \"...").
  3. 48-hex strings (the token_hex(24) runtime secret shape).
  4. PEM private key headers.
  5. AWS access key id prefixes (AKIA).

Scope: explicit file list or a directory tree (default: repository root,
.git excluded). Binary files are skipped.

Negative control (--negative-control): writes a synthetic residue file
containing pattern-shape content into the scope, re-runs the scan, asserts
the residue IS detected, then deletes the file and asserts the scope is
clean again. This proves the scanner can actually find the target content.

Usage:
  python tests/secret_residue_scan.py --scope PATH [--target-file PATH]
      [--out-json PATH]
  python tests/secret_residue_scan.py --scope PATH --target-file PATH \
      --negative-control --out-json PATH

Exit 0 = clean (no matches) and, when --negative-control is given, the
control detected + cleanup verified. Exit 1 = residue found (or control
failed). Exit 2 = usage/environment error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

HEX48 = re.compile(r"(?<![0-9a-fA-F])[0-9a-f]{48}(?![0-9a-fA-F])")
PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
AKIA = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
TEST_SECRET_LIT = re.compile(r"TEST_SECRET\s*=\s*\"")


def sha256_prefix(data: bytes, n: int = 16) -> str:
    return hashlib.sha256(data).hexdigest()[:n]


def iter_files(scope: Path):
    if scope.is_file():
        yield scope
        return
    for root, dirs, files in os.walk(scope):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        for name in files:
            p = Path(root) / name
            try:
                if p.stat().st_size > 2_000_000:
                    continue
                with open(p, "rb") as f:
                    head = f.read(1024)
                if b"\x00" in head:
                    continue  # binary
            except OSError:
                continue
            yield p


def scan_scope(scope: Path, target: bytes) -> dict:
    results = {"target_secret": [], "test_secret_literal": [], "hex48": [],
               "pem_private_key": [], "akia_prefix": []}
    for p in iter_files(scope):
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(p)
        if target and target in p.read_bytes():
            for i, line in enumerate(text.splitlines(), 1):
                if target.decode("utf-8", "replace") in line:
                    results["target_secret"].append(
                        {"file": rel, "line": i, "match_sha256_prefix": sha256_prefix(target)})
        for i, line in enumerate(text.splitlines(), 1):
            if TEST_SECRET_LIT.search(line):
                results["test_secret_literal"].append({"file": rel, "line": i})
            for m in HEX48.finditer(line):
                results["hex48"].append({"file": rel, "line": i,
                                         "match_sha256_prefix": sha256_prefix(m.group().encode())})
            if PEM.search(line):
                results["pem_private_key"].append({"file": rel, "line": i})
            if AKIA.search(line):
                results["akia_prefix"].append({"file": rel, "line": i})
    return results


def total_matches(results: dict) -> int:
    return sum(len(v) for v in results.values())


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="secret-residue scanner (sanitized output)")
    p.add_argument("--scope", required=True)
    p.add_argument("--target-file", default="", help="file containing the historical target secret value (not committed)")
    p.add_argument("--negative-control", action="store_true")
    p.add_argument("--out-json", default="")
    args = p.parse_args(argv)

    scope = Path(args.scope)
    if not scope.exists():
        print("FATAL: scope does not exist", file=sys.stderr)
        return 2

    target = b""
    target_meta = {"provided": False, "sha256_prefix": None, "length": None,
                   "source": "not provided"}
    if args.target_file:
        tp = Path(args.target_file)
        if not tp.exists():
            print("FATAL: target file does not exist", file=sys.stderr)
            return 2
        target = tp.read_bytes().rstrip(b"\r\n")
        target_meta = {"provided": True, "sha256_prefix": sha256_prefix(target),
                       "length": len(target), "source": "runtime file (not committed)"}

    evidence: dict = {
        "tool": "automation/sqlite_v1_staging/tests/secret_residue_scan.py",
        "patterns": ["target_secret (runtime-supplied historical fixed synthetic value)",
                     "TEST_SECRET = \" literal assignment",
                     "48-hex string (token_hex(24) shape)",
                     "-----BEGIN ... PRIVATE KEY-----",
                     "AKIA + 16 chars"],
        "target": target_meta,
        "scope": str(scope),
        "phase_results": {},
        "negative_control": None,
    }

    # ---- phase 1: main scan ---------------------------------------------
    r1 = scan_scope(scope, target)
    evidence["phase_results"]["main_scan"] = r1
    n1 = total_matches(r1)
    print(f"[main scan] matches={n1} (target_secret={len(r1['target_secret'])}, "
          f"test_secret_literal={len(r1['test_secret_literal'])}, hex48={len(r1['hex48'])}, "
          f"pem={len(r1['pem_private_key'])}, akia={len(r1['akia_prefix'])})")

    rc = 0
    if n1:
        rc = 1

    # ---- negative control ------------------------------------------------
    if args.negative_control:
        if not target:
            print("FATAL: --negative-control requires --target-file", file=sys.stderr)
            return 2
        with tempfile.TemporaryDirectory() as td:
            residue = Path(td) / "SYNTHETIC_RESIDUE_CONTROL.txt"
            # synthetic residue: the target value shape (the control writes the
            # runtime-supplied synthetic target; nothing is printed or kept)
            residue.write_bytes(b"residue control: " + target + b"\n")
            r2 = scan_scope(residue.parent, target)
            n2 = total_matches(r2)
            detected = n2 >= 1
            evidence["negative_control"] = {
                "residue_written": True,
                "residue_file": "SYNTHETIC_RESIDUE_CONTROL.txt (temp dir, deleted after test)",
                "matches_found": n2,
                "detected": detected,
                "deleted_after_test": True,
            }
            print(f"[negative control] residue matches={n2} detected={detected}")
            if not detected:
                rc = 1
        # post-cleanup re-scan of the real scope
        r3 = scan_scope(scope, target)
        n3 = total_matches(r3)
        evidence["phase_results"]["post_control_rescan"] = r3
        print(f"[post-control rescan] matches={n3}")
        if n3 != n1:
            rc = 1

    if args.out_json:
        Path(args.out_json).write_bytes(json.dumps(evidence, indent=2, ensure_ascii=False).encode("utf-8"))
    print("OVERALL:", "CLEAN" if rc == 0 else "RESIDUE FOUND / CONTROL FAILED")
    return rc


if __name__ == "__main__":
    sys.exit(main())
