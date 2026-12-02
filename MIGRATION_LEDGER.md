# MIGRATION LEDGER — source ↔ migrated file correspondence

Authorization: **GPT-WB-20261202-22-A** (creation + initialization of this standalone repository only).
Migration source (single code origin): **`AIteam20261129` @ `853866373e0e3cd77e34dde56fe5299be820aef5`**
(remote HEAD of branch `automation/v24-review-integration` at the time of migration, verified via
the GitHub API before any file was copied).

"Original blob" below is the git blob SHA **in the source commit** (read from the source tree via
the GitHub API). "Migrated blob" is the git blob SHA of the file as prepared for this repository
(computed locally with the git blob algorithm). A blob match means **byte-identical**.

## 1. Code and reference files (10)

| # | Migrated path | Original path (same unless noted) | Original blob | Migrated blob | Status |
|---|---|---|---|---|---|
| 1 | `automation/sqlite_v1_staging/sqlite_v1_inject.py` | same | `3fb6f5e01fb28bf308e70266d57d3610220ad0e4` | `3fb6f5e01fb28bf308e70266d57d3610220ad0e4` | **byte-identical** |
| 2 | `automation/sqlite_v1_staging/E1E2_SIMULATION_LABELING.md` | same | `8b162eab02dbea2be8effa60b2247208eb150f51` | `8b162eab02dbea2be8effa60b2247208eb150f51` | **byte-identical** |
| 3 | `automation/sqlite_v1_staging/frozen_ref/FROZEN_MODULE_SHA256.json` | same | `e99abb485b60ba80bbc1745595a3ef9e631f3d22` | `e99abb485b60ba80bbc1745595a3ef9e631f3d22` | **byte-identical** |
| 4 | `automation/sqlite_v1_staging/frozen_ref/ed25519_verify.py` | same | `8562c97e1f65b0977d2aae901cf5c9cbe551c55b` | `8562c97e1f65b0977d2aae901cf5c9cbe551c55b` | **byte-identical** (frozen module copy) |
| 5 | `automation/sqlite_v1_staging/frozen_ref/review_auth_ed25519.py` | same | `b37b0f2c1ad7ee093945f82d693984d7dbbffbce` | `b37b0f2c1ad7ee093945f82d693984d7dbbffbce` | **byte-identical** (frozen module copy) |
| 6 | `automation/sqlite_v1_staging/tests/secret_residue_scan.py` | same | `64609a8dfdbd263b9d5d4393f7f909de342501e9` | `64609a8dfdbd263b9d5d4393f7f909de342501e9` | **byte-identical** |
| 7 | `automation/sqlite_v1_staging/gate1_source_run_check.py` | same | `fe03b29d202e8cd108eeb2ca87b9d344dc508e84` | `bf1f9d95660f…` (see note A) | adapted — mandatory workflow name |
| 8 | `automation/sqlite_v1_staging/tests/test_gate1_gate3_local.py` | same | `e21dc6c1030d265e47c2b445212b7d89eb1b7aed` | `8434aeef0709…` (see note B) | adapted — new negative scenarios |
| 9 | `.github/workflows/sqlite-v1-validation.yml` | `automation/sqlite_v1_staging/sqlite-v1-validation.yml` | `1a1524556741355e498a7bb9a3270f01ca272296` | `6332c38ed8f9…` (see note C) | adapted — header only; **moved** into `.github/workflows/` |
| 10 | `.github/workflows/sqlite-v1-crossrun-retrieval.yml` | `automation/sqlite_v1_staging/sqlite-v1-crossrun-retrieval.yml` | `5a95b95c4d8fdaedef4893e5ff7ba4c435befb3` | `adb902f9eb07…` (see note D) | adapted — header + `expected_workflow_name` required |

Blob values marked `…` are abbreviated here and given in full in `MIGRATION_LEDGER.json`, which is
the machine-checkable copy of this table (generated from the actual bytes, not transcribed).

## 2. Adaptation notes (complete; nothing else differs)

**A. `gate1_source_run_check.py`** — `--expected-workflow-name` changed from optional (`default=""`,
"empty = not asserted") to **required**; an empty/whitespace-only value is now a hard failure and the
run name must match exactly. Docstring updated accordingly. All other checks (status / conclusion /
head SHA / artifacts list total_count / identity / expired / source-run association) unchanged.

**B. `tests/test_gate1_gate3_local.py`** — harness updated to the new contract: the default scenario
now supplies the workflow name, and three negative scenarios were added —
`G1-N9` empty value → reject, `G1-N10` argument omitted entirely → argument parsing rejects,
`G1-N11` whitespace-only value → reject. Gate 3 / Job B shell scenarios unchanged.

**C. `sqlite-v1-validation.yml`** — header block only: the "STAGING ONLY / lives outside
`.github/workflows/` / R-D2 two mutually exclusive paths" wording was replaced by the standalone-repo
wording (path (ii) chosen, registered but manual-trigger-only, execution needs a separate
authorization) plus migration provenance. Steps, `permissions`, `env` and the input block are
unchanged.

**D. `sqlite-v1-crossrun-retrieval.yml`** — header block (same reasoning as C) **plus** the
`expected_workflow_name` input changed to `required: true` with the `default: ""` removed, and its
description updated. Gate 1-4 logic, `permissions` (`contents: read`, `actions: read`) and `env`
unchanged.

## 3. Deliberate exclusions (and why)

| Source file | Decision | Reason |
|---|---|---|
| `automation/sqlite_v1_staging/README.md` | **not migrated** | It is a batch-by-batch history of the *source* repository's staging directory (authorization chain, adjudication IDs). Reproducing it here would duplicate — and eventually contradict — the source record. This repository has its own `README.md` describing purpose, safety standards and layout. |
| `docs/gpt-wb-20261202-*/**` (delivery reports, matrices, evidence JSONs) | **not migrated** | They are the audit trail of the *source repository's* process and are cited there by commit SHA. Only the executable harness and its honest-labeling note are needed to run validation. |
| Any git history of the source repository | **not migrated** | 22-A requires "do not copy the whole production project and its history". This repository starts from a single initialization commit; provenance is preserved through this ledger (blob-level, byte-exact) instead of through commit ancestry. |

## 4. Known, intentional non-change

`sqlite_v1_inject.py` keeps `BASE_COMMIT = "39470aead0b0dd43ba59dfbbaadd8372504f39be"`, the adjudicated
functional baseline of the code lineage. It is a **recorded cross-check constant only** — the runtime
`commit_sha` of an actual run is read from `GITHUB_SHA` and stored separately in `evidence.json`. It is
**not** a gate, and it is deliberately left untouched so that the script stays byte-identical to the
reviewed original; the difference between that constant and this repository's own commit SHAs is
expected and is explained in the evidence itself.

## 5. Verification method

1. Name availability and account/permission checks before any creation attempt (see the
   initialization report).
2. Original blobs read from the source tree at `853866373e…` via the GitHub API (not from local files).
3. Migrated blobs computed with the git blob algorithm over the exact bytes to be committed.
4. After initialization: every committed file re-read from the remote via the API and compared
   **blob-for-blob and byte-for-byte** against this table; results recorded in the report.
