# sqlite-v1-validation

Isolated validation harness for the SQLite V1 persistence work (snapshot / restore / replay
semantics). This repository exists so that validation runs cannot touch the production
repository or any production data.

**Status: prepared for initialization. No workflow has ever been executed here.**
Cloud execution requires a separate, independent authorization.

## 1. What this repository is

- A **standalone, isolated** sandbox containing only the code needed to run the SQLite V1
  validation suite and to re-verify a previously produced artifact.
- Every file was migrated from a **single, adjudicated baseline commit**:
  `AIteam20261129 @ 853866373e0e3cd77e34dde56fe5299be820aef5`.
  File-by-file provenance (original path, original git blob, migrated git blob, and the exact
  diff where one exists) is recorded in [`MIGRATION_LEDGER.md`](MIGRATION_LEDGER.md).

## 2. Safety standards (public-environment standard)

This repository is **PUBLIC** and is designed **as if everything in it will be read by anyone**.
No confidentiality property of the repository is used as a security control.

- **Synthetic data only.** The injector creates its own synthetic database. No real business
  data, no production database, no customer data may ever be committed or uploaded here.
- **No real credentials, ever.** The only key material involved is a **synthetic test secret
  generated at runtime** (`secrets.token_hex`), masked with `::add-mask::`, never committed and
  never echoed to logs or the job summary. It is a derivation seed for public synthetic test
  material, not a production credential.
- **Artifacts are treated as public.** The temporary artifact contains only synthetic content
  (`snapshot.db`, `SHA256SUMS`, `synthetic-test-key.txt`), has a **7-day retention**, and is
  never re-published or re-uploaded by the verification workflow.
- **Least privilege workflows.** `contents: read` only; the cross-run workflow additionally uses
  `actions: read` because `actions/download-artifact@v4` must address a *different* run. No write
  permissions, no `secrets.*`.
- **Manual trigger only.** Both workflows are `workflow_dispatch` only - no `schedule`, no
  `push`, no `pull_request`. Being registered is not being authorized: every run requires a
  separate explicit authorization.
- **Long-term evidence is desensitized** and archived on the `evidence/archive` branch, retained
  for **at least 90 days after the project ends**.

## 3. Layout

```
.github/workflows/sqlite-v1-validation.yml            # Job A (produce) + Job B (verify), manual
.github/workflows/sqlite-v1-crossrun-retrieval.yml    # re-verify a PREVIOUS run's artifact, manual
automation/sqlite_v1_staging/
  sqlite_v1_inject.py                                 # injector / verifier / negative controls (E1-E8)
  gate1_source_run_check.py                           # Gate 1 helper (source run + artifacts list)
  frozen_ref/                                         # SHA-locked copies of the REAL reviewed modules
  E1E2_SIMULATION_LABELING.md                         # honest labeling of what is simulated vs real
  tests/test_gate1_gate3_local.py                     # local gate harness (synthetic samples, real shell)
  tests/secret_residue_scan.py                        # desensitized secret-residue scanner
MIGRATION_LEDGER.md                                   # provenance: source blob -> migrated blob
```

The `automation/sqlite_v1_staging/` directory name is kept **on purpose**: it keeps every script
path inside the workflows valid without editing them, and it keeps the migrated files
byte-identical to the reviewed originals.

## 4. Honest labeling

- E1/E2 are an **instrumented mechanism simulation**; E3-E8 and Job B run the **real** frozen
  modules. This validates code persistence semantics and the backup/restore flow - **not**
  production-host durability and **not** deployment approval.
- Evidence JSONs contain synthetic nonces, counts, SHA-256 digests, booleans and timestamps only.
- Local harness results are **local validation**, never described as cloud verification.

## 5. Reference

The upstream work, authorizations, adjudications and the full evidence chain live in the
production repository's `automation/sqlite_v1_staging/` and `docs/gpt-wb-*` directories. This
repository intentionally does not copy that history.
