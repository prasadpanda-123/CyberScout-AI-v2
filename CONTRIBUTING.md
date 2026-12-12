# Contributing to CyberScout AI v2

## Prerequisites

- **Node.js `20`** (`.nvmrc`)
- **Python `3.12`** (`.python-version`)
- **Java 21** (required by the Firebase Emulator Suite)
- **Gitleaks** (recommended for local pre-commit secret scanning)

## Local Setup

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
npm ci
```

Enable the repository's pre-commit hook (or use `pre-commit`):

```bash
git config core.hooksPath .githooks
# Or with pre-commit installed:
pre-commit install
```

## Windows Note (`mypy`)

`pyproject.toml` and CI pin **`mypy==1.15.0`** (matching local `.venv`; `mypy >= 1.16` added the compiled `librt` C-extension whose `.pyd` binaries are blocked by Windows Application Control without Visual C++ Build Tools). On Windows machines with Application Control enabled, `mypy`'s precompiled `mypyc` `.pyd` binaries inside `.venv` may still be blocked unless installed without binaries.

To run the exact CI `mypy` version (`1.15.0`) locally on Windows:
- Use **WSL2** (Ubuntu) or a **Dev Container**, or
- Locally rebuild pure-Python `mypy` inside your local `.venv`:
  ```powershell
  pip install --force-reinstall --no-deps --no-binary mypy "mypy==1.15.0"
  ```

## Codegen & Verification

```bash
python -m packages.schemas.codegen_py --check
npm run schemas:ts:check
ruff check .
mypy
npm run lint && npm run typecheck && npm run build
REQUIRE_EMULATOR=1 npx firebase emulators:exec --only firestore --project demo-cyberscout "npm test --workspace=tests/rules && python -m pytest"
```

## Schema Changes & Legacy-Data Migrations

Firestore is schemaless at the storage layer; old production documents persist across deployments and will crash strict schema validation unless migrated cleanly. **Every schema change MUST include all of the following before merging:**

1. Increment `schemaVersion` in the affected `packages/schemas/*.schema.json` file and regenerate Pydantic + TypeScript types (`python -m packages.schemas.codegen_py` and `npm run schemas:ts`).
2. Implement/update a pure, fail-safe read-time migration helper (e.g. `workers/shared/migrations.py`) used by workers whenever pre-existing documents are read, downgrading unverified/legacy claims and quarantining (`published=False`) invalid or unknown-enum docs instead of crashing stages.
3. Add a bounded, idempotent batch migration script under `migrations/NNN_<description>.py` supporting a default `--dry-run` mode that prints counts only (never deletes live data unconditionally or logs PII).
4. Add recorded legacy fixtures (matching the previous committed document shape) under `tests/fixtures/` and an emulator integration test running the full pipeline end-to-end against a database pre-seeded with those legacy docs, verifying zero crashes, migrated `schemaVersion`, clean `feed_snapshots`, and idempotent re-run.
