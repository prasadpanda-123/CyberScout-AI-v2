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

`pyproject.toml` and CI use the standard pinned `mypy` package release. On Windows machines with Application Control enabled, `mypy`'s precompiled `mypyc` / `librt` `.pyd` binaries inside `.venv` may be blocked from loading locally.

To run `mypy` locally on Windows:
- Use **WSL2** (Ubuntu) or a **Dev Container**, or
- Locally rebuild pure-Python `mypy` inside your local `.venv` without committing changes to `pyproject.toml`:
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
