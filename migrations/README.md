# Firestore Data Migrations

Firestore is schemaless at the storage layer, so every document carries a `schemaVersion` integer (starting at `1`).

When a collection schema changes incompatibly:
1. Update the source JSON Schema in `packages/schemas/`.
2. Regenerate Pydantic and TypeScript types (`python -m packages.schemas.codegen_py` and `npm run schemas:ts`).
3. Add an idempotent, resumable migration script here named `NNN_<description>.py` that transforms documents from `schemaVersion == k` to `k + 1` in bounded batches.
4. Validate against the Firebase Emulator Suite before running on any cloud environment.
