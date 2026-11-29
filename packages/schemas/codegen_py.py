"""Generate Pydantic v2 models from JSON Schemas in packages/schemas."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

SCHEMAS_DIR = Path(__file__).resolve().parent
OUT_DIR = SCHEMAS_DIR / "generated" / "python"

BANNER = (
    "# AUTO-GENERATED from packages/schemas/*.schema.json.\n"
    "# Do not edit manually. Run `python -m packages.schemas.codegen_py` to regenerate.\n\n"
)


def _normalize_lf(text: str) -> str:
    return text.replace("\r\n", "\n")


def generate(check: bool = False) -> int:
    schema_files = sorted(SCHEMAS_DIR.glob("*.schema.json"))
    if not check:
        OUT_DIR.mkdir(parents=True, exist_ok=True)

    exports: list[tuple[str, str]] = []
    drifted = False

    for schema_path in schema_files:
        stem = schema_path.name.removesuffix(".schema.json")
        schema_data = json.loads(schema_path.read_text(encoding="utf-8"))
        root_title = str(schema_data["title"])
        exports.append((stem, root_title))

        target = OUT_DIR / f"{stem}.py"
        cmd = [
            sys.executable,
            "-m",
            "datamodel_code_generator",
            "--input",
            str(schema_path),
            "--input-file-type",
            "jsonschema",
            "--output-model-type",
            "pydantic_v2.BaseModel",
            "--target-python-version",
            "3.12",
            "--use-standard-collections",
            "--use-union-operator",
            "--use-annotated",
            "--disable-timestamp",
            "--collapse-root-models",
            "--use-schema-description",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=True)  # noqa: S603
        generated = _normalize_lf(BANNER + proc.stdout.strip() + "\n")

        if check:
            existing = _normalize_lf(target.read_text(encoding="utf-8")) if target.exists() else ""
            if existing != generated:
                print(f"Schema drift detected in {target}", file=sys.stderr)
                drifted = True
        else:
            target.write_text(generated, encoding="utf-8", newline="\n")

    init_lines = [BANNER.rstrip("\n"), "", "from __future__ import annotations", ""]
    for stem, title in exports:
        init_lines.append(f"from .{stem} import {title}")
    init_lines.append("")
    all_list = ", ".join(f'"{title}"' for _, title in exports)
    init_lines.append(f"__all__ = [{all_list}]")
    init_content = _normalize_lf("\n".join(init_lines) + "\n")

    init_path = OUT_DIR / "__init__.py"
    if check:
        existing_init = (
            _normalize_lf(init_path.read_text(encoding="utf-8")) if init_path.exists() else ""
        )
        if existing_init != init_content:
            print(f"Schema drift detected in {init_path}", file=sys.stderr)
            drifted = True
        if drifted:
            return 1
        print(f"Pydantic schemas up to date ({len(schema_files)} schemas).")
        return 0

    init_path.write_text(init_content, encoding="utf-8", newline="\n")
    print(f"Generated Pydantic models for {len(schema_files)} schemas.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Pydantic models from JSON schemas.")
    parser.add_argument("--check", action="store_true", help="Fail if generated files are stale.")
    args = parser.parse_args()
    return generate(check=args.check)


if __name__ == "__main__":
    raise SystemExit(main())
