"""Enforce initial JS gzipped bundle budget (<= 250 KB) for Firebase Hosting Spark quota."""

from __future__ import annotations

import argparse
import gzip
import sys
from html.parser import HTMLParser
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DIST_DIR = REPO_ROOT / "apps" / "web" / "dist"
DEFAULT_BUDGET_BYTES = 250 * 1000  # 250 KB (decimal, matching Vite kB output)


class _InitialJsParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.js_paths: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag == "script":
            src = attr_map.get("src")
            if src:
                self.js_paths.append(src)
        elif tag == "link" and attr_map.get("rel") == "modulepreload":
            href = attr_map.get("href")
            if href:
                self.js_paths.append(href)


def measure_initial_js_gzip_bytes(
    dist_dir: Path = DEFAULT_DIST_DIR,
) -> tuple[int, list[tuple[str, int]]]:
    """Return total gzipped bytes and per-file sizes for initial JS entry bundles."""
    index_html = dist_dir / "index.html"
    if not index_html.is_file():
        raise FileNotFoundError(f"Missing built index.html at {index_html}")

    parser = _InitialJsParser()
    parser.feed(index_html.read_text(encoding="utf-8"))

    seen: set[Path] = set()
    breakdown: list[tuple[str, int]] = []
    total = 0

    for raw_ref in parser.js_paths:
        rel = raw_ref.split("?", 1)[0].lstrip("/")
        if not rel.endswith(".js"):
            continue
        file_path = (dist_dir / rel).resolve()
        dist_resolved = dist_dir.resolve()
        if not str(file_path).startswith(str(dist_resolved)):
            raise ValueError(f"Asset reference escapes dist directory: {raw_ref}")
        if not file_path.is_file():
            raise FileNotFoundError(f"Referenced initial JS asset missing: {file_path}")
        if file_path in seen:
            continue
        seen.add(file_path)
        gz_len = len(gzip.compress(file_path.read_bytes(), compresslevel=9))
        breakdown.append((rel, gz_len))
        total += gz_len

    if not breakdown:
        raise RuntimeError("No initial JS bundles referenced in dist/index.html")
    return total, breakdown


def main() -> int:
    parser = argparse.ArgumentParser(description="Check initial JS gzipped bundle budget.")
    parser.add_argument("--dist", type=Path, default=DEFAULT_DIST_DIR)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_BUDGET_BYTES)
    args = parser.parse_args()

    total, breakdown = measure_initial_js_gzip_bytes(args.dist)
    for rel, size in breakdown:
        print(f"  {rel}: {size / 1000:.2f} KB gzip ({size} bytes)")
    print(f"Total initial JS: {total / 1000:.2f} KB gzip (budget {args.max_bytes / 1000:.2f} KB)")

    if total > args.max_bytes:
        print(
            f"ERROR: Initial JS gzip size {total} bytes exceeds budget {args.max_bytes} bytes.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
