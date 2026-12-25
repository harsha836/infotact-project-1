"""Lightweight CI/CD Policy Gate for CryptoBOM-Guard (stdlib only)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BANNED_ALGORITHMS = {"MD5", "SHA-1", "sha1", "DES", "RSA-1024"}


def evaluate_policy(cbom_path: Path) -> int:
    if not cbom_path.exists():
        print(f"[FAIL] CBOM artifact not found: {cbom_path}")
        return 1

    cbom = json.loads(cbom_path.read_text(encoding="utf-8"))
    components = cbom.get("components", [])

    violations: list[tuple[str, str]] = []
    for comp in components:
        name = comp.get("name", "")
        if name in BANNED_ALGORITHMS or name.upper() in {"MD5", "SHA-1", "DES", "RSA-1024"}:
            occurrences = comp.get("evidence", {}).get("occurrences", [{}])
            loc = occurrences[0].get("location", "unknown") if occurrences else "unknown"
            line = occurrences[0].get("line", 0) if occurrences else 0
            violations.append((name, f"{loc}:{line}"))

    if violations:
        print(f"[FAIL] Crypto Policy Gate blocked build: {len(violations)} banned primitive(s) detected:")
        for alg, loc in violations:
            print(f"  - {alg} @ {loc}")
        return 1

    print(f"[PASS] Crypto Policy Gate succeeded ({len(components)} assets checked, 0 banned primitives).")
    return 0


def main() -> None:
    engine_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="CryptoBOM-Guard CI/CD Policy Gate")
    parser.add_argument(
        "--cbom",
        type=Path,
        default=engine_dir / "cbom_cyclonedx.json",
    )
    args = parser.parse_args()
    sys.exit(evaluate_policy(args.cbom))


if __name__ == "__main__":
    main()

