"""Genera los informes sintéticos y su verdad de referencia en data/synthetic/.

Uso: uv run python scripts/generate_synthetic.py [--seed 42]
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from security_lab.synthetic import generate

OUT = Path(__file__).resolve().parents[1] / "data" / "synthetic"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    bundle = generate(args.seed)
    OUT.mkdir(parents=True, exist_ok=True)
    for name, content in bundle.files.items():
        (OUT / name).write_bytes(content)
    (OUT / "labels.json").write_text(json.dumps(bundle.labels, indent=2, ensure_ascii=False))
    print(f"Escritos {len(bundle.files)} informes y labels.json en {OUT}")


if __name__ == "__main__":
    main()
