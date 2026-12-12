"""Bundle already recorded public advisory and symbol data into an agent image."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
from pathlib import Path


def bundle(out: Path, *, cache: Path | None = None, cassette: Path | None = None) -> dict:
    files = {}
    for kind, source, pattern in (("resolve", cache / "resolve" if cache else None, r"[a-f0-9]{40}\.json"),
                                  ("http", cassette, r"[a-f0-9]{64}\.json")):
        destination = out / kind
        destination.mkdir(parents=True, exist_ok=True)
        if source is None:
            continue
        for path in sorted(source.glob("*.json")):
            if not re.fullmatch(pattern, path.name):
                continue
            json.loads(path.read_text(encoding="utf-8"))
            shutil.copyfile(path, destination / path.name)
            files[f"{kind}/{path.name}"] = hashlib.sha256(path.read_bytes()).hexdigest()
    result = {"schema": 1, "files": files}
    (out / "manifest.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cache-dir", type=Path)
    parser.add_argument("--http-cassette", type=Path)
    args = parser.parse_args()
    bundle(args.out, cache=args.cache_dir, cassette=args.http_cassette)


if __name__ == "__main__":
    main()
