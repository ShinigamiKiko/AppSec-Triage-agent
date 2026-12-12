"""Read endpoint pairs from existing CodeQL path-problem results. Never evaluate a query."""

from __future__ import annotations

import json
import shutil
import subprocess
from functools import cached_property, lru_cache
from pathlib import PurePosixPath
from threading import Lock
from urllib.parse import unquote, urlsplit

import yaml


def _site(value, prefix):
    location = value.get("url") if isinstance(value, dict) else None
    if not isinstance(location, dict):
        return None
    uri = urlsplit(location.get("uri") or "")
    if uri.scheme != "file" or uri.netloc:
        return None
    path = PurePosixPath(unquote(uri.path))
    try:
        relative = path.relative_to("/" + prefix).as_posix()
    except ValueError:
        return None
    line, last = location.get("startLine"), location.get("endLine")
    col, end = location.get("startColumn"), location.get("endColumn")
    if (line != last or not all(type(n) is int and n > 0 for n in (line, col, end))
            or col > end or ".." in path.parts):
        return None
    # BQRS includes its last column, SARIF ends immediately after it.
    return relative, line, col, end + 1


class StoredPaths:
    def __init__(self, archives, binary):
        self.databases = [(archive.parent, prefix) for archive, prefix in archives]
        self.binary = shutil.which(binary) if self.databases else None
        self.lock = Lock()
        self.lookup = lru_cache(maxsize=64)(self._lookup)

    @cached_property
    def index(self):
        index = {}
        for db, prefix in self.databases:
            results = (db / "results").resolve()
            for manifest in results.glob("run-info-*.yml"):
                try:
                    if manifest.stat().st_size > 4_000_000:
                        continue
                    doc = yaml.safe_load(manifest.read_text(encoding="utf-8"))
                    for query in doc["queries"]:
                        meta = query["metadata"]
                        if meta.get("kind") != "path-problem":
                            continue
                        path = (results / query["relativeBqrsPath"]).resolve()
                        if path.is_relative_to(results) and path.suffix == ".bqrs" and path.is_file():
                            index.setdefault(meta["id"], set()).add((path, prefix))
                except (OSError, ValueError, TypeError, KeyError, AttributeError, yaml.YAMLError):
                    continue
        return index

    def _lookup(self, rule):
        pairs = {}
        for path, prefix in self.index.get(rule, ()):
            try:
                proc = subprocess.run(
                    [self.binary, "bqrs", "decode", "--format=json", "--entities=url", "--rows=256",
                     "--result-set=#select", str(path)], capture_output=True, timeout=30, check=True,
                )
                doc = json.loads(proc.stdout)
                columns = [c.get("name") for c in doc["columns"]]
                src, dst = columns.index("source"), columns.index("sink")
                # More pages could contain another path to the same sink.
                if "next" in doc:
                    return {}
                for row in doc["tuples"]:
                    key, start, end = (_site(row[i], prefix) for i in (0, src, dst))
                    if key and start and end and start != end:
                        pairs.setdefault(key, set()).add((start, end))
            except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, IndexError):
                return {}
        return pairs

    def at(self, rule, primary):
        if not self.binary:
            return set()
        with self.lock:
            return self.lookup(rule).get(primary, set())
