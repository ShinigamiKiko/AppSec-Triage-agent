"""Read positioned SAST evidence at the revision CodeQL analysed."""

from __future__ import annotations

import re
import zipfile
from functools import lru_cache
from pathlib import Path, PurePosixPath

import yaml

from ..ingest.sarif import trace_locations
from ..models import EvidencePackage, Finding
from .codeql_results import StoredPaths
from .evidence import _redact
from .source import MAX_FILE_BYTES, SourceResolver


def _position(site):
    region = site.get("region") or {}
    return ((site.get("artifactLocation") or {}).get("uri"), region.get("startLine"),
            region.get("startColumn"), region.get("endColumn"))


def _java_helpers(source: SourceResolver, relative: str, line: int) -> list[str]:
    """Include bounded declaration excerpts for fully qualified static calls before a sink."""
    lines = source.relative_lines(relative)
    if not lines:
        return []
    package = re.search(r"(?m)^\s*package\s+([\w.]+)\s*;", "\n".join(lines[:120]))
    if not package:
        return []
    suffix = package[1].replace(".", "/") + "/" + PurePosixPath(relative).name
    if relative != suffix and not relative.endswith("/" + suffix):
        return []
    prefix = relative[:-len(suffix)]
    calls = re.findall(r"\b((?:[a-z]\w*\.)+[A-Z]\w*)\.(\w+)\s*\(", "\n".join(lines[max(0, line-42):line]))
    blocks = []
    for cls, method in list(dict.fromkeys(calls))[-10:]:
        path = prefix + cls.replace(".", "/") + ".java"
        helper = source.relative_lines(path)
        if not helper:
            continue
        signature = re.compile(r"^\s*(?:(?:public|private|protected|final|synchronized)\s+)*static\s+"
                               r"[\w.<>\[\],?]+\s+" + re.escape(method) + r"\s*\(")
        hits = [n for n, text in enumerate(helper) if signature.match(text)]
        if len(hits) != 1:
            continue
        n = hits[0]
        body = "\n".join(f"{i+1} | {helper[i]}" for i in range(n, min(n+15, len(helper))))
        excerpt = _redact(body[:1500])
        blocks.append(f"Java declaration excerpt: {path}:{n+1}\n{excerpt}")
        if len(blocks) == 3:
            break
    return blocks


class CodeQLEvidence:
    def __init__(self, databases: dict[str, Path], binary: str = "codeql"):
        self.archives = []
        for db in databases.values():
            try:
                meta = yaml.safe_load((db / "codeql-database.yml").read_text(encoding="utf-8"))
                prefix = meta["sourceLocationPrefix"].replace("\\", "/").strip("/")
                if meta.get("finalised") is True and (db / "src.zip").is_file():
                    self.archives.append((db / "src.zip", prefix))
            except (OSError, ValueError, TypeError, KeyError, AttributeError, yaml.YAMLError):
                continue
        self.archived = lru_cache(maxsize=32)(self._archived)
        self.results = StoredPaths(self.archives, binary)

    def _archived(self, relative: str) -> list[str] | None:
        contents = None
        for archive, prefix in self.archives:
            try:
                with zipfile.ZipFile(archive) as z:
                    entry = z.getinfo("/".join(filter(None, (prefix, relative))))
                    if entry.file_size > MAX_FILE_BYTES:
                        return None
                    body = z.read(entry)
                    if contents is not None and body != contents:
                        return None
                    contents = body
            except KeyError:
                continue
            except (OSError, RuntimeError, EOFError, zipfile.BadZipFile):
                return None
        return contents.decode("utf-8", errors="replace").splitlines() if contents is not None else None

    def enrich(self, pkg: EvidencePackage, finding: Finding, source: SourceResolver | None,
               limit: int = 32000, max_code_chars: int = 4000) -> None:
        if finding.scanner.lower() != "codeql" or finding.dependency:
            return
        locations = finding.raw.get("locations") or []
        thread = trace_locations(finding.raw)
        if len(locations) != 1:
            return
        primary = locations[0].get("physicalLocation") or {}
        pos = _position(primary)
        if (primary.get("artifactLocation") or {}).get("uriBaseId") != "%SRCROOT%":
            return
        pairs = self.results.at(finding.rule_id, pos)
        if len(thread) >= 2:
            start = thread[0].get("location", {}).get("physicalLocation") or {}
            end = thread[-1].get("location", {}).get("physicalLocation") or {}
            if pairs and (_position(start), _position(end)) not in pairs:
                pkg.context_notes.append("CodeQL database and SARIF endpoints disagree.")
                return
        elif len(pairs) == 1:
            def physical(position):
                path, line, first, last = position
                return {"artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": line, "startColumn": first, "endColumn": last}}
            a, b = next(iter(pairs))
            start, end = physical(a), physical(b)
        else:
            return
        if _position(primary) != _position(end) or _position(start) == _position(end):
            return
        notes = []
        target = ""
        checkout_bound = True
        for role, site in (("source", start), ("sink", end)):
            path, line, col, last = _position(site)
            if (not isinstance(path, str) or not path or PurePosixPath(path).is_absolute()
                    or any(p in {"", ".", ".."} for p in path.split("/")) or ":" in path or "\\" in path
                    or PurePosixPath(path).suffix.lower() not in {
                        ".go", ".java", ".kt", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".cs",
                        ".py", ".cpp", ".c", ".h", ".hpp", ".rb", ".swift", ".rs",
                    }
                    or site["artifactLocation"].get("uriBaseId") != "%SRCROOT%"
                    or not isinstance(line, int) or line < 1):
                return
            current = source.relative_lines(path) if source else None
            archived = self.archived(path)
            checkout_bound = checkout_bound and current is not None
            lines = archived if archived is not None else current
            if not lines or line > len(lines):
                return
            code = lines[line - 1].strip()
            excerpt = ((site["region"].get("snippet") or {}).get("text") or "").strip()
            if (not code or len(code) > 1600 or (excerpt and excerpt != code)
                    or (archived is None and not excerpt)
                    or (current is not None and archived is not None and current != archived)):
                return
            origin = "database src.zip" if archived is not None else "SARIF excerpt matched checkout"
            target = _redact(code)
            coords = f", columns {col}-{last} (end exclusive)" if col and last else ""
            notes.append(f"CodeQL {role} ({origin}), {path}:{line}{coords}\n{target}")
        remaining = limit - sum(map(len, pkg.evidence_blocks)) - sum(map(len, notes))
        if remaining < 0:
            return
        pkg.evidence_blocks.extend(notes)
        # Both endpoints were verified against the current checkout even when its
        # wider context was already loaded and must not be replaced by the archive.
        if checkout_bound:
            pkg.repository_code_collected = True
        if archived is not None and not pkg.code_widened and max_code_chars > 0:
            window = _redact("\n".join(f"{n} | {lines[n - 1]}" for n in
                                      range(max(1, line - 16), min(len(lines), line + 8) + 1)))
            if len(window) <= max_code_chars:
                pkg.code_context = window
                pkg.code_source = "snippet"
                pkg.code_widened = True
                pkg.repository_code_collected = True
        if source and path.endswith(".java"):
            for block in _java_helpers(source, path, line):
                if len(block) <= remaining:
                    pkg.evidence_blocks.append(block)
                    remaining -= len(block)
        threads = sum(len(flow.get("threadFlows") or []) for flow in finding.raw.get("codeFlows") or [])
        if pairs:
            pkg.context_notes.append("Stored CodeQL #select result matched the rule and exact alert coordinates.")
        if not thread:
            pkg.context_notes.append("The database supplied source and sink coordinates; intermediate hops were not read.")
        if threads <= 1 and len(pairs) <= 1:
            pkg.codeql_sink_code = target
        else:
            pkg.context_notes.append("CodeQL reported alternative paths at this sink; only one is displayed.")
