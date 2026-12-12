"""Benchmark runner: one configured model, one labelled corpus, reproducible evidence."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path

from ..config import PipelineConfig, load_provider_config
from ..context.source import SourceResolver
from ..ingest import native
from ..llm.base import BaseHTTPClient
from ..llm.factory import build_client
from ..lsp.service import LSPService
from ..lsp.service import required_languages as lsp_required_languages
from ..pipeline import TriagePipeline
from ..report import audit
from ..sca import cassette
from .materialize import materialize
from .metrics import compare, score
from .plan import BenchSetupError, LabelPlan


def load_labels(corpus: Path) -> dict[str, str]:
    return LabelPlan.from_findings(list(native.parse(corpus))).labels


def run_bench(
    corpus: Path,
    cfg: PipelineConfig,
    out_dir: Path,
    limit: int | None = None,
    progress: Callable[[int, int], None] | None = None,
    source_roots: list[Path] | None = None,
    no_lsp: bool = False,
    resolve_symbols: bool = False,
    scan_dir: Path | None = None,
) -> dict:
    corpus = Path(corpus)
    findings = list(native.parse(corpus))
    if limit is not None:
        if limit <= 0:
            raise BenchSetupError("--limit must be positive")
        findings = findings[:limit]
    plan = LabelPlan.from_findings(findings)

    dependencies = sum(1 for f in findings if f.dependency is not None)
    if resolve_symbols and dependencies and not source_roots:
        raise BenchSetupError(
            f"{dependencies} dependency finding(s) with --resolve-symbols need the real checkout "
            "(--source-root): the chain searches the project tree, and against materialized "
            "snippets every package reads as unused."
        )
    if resolve_symbols:
        cfg.resolve_vulnerable_symbols = True
    if scan_dir:
        cfg.scan_out_dir = str(scan_dir)

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    roots = [Path(r) for r in (source_roots or [])]
    materialized = False
    if not roots:
        tree = out_dir / "source"
        findings = materialize(findings, tree)
        roots = [tree]
        materialized = True

    source = SourceResolver(roots)
    symbols = LSPService(cfg.lsp, roots) if cfg.lsp.enabled and not no_lsp else None

    required_present = lsp_required_languages(findings, cfg.lsp, cfg.scope.only_ecosystems)
    if required_present and not no_lsp:
        langs = ", ".join(required_present)
        if symbols is None:
            raise BenchSetupError(
                f"findings in {langs} present, and the language server is mandatory for them "
                "(lsp.yaml has enabled: false). Enable it, or accept degraded numbers explicitly with --no-lsp."
            )
        for lang in required_present:
            if err := symbols.ensure_ready(lang):
                symbols.close()
                raise BenchSetupError(
                    f"the {lang} language server is mandatory but not usable: {err}\n"
                    "Fix it (see `appsec-triage doctor`), or accept degraded numbers explicitly with --no-lsp."
                )

    try:
        provider_cfg = load_provider_config()
        client = build_client(provider_cfg)
        try:
            run = TriagePipeline(client, provider_cfg, cfg, source=source, symbols=symbols).run(
                findings, progress=progress
            )
        finally:
            attempted_http_requests = client.http_requests if isinstance(client, BaseHTTPClient) else None
            client.close()
        audit.write_jsonl(run, out_dir / "verdicts-llm.jsonl")
        card = score(run.records, plan.labels, provider="llm", model=provider_cfg.model,
                     expected_question_files=plan.question_files, expected_sast_ids=plan.sast_ids,
                     expected_groups=plan.groups, expected_cwes=plan.cwes, manual_review_cwes=cfg.manual_review_cwes)
    finally:
        if symbols:
            symbols.close()

    result = compare([card])
    result["corpus"] = str(corpus)
    result["labelled_findings"] = len(plan.labels)
    result["attempted_provider_http_requests"] = attempted_http_requests
    result["provider_http_request_limit"] = provider_cfg.max_http_requests
    result["prompt_pack"] = cfg.prompt_pack
    result["source_roots"] = [str(r) for r in roots]
    result["materialized_corpus"] = materialized
    result["lsp"] = symbols is not None
    result["dependency_findings"] = dependencies
    result["sca_chain"] = bool(cfg.resolve_vulnerable_symbols)
    result["http_cassette"] = {
        "dir": os.environ.get(cassette.DIR_ENV),
        "mode": os.environ.get(cassette.MODE_ENV, "replay") if os.environ.get(cassette.DIR_ENV) else None,
    }
    if symbols:
        result["lsp_stats"] = dict(symbols.stats)
    result["source_stats"] = source.stats()
    (out_dir / "comparison.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return result
