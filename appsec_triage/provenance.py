"""Self-contained provenance for a stateless analysis job."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import uuid
from collections.abc import Iterator
from importlib import metadata
from pathlib import Path
from urllib.parse import urlsplit

from .config import CONFIG_DIR, PipelineConfig, ProviderConfig
from .prompts import registry

_REPORT_SUFFIXES = {".json", ".jsonl", ".ndjson", ".sarif"}
_SCAN_BYTES_LIMIT = 128 * 1024 * 1024
_SCAN_FILES_LIMIT = 2048


def _effective_settings(config: PipelineConfig | None, provider: ProviderConfig,
                        prompt_pack: str, no_lsp: bool) -> str:
    """Only allowlisted settings. Never serialise a provider or pipeline object."""
    settings = {
        "prompt_pack": prompt_pack,
        "no_lsp": no_lsp,
        "provider": {name: getattr(provider, name) for name in (
            "temperature", "max_tokens", "output_token_field", "top_p", "json_mode",
            "timeout_s", "connect_timeout_s", "max_retries", "concurrency",
            "budget_usd", "max_http_requests", "tool_calling",
        )},
    }
    if config is not None:
        settings["pipeline"] = {name: getattr(config, name) for name in (
            "prompt_pack", "resolve_vulnerable_symbols", "redact_secrets", "secrets_without_model",
            "manual_review_cwes", "recommend_updates_without_assessment", "build_untrusted_input",
            "business_logic_audit", "business_logic_max_endpoints", "business_logic_max_hashes",
            "idor_audit", "idor_include_tests", "idor_max_endpoints",
            "max_workers", "parallel_llm", "fail_fast", "finding_token_limit", "finding_timeout_s",
            "code_context_lines", "dataflow_context_lines_before", "dataflow_context_lines_after",
            "max_code_chars", "max_trace_steps", "max_evidence_chars", "context_retrieval_rounds",
            "code_walk_first", "project_map", "max_tool_calls", "stalled_tool_calls",
            "tool_history_keep_turns", "callsite_search_rounds", "callsite_dataflow_requests",
            "sast_retrieval_max_turns",
        )}
        for section, names in (
            ("scope", ("enabled", "exclude_rules", "exclude_paths", "only_cwes", "min_severity",
                       "only_ecosystems", "exclude_vendored_github_workflows")),
            ("verification", ("enabled", "mode", "challenge_verdicts", "challenge_on_override", "challenge_cwes",
                              "challenge_closures_above_consequence", "challenge_kinds", "downgrade_confirmed",
                              "max_claims", "max_tool_calls", "max_turns")),
            ("post_validation", ("enabled", "require_evidence_quotes", "quote_match_threshold",
                                 "escalate_severities", "closure_requires_named_defence_above")),
            ("heuristics", ("enabled", "autoclose_on_hard_fp", "min_secret_entropy", "min_secret_length")),
        ):
            settings[section] = {name: getattr(getattr(config, section), name) for name in names}
    return hashlib.sha256(json.dumps(settings, sort_keys=True).encode()).hexdigest()


def _public_endpoint(provider: ProviderConfig) -> str:
    """Credentials can also arrive as URL userinfo, query parameters or fragments."""
    try:
        url = urlsplit(provider.base_url)
        endpoint = url._replace(netloc=url.netloc.rsplit("@", 1)[-1], query="", fragment="").geturl()
        return endpoint.replace(provider.api_key, "<redacted>") if provider.api_key else endpoint
    except ValueError:
        return ""


def file_sha256(path: Path | str | None) -> str | None:
    if path is None:
        return None
    path = Path(path)
    try:
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError:
        return None


def tree_sha256(paths: list[Path], *, root: Path | None = None) -> str:
    digest = hashlib.sha256()
    for path in sorted(paths, key=lambda item: str(item)):
        name = path.relative_to(root).as_posix() if root is not None else path.name
        digest.update(name.encode("utf-8"))
        try:
            digest.update(path.read_bytes())
        except OSError:
            digest.update(b"<unreadable>")
    return digest.hexdigest()


def input_sha256(path: Path) -> str:
    if path.is_file():
        return file_sha256(path) or ""
    files = []
    for parent, directories, names in os.walk(path, followlinks=False):
        # Hidden database and cache trees can be very large and are never reports.
        directories[:] = [name for name in directories if not name.startswith(".")]
        files.extend(Path(parent) / name for name in names
                     if not name.startswith(".") and name != "scan-manifest.json"
                     and Path(name).suffix.lower() in _REPORT_SUFFIXES and (Path(parent) / name).is_file())
    digest = hashlib.sha256()
    for item in sorted(files):
        digest.update(item.relative_to(path).as_posix().encode("utf-8"))
        with item.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
    return digest.hexdigest()


def _scan_inputs(root: Path, *, include_reports: bool) -> Iterator[Path]:
    """Only direct reports and saved artifacts used by the report readers."""
    def failed(error: OSError) -> None:
        raise error

    def directory(path: Path) -> None:
        if not stat.S_ISDIR(path.lstat().st_mode):
            raise OSError("unreadable auxiliary directory")

    directory(root)
    for item in root.iterdir():
        if (item.name in {".codeql-databases.json", ".sbom.json", "scan-manifest.json"}
                or (include_reports and item.suffix.lower() in _REPORT_SUFFIXES and not item.name.startswith("."))):
            yield item
        elif item.name.startswith(".codeql-db-"):
            directory(item)
            for child in item.iterdir():
                if child.name in {"codeql-database.yml", "src.zip"}:
                    yield child
                elif child.name == "results":
                    directory(child)
                    for parent, directories, names in os.walk(child, onerror=failed, followlinks=False):
                        for name in directories:
                            directory(Path(parent) / name)
                        for name in names:
                            if name.endswith((".bqrs", ".yml", ".yaml")):
                                yield Path(parent) / name


def _supplemental_inputs(config: PipelineConfig | None, findings_path: Path,
                         report_digest: str, manifest_digest: str | None) -> tuple[dict[str, str], bool]:
    """Hash explicit artifacts and report sidecars, never the entire output tree.

    An incomplete set cannot identify a previous run. A size limit therefore
    disables reuse instead of treating a large file as absent.
    """
    digests: dict[str, str] = {}
    if config is None:
        return digests, True
    remaining = _SCAN_BYTES_LIMIT
    cached: dict[Path, str] = {}

    def digest(path: Path) -> str:
        nonlocal remaining
        key = path.absolute()
        if key in cached:
            return cached[key]
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise OSError("unreadable auxiliary file")
        remaining -= info.st_size
        if remaining < 0 or len(cached) >= _SCAN_FILES_LIMIT:
            raise OSError("auxiliary input budget exceeded")
        value = file_sha256(path)
        if value is None:
            raise OSError("unreadable auxiliary file")
        cached[key] = value
        return value

    try:
        inputs = findings_path.absolute()
        directory = inputs if inputs.is_dir() else inputs.parent
        if inputs.is_file() and report_digest:
            cached[inputs] = report_digest
        if manifest_digest:
            cached[directory / "scan-manifest.json"] = manifest_digest
        for name, value in (("sbom", config.sbom_path), ("govulncheck", config.govulncheck_report)):
            if value:
                digests[name] = digest(Path(value))
        if config.scan_out_dir:
            root = Path(config.scan_out_dir).absolute()
            # input_sha256 already covers visible reports when the input is this directory.
            files = {path.relative_to(root).as_posix(): digest(path)
                     for path in _scan_inputs(root, include_reports=root != inputs)}
            digests["scan"] = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    except (OSError, ValueError):
        return digests, False
    return digests, True


def source_snapshot(roots: list[Path], excluded: tuple[Path, ...] = ()) -> dict:
    """Content AND membership of the checked tree, including files never cited."""
    files, errors = {}, []
    excluded = tuple(p.resolve() for p in excluded)
    for index, root in enumerate(roots):
        root = root.resolve()
        if any(root.is_relative_to(path) for path in excluded):
            errors.append(f"source root hidden by output directory: {root}")
            continue
        def failed(error):
            errors.append(str(error))
        for parent, directories, names in os.walk(root, onerror=failed, followlinks=False):
            directories[:] = [d for d in directories if d not in {".git", "__pycache__", ".pytest_cache", ".ruff_cache"}
                              and not any((Path(parent) / d).resolve().is_relative_to(p) for p in excluded)]
            for name in directories:
                if (Path(parent) / name).is_symlink():
                    errors.append(f"unhashed symlink directory: {Path(parent) / name}")
            for name in names:
                path = Path(parent) / name
                if any(path.resolve().is_relative_to(p) for p in excluded):
                    continue
                try:
                    if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
                        errors.append(f"unhashed special file: {path}")
                        continue
                    key = f"{index}/{path.relative_to(root).as_posix()}"
                    digest = file_sha256(path)
                    if digest is None:
                        errors.append(f"unreadable: {path}")
                    else:
                        files[key] = digest
                except OSError as exc:
                    errors.append(str(exc))
    return {"files": files, "complete": bool(roots) and not errors, "errors": errors}


def create(*, findings_path: Path, source_roots: list[Path], pipeline_path: Path | None,
           lsp_path: Path | None, deployment_path: Path | str | None,
           provider: ProviderConfig, prompt_pack: str,
           dependency_manifest_root: Path | None = None,
           excluded_paths: tuple[Path, ...] = (),
           effective_config: PipelineConfig | None = None, no_lsp: bool = False,
           input_selection: dict[str, int | bool | None] | None = None) -> dict[str, object]:
    pipeline_path = pipeline_path or CONFIG_DIR / "pipeline.yaml"
    lsp_path = lsp_path or CONFIG_DIR / "lsp.yaml"
    prompts_root = registry.PROMPTS_ROOT
    code_root = Path(__file__).resolve().parent
    code_files = list(code_root.rglob("*.py"))
    prompt_files = [
        *(prompts_root / prompt_pack).glob("*.md"),
        *(prompts_root / "context").glob("*.md"),
        *(prompts_root / "sca").glob("*.md"),
        *(prompts_root / "stacks").glob("*.md"),
    ]
    try:
        agent_version = metadata.version("appsec-triage")
    except metadata.PackageNotFoundError:
        agent_version = "unknown"
    manifest_path = (findings_path if findings_path.is_dir() else findings_path.parent) / "scan-manifest.json"
    report_digest = input_sha256(findings_path)
    manifest_digest = file_sha256(manifest_path)
    auxiliary, complete = _supplemental_inputs(effective_config, findings_path, report_digest, manifest_digest)
    result: dict[str, object] = {
        "run_id": uuid.uuid4().hex,
        "agent_version": agent_version,
        "source_commit": os.environ.get("CI_COMMIT_SHA") or os.environ.get("SOURCE_COMMIT") or "",
        "source_roots": [str(Path(root).resolve()) for root in source_roots],
        "ecosystems": sorted(part.strip().lower() for part in os.environ.get("APPSEC_ECOSYSTEMS", "").split(",")
                             if part.strip()),
        "input_sha256": report_digest,
        "input_selection": input_selection or {},
        "scanner_manifest_sha256": manifest_digest,
        "effective_config_sha256": _effective_settings(effective_config, provider, prompt_pack, no_lsp),
        "supplemental_inputs_sha256": auxiliary,
        "supplemental_inputs_complete": complete,
        "pipeline_config_sha256": file_sha256(pipeline_path),
        "provider_config_sha256": file_sha256(CONFIG_DIR / "providers" / "llm.yaml"),
        "lsp_config_sha256": file_sha256(lsp_path),
        "prompt_bundle_sha256": tree_sha256(prompt_files, root=prompts_root),
        "agent_code_sha256": tree_sha256(code_files, root=code_root),
        "provider_base_url": _public_endpoint(provider),
        "provider_external": provider.external,
        "provider_model": provider.model,
        "deployment_config_sha256": file_sha256(deployment_path),
        "source_snapshot": source_snapshot(source_roots, excluded_paths),
        "analyzer_models_sha256": tree_sha256(
            [p for p in CONFIG_DIR.rglob("*") if p.is_file()], root=CONFIG_DIR),
        "analysis_environment_id": os.environ.get("APPSEC_ANALYSIS_ENV_ID", "").strip(),
    }
    if dependency_manifest_root is not None:
        result["dependency_manifest_root"] = str(dependency_manifest_root)
        result["dependency_manifest_hashes"] = {
            name: file_sha256(dependency_manifest_root / name)
            for name in ("package.json", "yarn.lock", "package-lock.json", "composer.json",
                         "composer.lock", "go.mod", "go.sum", "requirements.txt")
            if (dependency_manifest_root / name).is_file()
        }
    if not complete:
        # Journal recovery and baseline reuse both require a nonempty key.
        result.update(resume_key="", analysis_reuse_key="")
        return result
    resume_material = {key: value for key, value in result.items() if key != "run_id"}
    result["resume_key"] = hashlib.sha256(
        json.dumps(resume_material, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    ).hexdigest()
    # Exact input also invalidates changed advisory content carried by scanner reports.
    reuse_material = {k: v for k, v in result.items() if k not in {
        "run_id", "resume_key", "source_commit", "source_roots", "scanner_manifest_sha256"}}
    try:
        scans = json.loads(manifest_path.read_text(encoding="utf-8")).get("scans", [])
        reuse_material["analyzers"] = [{k: scan.get(k) for k in ("scanner", "version", "mode", "ok")}
                                      for scan in scans]
    except (OSError, ValueError, AttributeError):
        reuse_material["analyzers"] = None
    result["analysis_reuse_key"] = hashlib.sha256(json.dumps(
        reuse_material, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()
    return result
