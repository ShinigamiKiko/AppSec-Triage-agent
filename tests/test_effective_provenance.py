"""Reusing an offline decision requires the same effective settings and inputs."""

import json

import pytest

from appsec_triage import provenance
from appsec_triage.config import PipelineConfig, ProviderConfig


@pytest.fixture
def options(tmp_path, monkeypatch):
    monkeypatch.setattr(provenance, "CONFIG_DIR", tmp_path / "profiles")
    monkeypatch.setattr(provenance, "__file__", str(tmp_path / "agent" / "provenance.py"))
    monkeypatch.setattr(provenance.registry, "PROMPTS_ROOT", tmp_path / "prompts")
    source = tmp_path / "source"
    source.mkdir()
    findings = tmp_path / "findings.jsonl"
    findings.write_text("{}\n", encoding="utf-8")
    return {
        "findings_path": findings, "source_roots": [source], "pipeline_path": None,
        "lsp_path": None, "deployment_path": None, "prompt_pack": "default",
        "provider": ProviderConfig(model="offline", base_url="https://example.invalid/v1"),
        "effective_config": PipelineConfig(),
    }


def keys(options):
    info = provenance.create(**options)
    assert info["supplemental_inputs_complete"]
    assert info["resume_key"] and info["analysis_reuse_key"]
    return info["resume_key"], info["analysis_reuse_key"]


def assert_invalidated(before, after):
    assert before[0] != after[0], "journal must not match"
    assert before[1] != after[1], "baseline must not match"


@pytest.mark.parametrize(("setting", "value"), [
    ("resolve_vulnerable_symbols", False), ("redact_secrets", True),
    ("prompt_pack", "alternative"), ("finding_token_limit", 1234), ("parallel_llm", 7),
])
def test_effective_pipeline_overrides_bind_both_keys(options, setting, value):
    before = keys(options)
    setattr(options["effective_config"], setting, value)
    assert_invalidated(before, keys(options))


def test_no_lsp_and_explicit_pack_are_bound_without_an_effective_config(options):
    options.pop("effective_config")
    before = keys(options)
    assert_invalidated(before, keys({**options, "no_lsp": True}))
    # Both packs are empty in this fixture, so the file digests alone are identical.
    assert_invalidated(before, keys({**options, "prompt_pack": "second"}))


def test_effective_input_selection_changes_both_keys(options):
    before = keys({**options, "input_selection": {"limit": 1}})
    assert_invalidated(before, keys({**options, "input_selection": {"limit": 2}}))


def test_output_directory_must_not_hide_the_whole_source_tree(options, tmp_path, monkeypatch):
    monkeypatch.setenv("APPSEC_ANALYSIS_ENV_ID", "   ")
    info = provenance.create(**options, excluded_paths=(tmp_path,))
    assert not info["source_snapshot"]["complete"]
    assert not info["analysis_environment_id"]


def test_credentials_and_selection_of_a_prior_baseline_do_not_change_either_key(options):
    cfg, provider = options["effective_config"], options["provider"]
    before = keys(options)
    cfg.baseline_report = ["last-run.jsonl"]
    cfg.nvd_api_key = "private-test-value-a"
    provider.api_key = "private-test-value-b"
    provider.options = {"headers": {"Authorization": "private-test-value-c"}}
    provider.base_url = "https://user:private-test-value-d@example.invalid/v1?key=private-test-value-e#private-test-value-f"
    manifest = provenance.create(**options)
    assert "private-test-value" not in json.dumps(manifest)
    assert manifest["provider_base_url"] == "https://example.invalid/v1"
    assert keys(options) == before
    provider.max_http_requests = 42
    assert_invalidated(before, keys(options))


@pytest.mark.parametrize("name", ["sbom_path", "govulncheck_report"])
def test_external_input_is_content_bound_and_missing_inputs_disable_reuse(options, tmp_path, name):
    path = tmp_path / "external.json"
    setattr(options["effective_config"], name, str(path))
    missing = provenance.create(**options)
    assert not missing["supplemental_inputs_complete"]
    assert not missing["resume_key"] and not missing["analysis_reuse_key"]
    path.write_text('{"value":1}', encoding="utf-8")
    before = keys(options)
    path.write_text('{"value":2}', encoding="utf-8")
    assert_invalidated(before, keys(options))
    assert "external.json" not in json.dumps(provenance.create(**options))


@pytest.mark.parametrize("name", [
    "scan-manifest.json", ".sbom.json", "report.sarif", ".codeql-databases.json",
    ".codeql-db-example/codeql-database.yml", ".codeql-db-example/src.zip",
    ".codeql-db-example/results/run-info-0.yml", ".codeql-db-example/results/saved/rows.bqrs",
])
def test_scan_sidecars_are_bound_by_content_not_only_by_directory(options, tmp_path, name):
    root = tmp_path / "scans"
    artifact = root / name
    artifact.parent.mkdir(parents=True)
    options["effective_config"].scan_out_dir = str(root)
    artifact.write_bytes(b"first")
    before = keys(options)
    artifact.write_bytes(b"other")
    assert_invalidated(before, keys(options))


def test_scan_directory_does_not_repeat_input_or_walk_generated_data(options, tmp_path, monkeypatch):
    root = tmp_path / "scans"
    generated = root / ".codeql-db-example" / "db-example" / "objects"
    generated.mkdir(parents=True)
    (generated / "large.json").write_bytes(b"unrelated output")
    options["effective_config"].scan_out_dir = str(root)
    options["findings_path"] = root
    report = root / "report.sarif"
    report.write_bytes(b"original")
    monkeypatch.setattr(provenance, "_SCAN_BYTES_LIMIT", 4)
    before = keys(options)
    (generated / "large.json").write_bytes(b"unrelated change")
    assert keys(options) == before
    report.write_bytes(b"modified")
    assert_invalidated(before, keys(options))
    (root / ".sbom.json").write_bytes(b"12345")
    oversized = provenance.create(**options)
    assert not oversized["supplemental_inputs_complete"]
    assert not oversized["resume_key"] and not oversized["analysis_reuse_key"]


def test_supplemental_file_listed_twice_is_hashed_once(options, tmp_path, monkeypatch):
    root = tmp_path / "scans"
    root.mkdir()
    sidecar = root / ".sbom.json"
    sidecar.write_bytes(b"1234")
    options["effective_config"].sbom_path = str(sidecar)
    options["effective_config"].scan_out_dir = str(root)
    monkeypatch.setattr(provenance, "_SCAN_BYTES_LIMIT", 4)
    assert keys(options) == keys(options)


def test_missing_scan_directory_and_unreadable_report_disable_both_keys(options, tmp_path, monkeypatch):
    root = tmp_path / "scans"
    options["effective_config"].scan_out_dir = str(root)
    missing = provenance.create(**options)
    root.mkdir()
    report = root / "report.sarif"
    report.write_bytes(b"test")
    original = provenance.file_sha256
    monkeypatch.setattr(provenance, "file_sha256", lambda p: None if p == report else original(p))
    unreadable = provenance.create(**options)
    for info in (missing, unreadable):
        assert not info["supplemental_inputs_complete"]
        assert not info["resume_key"] and not info["analysis_reuse_key"]
