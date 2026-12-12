import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from appsec_triage import fastpath, scope, verify
from appsec_triage.config import PipelineConfig, ProviderConfig, ScopeConfig, VerificationConfig
from appsec_triage.context import builder, heuristics
from appsec_triage.context.source import SourceResolver
from appsec_triage.evals.metrics import score
from appsec_triage.evals.runner import load_labels
from appsec_triage.ingest import native, sarif
from appsec_triage.llm.base import LLMResponse
from appsec_triage.models import TriageRecord
from appsec_triage.pipeline import TriagePipeline
from appsec_triage.prompts import registry
from appsec_triage.validate.postvalidation import quote_is_grounded, validate
from appsec_triage.validate.schema import parse_verdict

CORPUS = Path(__file__).resolve().parents[1] / "samples" / "corpus-sast-audit.jsonl"


def audit_case(case):
    finding = next(f for f in native.parse(CORPUS) if f.finding_id == case)
    cfg = PipelineConfig()
    pkg = builder.build(finding, heuristics.evaluate(finding, cfg.heuristics), cfg)
    return finding, pkg, cfg.post_validation


def cite(pkg, needle):
    (offset,) = [i for i, line in enumerate(pkg.code_context.splitlines(), 1) if needle in line]
    return {"block_id": "context", "start_line": offset, "end_line": offset, "quote": "", "why": needle}


def proposal(label, evidence, **fields):
    classification = {
        "false_positive": "SANITIZED_DATAFLOW",
        "confirmed": "EXPLOITABLE_DATAFLOW",
        "unknown": "INSUFFICIENT_CONTEXT",
    }
    return parse_verdict(
        json.dumps(
            dict(
                verdict=label,
                evidence_class=classification[label],
                confidence=0.95,
                reason="Checked the audit writer.",
                vulnerable_symbol="audit.write",
                evidence=evidence,
                **fields,
            )
        )
    )


def test_sast_pair_and_missing_formatter_reach_the_expected_verdicts():
    labels = load_labels(CORPUS)
    assert labels == {"audit-a": "false_positive", "audit-b": "confirmed", "audit-c": "unknown"}
    for case, label in labels.items():
        finding, pkg, cfg = audit_case(case)
        sink = cite(pkg, "audit.write")
        if case == "audit-a":
            pkg.code_facts = ["lsp_definition(file='handler.py') → - dumps → json/__init__.py:183 (stdlib)"]
            pkg.lsp_required_missing = False
            draft = proposal(label, [cite(pkg, "record = json.dumps"), sink])
        elif case == "audit-b":
            source = cite(pkg, "tag = parse_qs")
            flow = [
                {
                    "order": i,
                    "role": role,
                    "code": pkg.reference("context", ref["start_line"], ref["end_line"]),
                    "tainted": True,
                }
                for i, (role, ref) in enumerate([("source", source), ("sink", sink)], 1)
            ]
            draft = proposal(label, [source, sink], dataflow=flow)
        else:
            draft = proposal(
                label,
                [cite(pkg, "record = format_record"), sink],
                blocking_question="Как кодирует значение функция format_record в record_format.py?",
            )
        rendered = builder.render_for_prompt(pkg)
        assert "[block context, offsets 1-" in rendered
        assert f"@{sink['start_line']} {pkg.reference('context', sink['start_line'], sink['end_line'])}" in rendered
        pipeline = Mock()
        draft = TriagePipeline._with_quotes(pipeline, "system", rendered, draft, [])
        pipeline.client.complete.assert_not_called()
        final = validate(draft, pkg, finding, cfg).verdict
        assert final.verdict.value == label
        assert all(q.grounded and q.quote for q in final.evidence)
        if label == "unknown":
            assert finding.raw["expected_question_file"] in final.blocking_question
            assert final.requires_human_review


@pytest.mark.parametrize("second", ["duplicate", "overlap", "literal", "bad_reference"])
def test_one_fact_cannot_supply_two_citations_for_closure(second):
    finding, pkg, cfg = audit_case("audit-a")
    pkg.symbol_context = ["definition of dumps: json/__init__.py:183"]
    pkg.lsp_required_missing = False
    ref = cite(pkg, "record = json.dumps")
    if second == "overlap":
        other = dict(ref, start_line=ref["start_line"] - 1)
        ref["end_line"] += 1
    elif second == "literal":
        other = {"quote": "json.dumps", "why": "same call"}
    elif second == "bad_reference":
        other = dict(cite(pkg, "audit.write"), end_line=1000, quote="audit.write")
    else:
        other = dict(ref)
    final = validate(proposal("false_positive", [ref, other]), pkg, finding, cfg)
    assert final.verdict.verdict.value == "unknown"


def test_log_confirmation_requires_grounded_endpoints():
    finding, pkg, cfg = audit_case("audit-b")
    sink = cite(pkg, "audit.write")
    draft = proposal(
        "confirmed",
        [sink],
        dataflow=[
            {"order": 1, "role": "source", "tainted": True},
            {"order": 2, "role": "sink", "code": "audit.write", "tainted": True},
        ],
    )
    result = validate(draft, pkg, finding, cfg)
    assert result.verdict.verdict.value == "unknown"
    assert any("unproven_dataflow" in o and "source" in o for o in result.overrides)


def test_duplicate_report_is_context_and_a_failed_lookup_cannot_authorize_closure():
    finding, _, cfg = audit_case("audit-a")
    finding.corroborated_by = ["other-scanner"]
    pipeline_cfg = PipelineConfig()
    pkg = builder.build(finding, heuristics.evaluate(finding, pipeline_cfg.heuristics), pipeline_cfg)
    pkg.lsp_required_missing = False
    draft = proposal("false_positive", [cite(pkg, "record = json.dumps"), cite(pkg, "audit.write")])
    for reply in (
        "сервер не нашёл определения dumps в handler.py:10",
        "- handler.py:10: json.dumps(tag) → не разрешено сервером",
    ):
        pkg.code_facts = [f"lsp_find_usages(name='dumps') → {reply}"]
        assert "Closure prerequisites are absent" in builder.render_for_prompt(pkg)
        assert validate(draft, pkg, finding, cfg).verdict.verdict.value == "unknown"
    pkg.code_facts = [
        "lsp_find_usages(name='dumps') → - handler.py:10: json.dumps(tag) → json/__init__.py:183 (stdlib)"
    ]
    assert "Closure prerequisites are absent" not in builder.render_for_prompt(pkg)
    assert validate(draft, pkg, finding, cfg).verdict.verdict.value == "false_positive"


def test_challenger_resolves_struct_tag_including_backticks_and_drops_bad_ranges():
    _, pkg, _ = audit_case("audit-b")
    pkg.evidence_blocks = ["File: event.go", 'type Event struct {\n  Tag string `json:"tag"`\n}']
    client = Mock()
    ref = {"quote": "", "why": "field declaration", "block_id": "repo-2", "start_line": 2, "end_line": 2}
    client.complete.return_value = LLMResponse(
        json.dumps(
            {
                "verdict_survives": False,
                "claims": [],
                "counter_evidence": [ref, dict(ref, end_line=20), {"quote": 'Tag string json:"tag"', "why": "altered"}],
            }
        ),
        "test",
    )
    result = verify.challenge(
        client, pkg, proposal("unknown", []), builder.render_for_prompt(pkg), VerificationConfig(), 1.0
    )
    assert [q.quote for q in result.grounded_quotes] == ['  Tag string `json:"tag"`']
    assert result.ungrounded == 2
    assert not quote_is_grounded("audit.Write", pkg.code_context, 1.0)
    assert quote_is_grounded('type Event struct {\n  Tag string `json:"tag"`', pkg.quotable_text(), 1.0)


def test_prompt_routing_distinguishes_logs_from_other_output_contexts():
    assert registry.resolve("CWE-117").id == "log-injection"
    assert registry.resolve("CWE-93").id != "log-injection"
    assert registry.resolve("CWE-116").id != "log-injection"
    assert registry.resolve("CWE-89").id == "injection"


def test_challenge_shows_citation_coordinates_without_the_first_reviewers_score():
    _, pkg, _ = audit_case("audit-a")
    ref = cite(pkg, "record = json.dumps")
    draft = proposal("false_positive", [ref])
    _, user = verify._render_prompt(pkg, draft, builder.render_for_prompt(pkg))
    review = user.split("=== VERDICT UNDER REVIEW ===", 1)[1]
    assert f"context offsets {ref['start_line']}-{ref['end_line']}" in review
    assert "confidence:" not in review


@pytest.mark.parametrize("failure", [{"error": "HTTP 429"}, {"challenge": {"error": "Connection refused"}}])
def test_error_cannot_score_as_correct_abstention(failure):
    finding, _, _ = audit_case("audit-c")
    draft = proposal("unknown", [], blocking_question="Пришлите record_format.py.")
    row = TriageRecord(
        finding_id=finding.finding_id, cwe=finding.cwe, file_path=finding.code_context.file_path, verdict=draft, **failure
    )
    card = score([row], {finding.finding_id: "unknown"}, "local", "test")
    assert card.agree_all == 0
    assert card.as_dict()["unknown_due_to_error"] == 1
    assert card.unknowns_with_blocking_question == 0


@pytest.mark.parametrize(("path", "base", "rule", "outside"), [
    ("vendor/example/pkg/.github/workflows/ci.yml", "%SRCROOT%", "unpinned-tag", True),
    ("node_modules/@group/pkg/.github/workflows/ci.yaml", "%SRCROOT%", "unpinned-tag", True),
    (".github/workflows/ci.yml", "%SRCROOT%", "unpinned-tag", False),
    ("vendor/example/pkg/action.yml", "%SRCROOT%", "unpinned-tag", False),
    ("vendor/example/pkg/.github/workflows/ci.yml", "%OTHER%", "unpinned-tag", False),
    ("vendor/example/pkg/.github/workflows/ci.yml", "%SRCROOT%", "another-rule", False),
    ("vendor/example/../.github/workflows/ci.yml", "%SRCROOT%", "unpinned-tag", False),
])
def test_workflow_scope_uses_repository_relative_scanner_evidence(tmp_path, path, base, rule, outside):
    artifact = {"uri": path, "uriBaseId": base}
    result = {"ruleId": "githubsecuritylab/actions/" + rule, "locations": [{"physicalLocation": {
        "artifactLocation": artifact, "region": {"startLine": 5}
    }}]}
    report = tmp_path / "workflow.sarif"
    report.write_text(json.dumps({"runs": [{"tool": {"driver": {"name": "CodeQL"}}, "results": [result]}]}))
    finding, = sarif.parse(report)
    if outside:
        cfg = PipelineConfig(scope=ScopeConfig(exclude_vendored_github_workflows=True))
        client = Mock(fatal_error=None, spend_usd=0, calls=0)
        run = TriagePipeline(client, ProviderConfig(model="unused", base_url="http://unused.invalid"), cfg).run([finding])
        record, = run.records
        assert record.decided_by == "scope" and not record.applicability_assessed
        assert record.start_line == 5 and record.severity == finding.severity
        client.complete.assert_not_called()
        client.chat_tools.assert_not_called()
    else:
        assert scope.apply([finding], ScopeConfig(exclude_vendored_github_workflows=True)).kept == [finding]
    assert scope.apply([finding], ScopeConfig(exclude_vendored_github_workflows=False)).kept == [finding]


@pytest.mark.parametrize(("snippet", "closed"), [
    ("", False),
    ("""<a href="{{ path('dashboard') }}">""", True),
    ("""<a href='{{ path("dashboard") }}'>Home</a>""", True),
    ("""<a title='href="{{ path("home") }}"'>""", False),
    ("""<a href="{{ link }}" title="{{ path('dashboard') }}">""", False),
    ("""<a href="{{ path('dashboard') }}{{ link }}">""", False),
    ("""<a href="{{ path('dashboard') }}"><a href={{ link }}>""", False),
])
def test_href_shortcut_checks_only_the_reported_destination(snippet, closed):
    finding, pkg, _ = audit_case("audit-a")
    finding.cwe = "CWE-79"
    finding.rule_id = "templates.var-in-href"
    finding.code_context.file_path = "page.html.twig"
    finding.code_context.snippet = snippet
    pkg.code_context = """<a href="{{ path('elsewhere') }}">"""
    pkg.reachability = "route resolves to the current handler"
    assert bool(fastpath.evaluate(finding, pkg, [])) == closed


def test_sast_retrieval_stays_open_if_bounded_walk_adds_no_evidence(tmp_path):
    finding, _, _ = audit_case("audit-c")
    cfg = PipelineConfig(sast_retrieval_max_turns=2, fail_fast=True)
    client = Mock(supports_tools=True, fatal_error=None, budget_left_usd=None)
    client.estimate_cost.return_value = 0
    client.complete.return_value = LLMResponse(
        proposal("unknown", [], blocking_question="Where is record_format.py?").model_dump_json(), "test"
    )
    pipeline = TriagePipeline(client, ProviderConfig(model="test", base_url="http://unused.invalid"),
                              cfg, source=SourceResolver([tmp_path]))
    pipeline._walk.retrieve = Mock(return_value=False)
    record = pipeline.triage_one(finding)
    assert pipeline._walk.retrieve.call_args.kwargs["max_turns"] == 2
    assert client.complete.call_count == 1
    assert record.verdict.verdict.value == "unknown" and record.verdict.requires_human_review
