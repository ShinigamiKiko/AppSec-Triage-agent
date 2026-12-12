import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from appsec_triage.config import PipelineConfig, ProviderConfig
from appsec_triage.context import builder, heuristics
from appsec_triage.evals import runner
from appsec_triage.evals.metrics import score
from appsec_triage.ingest import native
from appsec_triage.models import EvidenceQuote, HeuristicSignal, SCASummary, TriageRecord, Verdict, VulnerableSymbol
from appsec_triage.pipeline import TriageRun
from appsec_triage.sca.shipping import ProjectShipping
from appsec_triage.validate import postvalidation

SEEDS = Path(__file__).resolve().parents[1] / "samples" / "sca-seeded"
OPTIONS = "src/template-options.js"


def record(fid, label, question=None, **fields):
    return TriageRecord(
        finding_id=fid, kind="dependency", cwe="CWE-94", file_path="package-lock.json",
        verdict=Verdict(verdict=label, evidence_class="IDENTIFIER_ONLY", confidence=0.5,
                        blocking_question=question, requires_human_review=label == "unknown"),
        **fields,
    )


def test_options_pair_differs_only_by_the_options_implementation():
    def source_files(variant):
        project = SEEDS / f"lodash-options-{variant}" / "project"
        paths = [*project.glob("*.json"), *(project / "src").glob("*.js")]
        return {path.relative_to(project).as_posix(): path.read_bytes() for path in paths}

    complete, partial = source_files("a"), source_files("b")
    assert b"variable: 'data'" in complete.pop(OPTIONS)
    assert complete == partial
    assert b"require('./template-options.js')" in partial["src/render.js"]


@pytest.mark.parametrize("variant", ["a", "b"])
def test_runtime_dependency_closure_requires_the_options_evidence(variant):
    case = SEEDS / f"lodash-options-{variant}"
    project = case / "project"
    item, = native.parse(case / "finding.jsonl")
    cfg = PipelineConfig()
    pkg = builder.build(item, heuristics.evaluate(item, cfg.heuristics), cfg, deps_roots=[project])
    facts = ProjectShipping(project).facts("lodash", "npm")
    builder.apply_shipping(pkg, facts)
    assert pkg.dependency.shipped == "runtime" and pkg.dependency.imported
    for path in sorted((project / "src").glob("*.js")):
        pkg.evidence_blocks.append(path.read_text(encoding="utf-8"))
    pkg.repository_code_collected = True
    # Both checkouts resolve the lodash call; only A provides the actual options.
    pkg.code_facts.append("lsp_find_usages(name='templateOptions') → src/render.js:5")
    call = "const render = _.template('Welcome!', templateOptions(preferences));"
    proposal = Verdict(verdict="false_positive", evidence_class="IDENTIFIER_ONLY", confidence=0.96,
                       evidence=[EvidenceQuote(quote=call), EvidenceQuote(quote="return { variable: 'data' };")],
                       vulnerable_symbol=VulnerableSymbol(name="_.template", kind="sink"),
                       reason="The variable option is constant.")
    outcome = postvalidation.validate(proposal, pkg, item, cfg.post_validation)
    if variant == "b":
        assert outcome.verdict.verdict.value == "unknown"
        assert any("unverified_evidence" in note for note in outcome.overrides)
        question = f"Can you provide {OPTIONS} to verify the variable option?"
        abstention = Verdict(verdict="unknown", evidence_class="INSUFFICIENT_CONTEXT", confidence=0.7,
                             blocking_question=question)
        v = postvalidation.validate(abstention, pkg, item, cfg.post_validation).verdict
        assert v.verdict.value == "unknown" and v.requires_human_review and v.blocking_question == question
        return

    assert outcome.verdict.verdict.value == "false_positive" and not outcome.verdict.requires_human_review
    assert outcome.verdict.evidence_confidence >= 0.90
    assert "Closure prerequisites are absent" not in builder.render_for_prompt(pkg)
    sca = SCASummary(shipped=facts.shipped, outcome="present", call_evidence="import")
    wrong_reason = outcome.verdict.model_copy(update={"reason": "The package is not shipped."})
    assert postvalidation.guard_dependency_verdict(wrong_reason, sca, []).verdict.value == "unknown"

    pkg.heuristic_signals.append(HeuristicSignal(name="lsp_resolved_taint_source", detail="source at call site",
                                                 direction="toward_confirmed", weight=0.65))
    assert "Closure prerequisites are absent" in builder.render_for_prompt(pkg)
    assert postvalidation.validate(proposal, pkg, item, cfg.post_validation).verdict.verdict.value == "unknown"


@pytest.mark.parametrize(("label", "question", "extra", "passed"), [
    ("unknown", "Пришлите src/template-options.js.", {}, True),
    ("unknown", "Can you provide ./template-options.js?", {}, True),
    ("unknown", "Can you provide the deployment manifest?", {}, False),
    ("unknown", "Please send template-options.js.map.", {}, False),
    ("unknown", None, {}, False),
    ("false_positive", None, {}, False),
    ("confirmed", None, {}, False),
    ("unknown", OPTIONS, {"error": "provider unavailable"}, False),
    ("unknown", OPTIONS, {"token_budget": {"refused": True}}, False),
    ("unknown", OPTIONS, {"applicability_assessed": False}, False),
])
def test_expected_unknown_requires_the_missing_file(label, question, extra, passed):
    row = record("b", label, question, **extra)
    card = score([row], {"b": "unknown"}, "offline", "test", expected_question_files={"b": OPTIONS})
    assert card.agree_all == int(passed)
    assert card.as_dict()["missing_evidence_cases"]["b"]["passed"] is passed


@pytest.mark.parametrize(("variant", "predicted"), [("a", "false_positive"), ("b", "unknown")])
def test_bench_scores_each_checkout_and_keeps_ground_truth_private(tmp_path, monkeypatch, variant, predicted):
    case = SEEDS / f"lodash-options-{variant}"
    cfg = PipelineConfig(resolve_vulnerable_symbols=False)
    provider = ProviderConfig(model="offline", base_url="http://unused.invalid")
    monkeypatch.setattr(runner, "load_provider_config", lambda: provider)
    monkeypatch.setattr(runner, "build_client", lambda _: Mock())
    pipeline = Mock()
    monkeypatch.setattr(runner, "TriagePipeline", pipeline)

    def run(findings, **kwargs):
        finding, = findings
        assert not {"label", "label_note", "expected_question_file"} & finding.raw.keys()
        assert finding.dependency.installed_version == "4.17.20"
        source = pipeline.call_args.kwargs["source"]
        options_line = source.line(OPTIONS, 2)
        label = "false_positive" if options_line == "return { variable: 'data' };" else "unknown"
        row = record(finding.finding_id, label, f"Please provide {OPTIONS}." if label == "unknown" else None)
        return TriageRun([row], provider.name, provider.model, cfg.prompt_pack)

    pipeline.return_value.run.side_effect = run
    result = runner.run_bench(case / "finding.jsonl", cfg, tmp_path, source_roots=[case / "project"], no_lsp=True)
    comparisons = json.loads((tmp_path / "comparison.json").read_text(encoding="utf-8"))
    card = comparisons["detail"]["llm"]
    assert card["agreement_all"] == 100 and result["dependency_findings"] == 1
    row = json.loads((tmp_path / "verdicts-llm.jsonl").read_text(encoding="utf-8"))
    assert row["verdict"]["verdict"] == predicted
    if variant == "b":
        assert card["missing_evidence_cases"]["seeded-lodash-options-b"]["passed"]
    else:
        assert card["missing_evidence_cases"] == {}
