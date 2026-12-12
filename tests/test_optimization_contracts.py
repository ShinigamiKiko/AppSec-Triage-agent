import json
import threading
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from appsec_triage import records, resources, timing, verify
from appsec_triage.config import PipelineConfig, ProviderConfig, VerificationConfig
from appsec_triage.ingest import _dedupe
from appsec_triage.llm.base import FindingBudget, LLMError, LLMResponse, ToolCall, ToolTurn
from appsec_triage.llm.tools import function_tool, run_tool_loop
from appsec_triage.models import CodeContext, DependencyInfo, EvidenceClass, EvidencePackage, Finding, Verdict
from appsec_triage.pipeline import TriagePipeline
from appsec_triage.provenance import source_snapshot
from appsec_triage.sca import exploitable, presence, unreached
from appsec_triage.sca.advisories import Advisory
from appsec_triage.sca.resolve import SymbolResolver, listed_symbols


def finding(**updates):
    return Finding(finding_id="one", scanner="test", cwe="CWE-94", severity="medium",
                   code_context=CodeContext(file_path="src/main.js", start_line=1), **updates)


def pkg():
    return EvidencePackage(finding_id="one", cwe="CWE-94", rule_id="test", title="test", description="test",
                           file_path="main.js", in_noisy_zone=False, noisy_zone_reason=None, code_source="snippet",
                           code_context="safe()", source=None, sink=None, sanitizers=[], trace=[], heuristic_signals=[])


def response(value):
    return LLMResponse(json.dumps(value), "test", prompt_tokens=10, completion_tokens=10)


def test_scope_snapshot_detects_new_uncited_file_and_modified_lockfile(tmp_path):
    (tmp_path / "main.js").write_text("safe()")
    before = source_snapshot([tmp_path])
    (tmp_path / "new.js").write_text("invoke_vulnerable()")
    after = source_snapshot([tmp_path])
    assert before["complete"] and before["files"] != after["files"]
    (tmp_path / "package-lock.json").write_text("{}")
    assert source_snapshot([tmp_path])["files"] != after["files"]


@pytest.mark.parametrize("symbols", [["safeLoad"], ["js-yaml.safeLoad"], ["js-yaml.Parser.safeLoad"]])
def test_lowercase_npm_symbols_are_batched(symbols):
    result = listed_symbols(Advisory("CVE-test", package="js-yaml", ecosystem="npm", symbols=symbols))
    assert result and result.function == "safeLoad"


def test_oversized_source_and_partial_test_hits_cannot_establish_absence(tmp_path):
    (tmp_path / "big.js").write_text(" " * 600_001 + "danger()")
    result = presence.find_symbol(tmp_path, function="danger", ecosystem="npm", package="lib")
    assert result.truncated
    result.hits = [presence.Hit("test/a.js", 1, "danger()", True)]
    assert not result.only_in_tests


def test_symbol_candidates_share_project_reads_and_preserve_bindings(tmp_path):
    (tmp_path / "main.js").write_text("const x = require('lib'); x.first(); x.second();")
    presence.reset_caches()
    with patch.object(presence.sourcetext, "read", wraps=presence.sourcetext.read) as read:
        first = presence.find_symbol(tmp_path, function="first", ecosystem="npm", package="lib")
        count = read.call_count
        second = presence.find_symbol(tmp_path, function="second", ecosystem="npm", package="lib")
    assert first.found and second.found and count == read.call_count


def test_audit_search_covers_build_registration_and_installed_dependencies(tmp_path):
    for name in (".github/workflows/ci.yml", "node_modules/lib/main.js", "test/a.js"):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("register_danger()")
    text = exploitable._grep(tmp_path, ["register_danger"])
    assert "search complete:" in text
    assert "ci.yml" in text and "node_modules/lib/main.js" in text and "test/a.js" in text
    exploitable._CORPUS.clear()
    (tmp_path / "large.js").write_text(" " * 600_001)
    assert "INCOMPLETE" in exploitable._grep(tmp_path, ["register_danger"])


def test_combined_audit_is_two_requests_and_preserves_each_zone(tmp_path):
    (tmp_path / "main.js").write_text("safe()")
    quote = "search complete: 1 files; production + build/CI + tests + installed dependencies"
    answer = {zone: {"status": "clear", "quote": quote, "why": "checked registrations"} for zone in unreached._ZONES}
    client = Mock()
    client.complete.side_effect = [response({"patterns": ["danger"], "why": "check"}), response(answer)]
    result = unreached.audit_closure("unused", "not used", tmp_path,
                                    Advisory("CVE-test", package="lib"), "danger", client)
    assert client.complete.call_count == 2 and result.checked and len(result.zones) == 4
    answer["callbacks"]["quote"] = "invented line"
    client.complete.side_effect = [response({"patterns": ["danger"], "why": "check"}), response(answer)]
    result = unreached.audit_closure("unused", "not used", tmp_path,
                                    Advisory("CVE-test", package="lib"), "danger", client)
    assert not result.checked and result.zones["callbacks"]["status"] == "unknown"


@pytest.mark.parametrize("choice", ["undefined", "package"])
def test_explicit_symbol_answer_does_not_trigger_repeat_naming(choice):
    client = Mock()
    client.complete.return_value = response({"symbol_choice": choice, "vulnerable_function": "",
                                           "why": "not established", "scope": choice if choice == "package" else "unknown"})
    resolver = SymbolResolver(client)
    with patch("appsec_triage.sca.resolve.fix_diff", return_value=("", "")):
        symbol = resolver.resolve(Advisory("CVE-test", package="lib", ecosystem="npm", details="Package issue."))
    assert not symbol.function and client.complete.call_count == 1


def test_advisory_can_support_other_symbol_without_fix_diff(tmp_path):
    source = tmp_path / "node_modules/lib"
    source.mkdir(parents=True)
    (source / "main.js").write_text("function danger() { return 1; }")
    text = "The danger function evaluates attacker input."
    client = Mock()
    client.complete.return_value = response({"symbol_choice": "other", "vulnerable_function": "danger",
                                           "evidence": text})
    with patch("appsec_triage.sca.resolve.fix_diff", return_value=("", "")):
        symbol = SymbolResolver(client, roots=[tmp_path]).resolve(
            Advisory("CVE-test", package="lib", ecosystem="npm", details=text), "1.0.0")
    assert symbol.function == "danger" and symbol.declared_in_installed
    assert symbol.confirmation_level == "advisory_quote" and not symbol.grounded_in_fix
    assert client.complete.call_count == 1


def test_timeout_applies_even_without_token_limit():
    budget = FindingBudget(None, timeout_s=1, started=1)
    with patch("appsec_triage.llm.base.time.monotonic", return_value=3), pytest.raises(LLMError, match="time limit"):
        budget.check()


def test_caught_budget_failure_cannot_be_followed_by_a_closure():
    budget = FindingBudget(1)
    with pytest.raises(LLMError, match="token limit"):
        budget.reserve({}, 1)
    with pytest.raises(LLMError, match="budget exhausted"):
        budget.check()


def test_manual_review_keeps_challenge_and_medium_upgrade_is_unassessed():
    item = finding(dependency=DependencyInfo(package="lib", ecosystem="npm", installed_version="1",
                                            fixed_versions=["2"]))
    record = records.update_recommended(item, provider="test")
    assert not record.applicability_assessed and record.verdict.verdict.value == "unknown"
    reviewed = record.model_copy(update={"kind": "weakness", "decided_by": "llm", "verdict": Verdict(
        verdict="confirmed", evidence_class=EvidenceClass.exploitable_dataflow, confidence=.9,
        requires_human_review=True)})
    assert verify.should_challenge(reviewed, VerificationConfig(enabled=True))


def test_pipeline_prepares_dependency_without_shadowing_records_module(tmp_path):
    cfg = PipelineConfig(resolve_vulnerable_symbols=False)
    pipeline = TriagePipeline(SimpleNamespace(fatal_error=None, spend_usd=0, calls=0),
                              ProviderConfig(name="test", model="test", base_url="http://test.invalid"), cfg)
    pipeline.dep_chain = Mock()
    pipeline.triage_one = Mock(return_value=records.update_recommended(
        finding(dependency=DependencyInfo(package="lib", ecosystem="npm", fixed_versions=["2"])), provider="test"))
    result = pipeline.run([finding()])
    assert len(result.records) == 1
    pipeline.dep_chain.prepare.assert_called_once()


def test_distinct_intermediate_paths_remain_separate():
    base = finding(source="request", sink="eval")
    first = base.model_copy(update={"trace": []})
    second = base.model_copy(update={"scanner": "other"})
    assert len(_dedupe([first, second])) == 2


def test_resource_limits_are_explicit_and_zero_is_rejected(monkeypatch):
    monkeypatch.setenv("APPSEC_CODEQL_THREADS", "0")
    with pytest.raises(ValueError, match="positive"):
        resources.codeql_flags()
    monkeypatch.setenv("APPSEC_CODEQL_THREADS", "2")
    with patch.object(resources, "cpu_limit", return_value=1), patch.object(resources, "memory_limit_mb", return_value=2048):
        assert resources.codeql_flags() == ["--threads=1", "--ram=1365"]


def test_heavy_scanner_overlaps_light_scanner(tmp_path):
    from appsec_triage.scanners import scan_all

    started = threading.Event()
    def scan_light(*args):
        started.set()
        return "light"
    def scan_heavy(*args):
        assert started.wait(2)
        return "heavy"
    with patch("appsec_triage.scanners.build_scanner", side_effect=lambda name: SimpleNamespace(
        scan=scan_light if name == "opengrep" else scan_heavy)):
        assert scan_all(tmp_path, ["codeql", "opengrep"], tmp_path) == ["heavy", "light"]


def test_reading_archived_evidence_is_not_new_progress():
    client = Mock()
    client.tool_result_message.side_effect = lambda call, text: {"role": "tool", "tool_call_id": call.id, "content": text}
    def turn(name, arguments):
        call = ToolCall(name, name, arguments)
        return ToolTurn("", [call], {"role": "assistant", "tool_calls": []})
    client.chat_tools.side_effect = [turn("lookup", {}), turn("read_evidence", {"block_id": "tool-0"})]
    with timing.collecting({}, {}) :
        loop = run_tool_loop(client, "system", "user", [function_tool("lookup", "read", {}, [])],
                             {"lookup": lambda args: "main.js:3: foo calls bar"}, max_calls=5, max_turns=5,
                             history_keep_turns=1, stalled_limit=1)
    assert "no new evidence" in loop.error and loop.evidence["tool-0"] == "main.js:3: foo calls bar"


def test_parallel_duplicate_questions_execute_once_and_prerequisite_runs_first():
    from appsec_triage.llm.tools import ToolLoop, run_calls

    handler = Mock(return_value="main.js:1: link resolved")
    calls = [ToolCall("1", "lookup", {"name": "a"}), ToolCall("2", "lookup", {"name": "a"})]
    loop = ToolLoop()
    answers = run_calls(calls, {"lookup"}, {"lookup": handler}, loop, max_calls=4, parallel=2)
    assert handler.call_count == 1 and answers[0] == answers[1]
    state = {"closed": False}
    def package(args):
        state["closed"] = True
        return "not used"
    run_calls([ToolCall("1", "lookup", {}), ToolCall("2", "check_package", {})],
              {"lookup", "check_package"}, {"lookup": handler, "check_package": package}, ToolLoop(),
              max_calls=5, parallel=2, priority_tools={"check_package"}, stop_when=lambda: state["closed"])
    assert handler.call_count == 1


def test_shipping_follows_runtime_import_into_test_named_helper(tmp_path):
    from appsec_triage.sca.shipping import ProjectShipping

    (tmp_path / "package.json").write_text('{"dependencies":{"lib":"1"}}')
    (tmp_path / "src").mkdir()
    (tmp_path / "test").mkdir()
    (tmp_path / "src/main.js").write_text("require('../test/helper')")
    (tmp_path / "test/helper.js").write_text("require('lib')")
    facts = ProjectShipping(tmp_path).facts("lib")
    assert facts.shipped == "runtime" and facts.import_sites == ["test/helper.js:1"]


def test_unreadable_shipping_scope_is_unknown(tmp_path):
    from appsec_triage.sca.shipping import ProjectShipping

    (tmp_path / "package.json").write_text('{"devDependencies":{"lib":"1"}}')
    (tmp_path / "large.js").write_text(" " * 600_001)
    assert ProjectShipping(tmp_path).facts("lib").shipped == "unknown"


def test_baseline_reuse_needs_matching_scope_and_complete_previous_analysis():
    item = finding()
    cfg = PipelineConfig(resolve_vulnerable_symbols=False)
    pipeline = TriagePipeline(SimpleNamespace(fatal_error=None),
                              ProviderConfig(name="test", model="test", base_url="http://test.invalid"), cfg)
    from appsec_triage import reuse
    from appsec_triage.models import TriageRecord
    previous = TriageRecord(finding_id="old", cwe=item.cwe, file_path=item.code_context.file_path,
                            fingerprint=reuse.fingerprint(item), evidence_manifest={"scope": "same"},
                            verdict=Verdict(verdict="false_positive", evidence_class="IDENTIFIER_ONLY",
                                            confidence=.99, requires_human_review=False))
    pipeline._baseline = {previous.fingerprint: previous}
    pipeline._decision_manifest = Mock(return_value={"scope": "same"})
    pipeline._triage_one = Mock(return_value=previous)
    assert pipeline.triage_one(item).reused
    pipeline._triage_one.assert_not_called()
    pipeline._decision_manifest.return_value = {"scope": "changed"}
    pipeline.triage_one(item)
    pipeline._triage_one.assert_called_once()


def test_abstention_requires_explicit_opt_in_to_challenge():
    from appsec_triage.models import TriageRecord

    row = TriageRecord(finding_id="sast-1", cwe="CWE-78", file_path="example.py",
                       overrides=["missing context"], decided_by="post_validation",
                       verdict=Verdict(verdict="unknown", evidence_class="INSUFFICIENT_CONTEXT", confidence=.3))
    config = VerificationConfig(enabled=True, challenge_on_override=True, challenge_cwes=["CWE-78"])
    assert not verify.should_challenge(row, config)
    config.challenge_verdicts = ["unknown"]
    assert verify.should_challenge(row, config)


def test_runtime_objection_cannot_be_dismissed_by_a_second_model_pass():
    claim = {"type": "runtime", "question": "Is the port public?", "dismissed_if": "private network",
             "file": "", "line": 0, "symbol": "", "block_id": ""}
    result = {"verdict_survives": False, "claims": [claim], "counter_evidence": [],
              "strongest_counterargument": "Runtime is unknown", "why": "needs operator fact"}
    client = Mock()
    client.complete.return_value = response(result)
    verdict = Verdict(verdict="confirmed", evidence_class="EXPLOITABLE_DATAFLOW", confidence=.9)
    challenge = verify.bounded_challenge(client, pkg(), verdict, "input", VerificationConfig(enabled=True),
                                          1.0, None, [])
    assert client.complete.call_count == 1 and challenge.unresolved == [claim["question"]]


def test_update_recommendation_is_in_the_upgrade_plan():
    from appsec_triage.report.upgrades import plan
    item = finding(dependency=DependencyInfo(package="lib", ecosystem="npm", installed_version="1.0.0",
                                            fixed_versions=["1.0.1"]))
    record = records.update_recommended(item, provider="test")
    assert plan([record])[0].target == "1.0.1" and not record.applicability_assessed
