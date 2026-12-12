"""Commands operating on existing verdict reports."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ... import ingest, prioritize, review
from ...automation import decision_status, disposition_counts
from ...models import VerdictLabel
from ...report import audit
from ...report.files import write_report
from ..common import load_pipeline_config


def cmd_variants(args: argparse.Namespace) -> int:
    from ... import variants as variant_search
    records = audit.read_jsonl(Path(args.verdicts))
    findings = list(ingest.load(Path(args.findings))) if args.findings else []
    by_id = {f.finding_id: f for f in findings}
    seeds = [(r, by_id[r.finding_id].code_context.snippet if r.finding_id in by_id else None) for r in records if r.verdict.verdict is VerdictLabel.confirmed and r.kind == "weakness"]
    if not seeds:
        print("no confirmed weaknesses to seed from", file=sys.stderr)
        return 0
    usable, rejected = [], []
    for record, snippet in seeds:
        ok, why = variant_search.seed_is_trustworthy(record)
        (usable if ok else rejected).append((record, snippet, why))
    print(chr(10) + "  seeds:", file=sys.stderr)
    for record, _, why in usable: print(f"    ok   {record.cwe or '-':10} {record.file_path}:{record.start_line or '?'}  ({why})", file=sys.stderr)
    for record, _, why in rejected: print(f"    skip {record.cwe or '-':10} {record.file_path}:{record.start_line or '?'}  ({why})", file=sys.stderr)
    found = variant_search.search([(r, sn) for r, sn, _ in usable], findings, [Path(p) for p in (args.source_root or [])])
    print(f"\n  {len(usable)} confirmed weakness(es) used as seeds")
    print(f"  -> {len(found)} place(s) with the same shape that no scanner reported\n")
    by_seed: dict[str, list] = {}
    for v in found: by_seed.setdefault(v.seed_location, []).append(v)
    for seed, group in sorted(by_seed.items(), key=lambda kv: -len(kv[1])):
        print(f"  seed {seed}")
        for v in group[:10]: print(f"     {v.file_path}:{v.line}  {v.text[:110]}")
        if len(group) > 10: print(f"     ... {len(group) - 10} more")
        print()
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps([v.as_dict() for v in found], ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"  written: {args.out}")
    return 0


def cmd_queue(args: argparse.Namespace) -> int:
    cfg = load_pipeline_config(args.config)
    if args.budget is not None:
        if not 0 <= args.budget <= 100:
            print("error: --budget must be between 0 and 100", file=sys.stderr)
            return 2
        cfg.queue.review_budget_pct = args.budget
    if args.no_cluster:
        cfg.queue.cluster = False
    paths = [Path(args.verdicts), *map(Path, getattr(args, "also", []) or [])]
    try:
        inputs = [*paths, args.findings, args.config]
        if args.out and Path(args.out).resolve() in {Path(p).resolve() for p in inputs if p}:
            raise ValueError("--out must be separate from the inputs")
        records, run_id = audit.read_reports(paths)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if len(paths) > 1 and not run_id:
        print("warning: legacy reports have no run ID. Cannot verify that they belong to the same run.",
              file=sys.stderr)
    findings = {f.finding_id: f for f in ingest.load(Path(args.findings))} if args.findings else {}
    queue = prioritize.build(records, cfg.queue, findings)
    s = queue.summary()
    print(f"\n  {s['total_findings']} in scope · {s['excluded']} excluded · {s['auto_closed']} auto-closed")
    print(f"  {s['findings_needing_a_decision']} need review in {s['items_needing_a_decision']} task(s) "
          f"({s['manual_share_pct']}% of in-scope findings, budget {s['budget_pct']}%)")
    print(f"  {s['findings_needing_an_action']} ready for remediation in {s['items_needing_an_action']} task(s)")
    print(f"  {s['deferred_findings']} deferred · {s['clusters_collapsed']} grouped with other findings")
    if s["budget_overflowed"]:
        print("  ! Mandatory reviews exceed the budget. All remain in the queue.", file=sys.stderr)
    print()
    for i, item in enumerate(queue.to_review, 1):
        more = f"  (+{item.cluster_size - 1} more)" if item.cluster_size > 1 else ""
        flag = "  [always-review]" if item.exempt and item.action == "review" else ""
        print(f"{i:>3}. [{item.score:>3}] {item.action:<9} {item.record.verdict.verdict.value:<14} "
              f"{item.record.cwe or '-':<9} {item.record.file_path[-50:]}{more}{flag}")
        if item.action == "review":
            brief = review.build(item.record)
            for fact in brief.established:
                print(f"       ✓ {fact[:110]}")
            for n, q in enumerate(brief.questions, 1):
                print(f"       ? {n}. {q.text}")
                for where in q.look_at[:2]:
                    if where:
                        print(f"           смотреть: {where[:100]}")
                if q.if_yes:
                    print(f"           да → {q.if_yes}")
                if q.if_no:
                    print(f"           нет → {q.if_no}")
        elif item.record.recommendation:
            print(f"       {item.record.recommendation}")
        if args.verbose:
            for reason in item.reasons:
                print(f"       · {reason}")
    if args.out:
        out = Path(args.out)
        # A saved row can prove an interruption. Rows alone cannot certify
        # that every stage ran or that the scanner coverage was complete.
        has_errors = any(decision_status(r) == "errors" for r in records)
        payload = queue.as_dict(run_id=run_id, report_count=len(paths), incomplete=True if has_errors else None,
                                automation_by_group=disposition_counts(records))
        try:
            write_report(out, json.dumps(payload, indent=2, ensure_ascii=False))
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"\n  written: {out}", file=sys.stderr)
    return 0
