"""Score saved SAST verdicts against a preselected label map without an API call."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from appsec_triage.evals.plan import BenchSetupError
from appsec_triage.evals.saved import score_saved


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("labels", type=Path, help="JSON object: planned finding ID to adjudicated verdict")
    parser.add_argument("verdicts", type=Path, help="JSONL records from the triage pipeline")
    parser.add_argument("--target", type=float, default=80.0,
                        help="minimum correct automatic share (default 80%%). Always report 80%% and 90%%.")
    args = parser.parse_args()
    try:
        result = score_saved(args.labels, [args.verdicts], args.target, sast_map=True)
    except (OSError, ValueError, BenchSetupError) as exc:
        parser.error(str(exc))
    stats = result["automation"]["sast"]
    in_scope = stats["expected"] - stats["excluded"]
    print(json.dumps({**stats, "in_scope": in_scope, "manual_or_unknown": in_scope - stats["automatic"],
                      "default_policy_upper_bound_pct": result["default_policy_upper_bound_pct"]}, indent=2))
    return 0 if result["target_met"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
