#!/usr/bin/env python3
"""A stand-in for `memorybench run` (memory-benchmark-harness's CLI).

It takes the harness's `run` arguments, loads AMA-Bench-shaped scenarios from
the JSONL file named by FAKE_HARNESS_SCENARIOS, and drives the adapter
command exactly as the harness's CommandAdapter and runner do: per turn, one
fresh process for `answer` (expected_answer withheld), then one for
`observe` (expected answer shown); request JSON on stdin, response JSON on
stdout. It writes the harness's report shape to --out.
"""
import argparse
import json
import os
import shlex
import subprocess
import sys


def invoke(command, payload, require_response):
    proc = subprocess.run(shlex.split(command), input=json.dumps(payload),
                          capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip())
    if not require_response and not proc.stdout.strip():
        return {}
    return json.loads(proc.stdout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command")
    ap.add_argument("--benchmarks", nargs="+", required=True)
    ap.add_argument("--adapter-command", required=True)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--offset", type=int, default=0)
    ap.add_argument("--max-turns-per-scenario", type=int, default=0)
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--out", required=True)
    ns = ap.parse_args()
    assert ns.command == "run", ns.command
    with open(os.environ["FAKE_HARNESS_SCENARIOS"]) as f:
        scenarios = [json.loads(line) for line in f if line.strip()]
    scenarios = scenarios[ns.offset:]
    if ns.limit:
        scenarios = scenarios[: ns.limit]
    results = []
    for sc in scenarios:
        turns = sc["sessions"]
        if ns.max_turns_per_scenario:
            turns = turns[: ns.max_turns_per_scenario]
        for idx, turn in enumerate(turns):
            base = {"benchmark": sc["benchmark"], "config": sc["config"],
                    "scenario_id": sc["scenario_id"], "seed_context": sc["seed_context"]}
            try:
                resp = invoke(ns.adapter_command, {
                    "event": "answer", **base,
                    "turn": dict(turn, expected_answer=None),
                    "history_length": idx, "allow_oracle": False}, True)
                error = None
            except Exception as exc:  # noqa: BLE001
                resp, error = {}, str(exc)
            results.append({"scenario_id": sc["scenario_id"], "turn_index": turn["turn_index"],
                            "prediction": resp.get("prediction"),
                            "expected_answer": turn["expected_answer"],
                            "exact_match": resp.get("prediction") == turn["expected_answer"],
                            "retrieved_context": resp.get("retrieved_context"),
                            "error": error, "metadata": resp.get("metadata") or {}})
            if error is None:
                invoke(ns.adapter_command, {
                    "event": "observe", **base, "turn": turn,
                    "prediction": resp.get("prediction"),
                    "actual_answer": turn["expected_answer"]}, False)
    report = {"adapter": "command:" + ns.adapter_command, "benchmarks": ns.benchmarks,
              "scenario_count": len(scenarios), "turn_count": len(results),
              "summary": {"turns": len(results),
                          "exact_match": sum(r["exact_match"] for r in results)},
              "results": results}
    with open(ns.out, "w") as f:
        json.dump(report, f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
