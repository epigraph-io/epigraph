#!/usr/bin/env python3
"""The memory bench's LoCoMo arm, over the same EpiGraph adapter (backlog de5060cf).

LoCoMo (snap-research/locomo, pinned in locomo-config.json) is a set of long
two-person conversations with question/answer pairs in five categories. This
arm runs it against the throwaway API scratch-db.sh starts, with the state
`epigraph_adapter.py init` writes:

- observe: every dialog line of a conversation becomes ONE claim in the bench
  group (write token). The claim carries the line's id, its session's date
  and time, the speaker and the text, so two identical lines stay two claims.
- answer: for each sampled question, the adapter's own answer phase: ONE
  recall and ONE LLM call on the claims:read-only token, with the claim count
  read before and after (epigraph_adapter.answer_phase).
- judge: ONE call per answer to a blind judge (locomo_judge.py) that sees the
  question, the gold answer and the response only.
- score: LoCoMo's token F1 per category (locomo_scoring.py) and the judge's
  grades, per question and per category.

    eval "$(experiments/memory-bench/scratch-db.sh up --build)"
    L=experiments/memory-bench/locomo
    python3 $L/locomo_arm.py fetch --config $L/locomo-config.json --out <dir>/locomo10.json
    python3 experiments/memory-bench/epigraph_adapter.py init --config $L/locomo-config.json \\
        --state-dir "$MEMBENCH_STATE_DIR" --bench-env "$MEMBENCH_STATE_DIR/bench.env"
    python3 $L/locomo_arm.py run --config $L/locomo-config.json --state-dir "$MEMBENCH_STATE_DIR" \\
        --data <dir>/locomo10.json --out-dir <dir>/run
    experiments/memory-bench/scratch-db.sh teardown "$MEMBENCH_STATE_DIR"

Every phase is resumable: `run --phases answer` skips the questions already in
answers.jsonl, `--phases judge` the ones already in judge.jsonl. Run outputs
hold the dataset's text: keep them out of the repository.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import sys
import urllib.request
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import epigraph_adapter as ea  # noqa: E402
import locomo_judge as lj  # noqa: E402
from locomo_scoring import CATEGORIES, score_answer  # noqa: E402

ARM_VERSION = "locomo-arm-v1"
PHASES = ("observe", "answer", "judge", "score")
_SESSION_KEY = re.compile(r"session_(\d+)")
_LINE_ID = re.compile(r"^\[([^\]]+)\] ")

PROMPT = """You answer a question about a recorded conversation between two people, using only the memories below. Each memory is one line of the conversation: its line id, the date and time of its session, the speaker, and what they said.

Memories:
{memories}

Question: {question}

Answer with the answer only, in as few words as the question allows. Give a date as a calendar date, resolving a relative phrase ("last week") against the date of the session it was said in. If the memories do not contain the answer, reply exactly: Not mentioned in the conversation."""


# --- dataset ----------------------------------------------------------------------------------

def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def fetch(cfg, out) -> None:
    """Download the pinned dataset file and refuse it unless its sha256 matches."""
    ds = cfg["dataset"]
    out = Path(out)
    if out.exists() and sha256_file(out) == ds["sha256"]:
        return
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".part")
    with urllib.request.urlopen(ds["url"], timeout=120) as resp, open(tmp, "wb") as f:
        f.write(resp.read())
    got = sha256_file(tmp)
    if got != ds["sha256"]:
        tmp.unlink()
        raise ea.AdapterError(f"the fetched dataset's sha256 is {got}, not the pinned "
                              f"{ds['sha256']}")
    os.replace(tmp, out)


def load_dataset(cfg, path) -> list[dict]:
    got = sha256_file(path)
    if got != cfg["dataset"]["sha256"]:
        raise ea.AdapterError(f"--data's sha256 is {got}, not the pinned "
                              f"{cfg['dataset']['sha256']}; run fetch")
    with open(path) as f:
        return json.load(f)


def conversation_lines(sample: dict, max_chars: int) -> list[str]:
    """One memory text per dialog line, in session order."""
    conv = sample["conversation"]
    sessions = sorted((int(m.group(1)), k) for k in conv
                      if (m := _SESSION_KEY.fullmatch(k)))
    out = []
    for _, key in sessions:
        when = conv.get(f"{key}_date_time", "")
        for line in conv[key]:
            text = f"[{line['dia_id']}] {when} | {line['speaker']}: {line['text']}"
            if line.get("blip_caption"):
                text += f" [shares a photo: {line['blip_caption']}]"
            out.append(text[:max_chars])
    return out


def sample_questions(sample: dict, per_category: int, seed) -> list[dict]:
    """Up to `per_category` questions of each category, a fixed draw per
    (seed, conversation), in dataset order within a category."""
    sid = sample["sample_id"]
    rng = random.Random(f"{seed}/{sid}")
    by_cat = defaultdict(list)
    for i, qa in enumerate(sample["qa"]):
        by_cat[qa["category"]].append(i)
    out = []
    for cat in sorted(by_cat):
        for i in sorted(rng.sample(by_cat[cat], min(per_category, len(by_cat[cat])))):
            qa = sample["qa"][i]
            gold = qa.get("answer")
            out.append({"qid": f"{sid}/q{i:03d}", "sample_id": sid, "qa_index": i,
                        "category": cat, "question": qa["question"],
                        "gold": None if gold is None else str(gold),
                        "adversarial_answer": qa.get("adversarial_answer")})
    return out


def selected(cfg, data) -> list[dict]:
    s = cfg["sample"]
    return data[s["conversation_offset"]: s["conversation_offset"] + s["conversations"]]


def marker_for(state, sample) -> tuple[str, str]:
    key = ea.scenario_key("locomo", None, sample["sample_id"])
    return key, ea.scenario_marker(state["run_id"], "locomo", None, sample["sample_id"])


# --- outputs ----------------------------------------------------------------------------------

def read_jsonl(path) -> list[dict]:
    if not Path(path).exists():
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def append_jsonl(path, row) -> None:
    with open(path, "a") as f:
        f.write(json.dumps(row, sort_keys=True) + "\n")


# --- phases -----------------------------------------------------------------------------------

def phase_observe(state, state_dir, cfg, data, out_dir) -> int:
    writes = 0
    for sample in selected(cfg, data):
        state = ea.fresh_tokens(state, state_dir)
        key, marker = marker_for(state, sample)
        lines = conversation_lines(sample, cfg["memory"]["max_chars"])
        created = ea.write_memories(state, marker, lines, "observe")
        ea.append_ledger(state_dir, {"event": "observe", "scenario": key, "created": created})
        append_jsonl(out_dir / "observe.jsonl", {"sample_id": sample["sample_id"],
                                                 "lines": len(lines), "created": created})
        writes += created
    return writes


def phase_answer(state, state_dir, cfg, data, out_dir) -> int:
    done = {r["qid"] for r in read_jsonl(out_dir / "answers.jsonl")}
    n = 0
    for sample in selected(cfg, data):
        key, marker = marker_for(state, sample)
        for q in sample_questions(sample, cfg["sample"]["questions_per_category"], cfg["seed"]):
            if q["qid"] in done:
                continue
            # Re-mint (an OAuth write) here, never inside the answer phase.
            state = ea.fresh_tokens(state, state_dir)
            prediction, memories, meta = ea.answer_phase(state, state_dir, key, marker,
                                                         q["question"], PROMPT)
            ids = [m.group(1) for m in map(_LINE_ID.match, memories) if m]
            append_jsonl(out_dir / "answers.jsonl", dict(
                q, prediction=prediction, retrieved_line_ids=ids, model=cfg["llm"]["model"],
                **meta))
            n += 1
    return n


def phase_judge(cfg, out_dir) -> tuple[int, int]:
    done = {r["qid"] for r in read_jsonl(out_dir / "judge.jsonl")}
    judge_cfg = {"llm": cfg["judge"]}
    graded = failed = 0
    for row in read_jsonl(out_dir / "answers.jsonl"):
        if row["qid"] in done:
            continue
        prompt = lj.build_prompt(row)
        grade = None
        for _ in range(2):
            grade = lj.parse_grade(ea.llm_call(judge_cfg, prompt))
            if grade:
                break
        if grade is None:
            failed += 1
            print(f"locomo_arm: the judge's reply for {row['qid']} did not parse",
                  file=sys.stderr)
            continue
        append_jsonl(out_dir / "judge.jsonl", {"qid": row["qid"], "rubric": lj.RUBRIC_VERSION,
                                               "model": cfg["judge"]["model"],
                                               "grade": grade})
        graded += 1
    return graded, failed


def _mean(xs):
    return sum(xs) / len(xs) if xs else None


def model_of(rows, name, configured):
    """The one model that wrote `rows`. The rows say it, not the config: a score
    can run long after the answers, under a config that has since changed. With
    no rows, the configured model."""
    models = {r.get("model") for r in rows}
    if len(models) > 1:
        ea.refuse(f"{name} mixes rows from models {sorted(map(str, models))}; "
                  "score one model per --out-dir")
    return models.pop() if models else configured


def phase_score(cfg, out_dir) -> dict:
    answers = read_jsonl(out_dir / "answers.jsonl")
    graded_rows = read_jsonl(out_dir / "judge.jsonl")
    model = model_of(answers, "answers.jsonl", cfg["llm"]["model"])
    judge_model = model_of(graded_rows, "judge.jsonl", cfg["judge"]["model"])
    grades = {r["qid"]: r["grade"] for r in graded_rows}
    rows = []
    for a in answers:
        rows.append({"qid": a["qid"], "category": a["category"],
                     "f1": score_answer(a["category"], a["prediction"], a["gold"]),
                     "grade": grades.get(a["qid"])})
    with open(out_dir / "scores.jsonl", "w") as f:
        for r in rows:
            f.write(json.dumps(r, sort_keys=True) + "\n")

    def judge_block(rs):
        graded = [r["grade"] for r in rs if r["grade"]]
        return {"graded": len(graded), "unjudged": len(rs) - len(graded),
                **{g: graded.count(g) for g in lj.GRADES},
                "score": _mean([lj.GRADE_POINTS[g] for g in graded])}

    by_cat = {}
    for cat in sorted({r["category"] for r in rows}):
        rs = [r for r in rows if r["category"] == cat]
        by_cat[f"{cat} {CATEGORIES.get(cat, '?')}"] = {
            "n": len(rs), "f1": _mean([r["f1"] for r in rs]), "judge": judge_block(rs)}
    audits = read_jsonl(out_dir / "audit.jsonl")
    s, ds = cfg["sample"], cfg["dataset"]
    summary = {
        "pins": {"arm": ARM_VERSION, "adapter": ea.ADAPTER_VERSION,
                 "dataset_repository": ds["repository"], "dataset_commit": ds["commit"],
                 "dataset_sha256": ds["sha256"], "conversations": s["conversations"],
                 "conversation_offset": s["conversation_offset"],
                 "questions_per_category": s["questions_per_category"], "seed": cfg["seed"],
                 "k": cfg["recall"]["k"], "overfetch": cfg["recall"]["overfetch"],
                 "model": model, "judge_model": judge_model,
                 "judge_rubric": lj.RUBRIC_VERSION},
        "questions": len(rows),
        "f1": _mean([r["f1"] for r in rows]),
        "judge": judge_block(rows),
        "by_category": by_cat,
        "no_answer_phase_writes": bool(audits) and all(a["no_answer_phase_writes"]
                                                       for a in audits),
        "audits": audits,
    }
    (out_dir / "score.json").write_text(json.dumps(summary, indent=2, sort_keys=True))
    return summary


# --- run ---------------------------------------------------------------------------------------

def load_locomo_config(path) -> dict:
    cfg = ea.load_config(path)
    if cfg["benchmark"].get("name") != "locomo":
        ea.refuse("the config's benchmark.name must be locomo")
    return cfg


def cmd_run(args) -> int:
    cfg = load_locomo_config(args.config)
    phases = [p for p in args.phases.split(",") if p]
    unknown = sorted(set(phases) - set(PHASES))
    if unknown:
        ea.refuse(f"unknown phases {unknown}; choose from {list(PHASES)}")
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rc = 0
    if "observe" in phases or "answer" in phases:
        state = ea.load_state(args.state_dir)
        if state["config"] != cfg:
            print("locomo_arm: --config differs from the config init pinned in the state; "
                  "re-run epigraph_adapter.py init with it", file=sys.stderr)
            return 2
        ea.require_loopback(state["base_url"])
        data = load_dataset(cfg, args.data)
        state = ea.fresh_tokens(state, args.state_dir)
        reader = ea.ReadOnlyApi(state["base_url"], state["read_token"]["token"])
        ledger = Path(args.state_dir) / ea.LEDGER_FILE
        ledger_start = len(ledger.read_text().splitlines()) if ledger.exists() else 0
        claims_start = reader.claims_total()
        try:
            if "observe" in phases:
                phase_observe(state, args.state_dir, cfg, data, out_dir)
            if "answer" in phases:
                phase_answer(ea.load_state(args.state_dir), args.state_dir, cfg, data, out_dir)
        finally:
            state = ea.fresh_tokens(ea.load_state(args.state_dir), args.state_dir)
            reader = ea.ReadOnlyApi(state["base_url"], state["read_token"]["token"])
            claims_end = reader.claims_total()
            # A run whose first write failed may have no ledger yet.
            lines = ledger.read_text().splitlines() if ledger.exists() else []
            entries = [json.loads(x) for x in lines[ledger_start:]]
            answers = [e for e in entries if e["event"] == "answer"]
            writes = sum(e["created"] for e in entries if e["event"] == "observe")
            answer_writes = sum(e["answer_phase_writes"] or 0 for e in answers)
            audit = {
                "phases": [p for p in phases if p in ("observe", "answer")],
                "answer_events": len(answers),
                "answer_events_unmeasured": sum(e["answer_phase_writes"] is None
                                                for e in answers),
                "answer_phase_writes_total": answer_writes,
                "observe_writes": writes,
                "claims_delta": claims_end - claims_start,
            }
            audit["no_answer_phase_writes"] = (
                answer_writes == 0 and audit["claims_delta"] == writes
                and audit["answer_events_unmeasured"] == 0)
            append_jsonl(out_dir / "audit.jsonl", audit)
            print(json.dumps(audit, sort_keys=True), file=sys.stderr)
        if not audit["no_answer_phase_writes"]:
            rc = 1
    if "judge" in phases:
        _, failed = phase_judge(cfg, out_dir)
        if failed:
            rc = rc or 1
    if "score" in phases:
        summary = phase_score(cfg, out_dir)
        print(json.dumps({k: summary[k] for k in ("questions", "f1", "judge",
                                                  "no_answer_phase_writes")},
                         sort_keys=True), file=sys.stderr)
    return rc


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="the memory bench's LoCoMo arm")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("fetch", help="download the pinned dataset file and check its sha256")
    p.add_argument("--config", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("run", help="observe, answer, judge and score against the scratch API")
    p.add_argument("--config", required=True, help="the config init pinned in the state")
    p.add_argument("--state-dir", required=True)
    p.add_argument("--data", required=True, help="the file fetch wrote")
    p.add_argument("--out-dir", required=True)
    p.add_argument("--phases", default=",".join(PHASES))
    args = ap.parse_args(argv)
    try:
        if args.cmd == "fetch":
            fetch(load_locomo_config(args.config), args.out)
            return 0
        return cmd_run(args)
    except ea.AdapterError as exc:
        print(f"locomo_arm: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
