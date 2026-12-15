#!/usr/bin/env python3
"""EpiGraph as a memory-benchmark-harness CommandAdapter (backlog f571353e).

memory-benchmark-harness (pinned in bench-config.json) runs an adapter command
once per event, with the request JSON on stdin and the response JSON on
stdout. This adapter speaks only EpiGraph's HTTP API, against the throwaway
API that scratch-db.sh starts:

- observe: writes the completed turn (question and ground-truth answer) as
  one claim into a bench-only group, with the WRITE token.
- answer: makes ONE recall (POST /api/v1/search/semantic, k pinned) and ONE
  LLM call (model pinned), with a token minted with `claims:read` only. Before
  the answer phase, the first event of a scenario writes the benchmark's seed
  context (for AMA-Bench, the agent trajectory) as claims, with the write
  token. That seeding is the observe side of the protocol: the harness hands
  the seed to every event and has no separate seed event.

The answer phase cannot write: its token has no write scope (`init` checks
the granted scope, and that a claim POST with it is refused). Its client
offers no write call. The visible claim count is read before and after it, and
a change fails the event. `run` then checks the whole run: the API gained
exactly the claims the seed and observe phases report writing.

    eval "$(experiments/memory-bench/scratch-db.sh up --build)"
    python3 experiments/memory-bench/epigraph_adapter.py init \\
        --config experiments/memory-bench/bench-config.json \\
        --state-dir "$MEMBENCH_STATE_DIR" --bench-env "$MEMBENCH_STATE_DIR/bench.env"
    python3 experiments/memory-bench/epigraph_adapter.py run \\
        --config experiments/memory-bench/bench-config.json \\
        --state-dir "$MEMBENCH_STATE_DIR" --harness-dir <harness checkout> --out <score.json>
    experiments/memory-bench/scratch-db.sh teardown "$MEMBENCH_STATE_DIR"

Recall isolation: every memory claim starts with a per-run, per-scenario
marker. The recall over-fetches (`recall.overfetch`), keeps the hits that
carry this scenario's marker, and hands the first k to the model with the
marker removed. A scenario with fewer than k matching hits gets fewer.

Secrets: the client secret stays in bench.env and the tokens stay in the
0600 state file. None of them goes on a command line or into the adapter
command the harness runs.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import ipaddress
import json
import os
import secrets
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS_LIB = HERE.parent.parent / "scripts" / "lib"
STATE_FILE = "adapter-state.json"
LEDGER_FILE = "adapter-ledger.jsonl"
ADAPTER_VERSION = "epigraph-adapter-v1"
SEARCH_PATH = "/api/v1/search/semantic"
# A token is re-minted when it has less than (the LLM timeout + this) left,
# so it cannot expire between the answer phase's before and after counts.
TOKEN_MARGIN_SECS = 120
# Scopes the answer-phase token must not hold.
WRITE_SCOPE_SUFFIXES = (":write", ":admin", ":delete")


class AdapterError(RuntimeError):
    pass


class AnswerPhaseWrote(AdapterError):
    pass


def refuse(message: str):
    """A usage or safety refusal: exit 2 before any request."""
    print(f"epigraph_adapter: {message}", file=sys.stderr)
    raise SystemExit(2)


# --- memories ---------------------------------------------------------------------------

def memories_from_seed(benchmark: str, seed_context, max_items: int, max_chars: int) -> list[str]:
    """The seed context as memory texts, one claim each (capped in count and length).

    AMA-Bench: the task, then one memory per trajectory step (action and
    observation). Any seed with `memory_documents`: one memory per document.
    A benchmark with neither has no seed memories. Add a benchmark here.
    """
    out: list[str] = []
    if not isinstance(seed_context, dict):
        return out
    if benchmark == "ama_bench":
        if seed_context.get("task"):
            out.append(f"Task: {seed_context['task']}")
        for i, step in enumerate(seed_context.get("trajectory") or []):
            if not isinstance(step, dict):
                continue
            idx = step.get("turn_idx", i)
            out.append(f"Step {idx}: action: {step.get('action')}\n"
                       f"observation: {step.get('observation')}")
    else:
        for doc in seed_context.get("memory_documents") or []:
            content = doc.get("content") if isinstance(doc, dict) else None
            if isinstance(content, str) and content.strip():
                out.append(content)
    return [m[:max_chars] for m in out[:max_items]]


def memory_from_turn(request: dict) -> str:
    turn = request.get("turn") or {}
    return f"Question: {turn.get('prompt')}\nAnswer: {request.get('actual_answer')}"


def scenario_key(benchmark, config, scenario_id) -> str:
    raw = f"{benchmark}:{config or 'default'}:{scenario_id}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def scenario_marker(run_id, benchmark, config, scenario_id) -> str:
    return f"[mb:{run_id}:{scenario_key(benchmark, config, scenario_id)}]"


# --- HTTP ----------------------------------------------------------------------------------

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def require_loopback(base_url: str) -> None:
    """Refuse a non-loopback API. A deployment behind a reverse proxy on the
    same host IS on loopback; what keeps the bench off it is that bench.env's
    client credentials exist only in the scratch database (see the README)."""
    host = urllib.parse.urlparse(base_url).hostname or ""
    try:
        loop = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loop = False
    if not loop:
        refuse("the bench API must be on loopback (the scratch API scratch-db.sh "
               "starts), never a deployment")


def http(base_url, method, path, token=None, body=None, query=None, timeout=60):
    url = base_url.rstrip("/") + path
    if query:
        url += "?" + urllib.parse.urlencode(query)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        raw = err.read()
        try:
            return err.code, json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            return err.code, {"raw": raw[:200].decode(errors="replace")}


class ReadOnlyApi:
    """The answer phase's client: GETs and the recall POST, nothing else."""

    def __init__(self, base_url: str, token: str):
        self.base_url, self.token = base_url, token
        self.reads = 0

    def _call(self, method, path, body=None, query=None):
        if not (method == "GET" or (method == "POST" and path == SEARCH_PATH)):
            raise AnswerPhaseWrote(f"answer phase refused {method} {path}")
        self.reads += 1
        status, out = http(self.base_url, method, path, self.token, body, query)
        if status != 200:
            raise AdapterError(f"{method} {path} answered {status}")
        return out

    def claims_total(self) -> int:
        return int(self._call("GET", "/api/v1/claims", query={"limit": 1})["total"])

    def search(self, query: str, limit: int, min_similarity: float) -> list[dict]:
        out = self._call("POST", SEARCH_PATH, body={"query": query, "limit": limit,
                                                    "min_similarity": min_similarity})
        return out.get("results") or []


# --- state and tokens -------------------------------------------------------------------------

def read_env_file(path) -> dict:
    """KEY=VALUE lines (as scratch-db.sh writes bench.env); never sourced."""
    out = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k] = v
    return out


def load_state(state_dir) -> dict:
    with open(Path(state_dir) / STATE_FILE) as f:
        return json.load(f)


def save_state(state_dir, state) -> None:
    path = Path(state_dir) / STATE_FILE
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(state, f, indent=2, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def append_ledger(state_dir, entry) -> None:
    fd = os.open(Path(state_dir) / LEDGER_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")


def mint(base_url, creds, scope) -> dict:
    status, out = http(base_url, "POST", "/oauth/token", body={
        "grant_type": "client_credentials", "client_id": creds["EPIGRAPH_BENCH_CLIENT_ID"],
        "client_secret": creds["EPIGRAPH_BENCH_CLIENT_SECRET"], "scope": scope})
    if status != 200 or not out.get("access_token"):
        raise AdapterError(f"the client_credentials grant answered {status}")
    return {"token": out["access_token"], "scopes": sorted((out.get("scope") or "").split()),
            "expires_at": time.time() + int(out.get("expires_in") or 0)}


def check_read_only(base_url, read, agent_id, group_id) -> None:
    """The answer-phase token must hold no write scope and must be refused a write."""
    bad = [s for s in read["scopes"] if s.endswith(WRITE_SCOPE_SUFFIXES)]
    if bad:
        raise AdapterError(f"the answer-phase token was granted write scopes {bad}")
    status, _ = http(base_url, "POST", "/api/v1/claims", read["token"], body={
        "content": "memory-bench read-only probe: this write must be refused",
        "agent_id": agent_id, "group_id": group_id, "labels": ["memory-bench"]})
    if status not in (401, 403):
        raise AdapterError(f"the answer-phase token's claim write answered {status}, not 403")


def fresh_tokens(state, state_dir) -> dict:
    """Re-mint a token close to expiry (an OAuth write, never inside the answer phase)."""
    changed = False
    creds = None
    slack = int(state["config"]["llm"]["timeout_secs"]) + TOKEN_MARGIN_SECS
    for kind in ("write_token", "read_token"):
        if state[kind]["expires_at"] - time.time() < slack:
            creds = creds or read_env_file(state["bench_env"])
            scope = state["config"]["scopes"]["write" if kind == "write_token" else "read"]
            state[kind] = mint(state["base_url"], creds, scope)
            changed = True
    if changed:
        check_read_only(state["base_url"], state["read_token"], state["agent_id"],
                        state["group_id"])
        save_state(state_dir, state)
    return state


def load_config(path) -> dict:
    with open(path) as f:
        cfg = json.load(f)
    if cfg["benchmark"].get("concurrency") != 1:
        refuse("benchmark.concurrency must be 1: the answer phase's before/after "
               "claim count needs one event at a time")
    if cfg["scopes"]["read"].split() != ["claims:read"]:
        refuse("scopes.read must be exactly claims:read")
    return cfg


# --- writes (seed and observe phases) -----------------------------------------------------------

def write_memories(state, marker, texts, kind) -> int:
    created = 0
    for text in texts:
        status, out = http(state["base_url"], "POST", "/api/v1/claims",
                           state["write_token"]["token"], body={
                               "content": f"{marker} {text}", "agent_id": state["agent_id"],
                               "group_id": state["group_id"], "labels": ["memory-bench"],
                               "if_not_exists": True,
                               "properties": {"memory_bench_run": state["run_id"],
                                              "memory_bench_kind": kind}})
        if status not in (200, 201):
            raise AdapterError(f"a {kind} write answered {status}")
        created += bool(out.get("was_created"))
    return created


# --- LLM ---------------------------------------------------------------------------------------

def llm_call(cfg, prompt: str) -> str:
    llm = cfg["llm"]
    if llm.get("command"):
        proc = subprocess.run(shlex.split(llm["command"]), input=prompt, capture_output=True,
                              text=True, timeout=llm["timeout_secs"])
        if proc.returncode != 0:
            raise AdapterError(f"the LLM command exited {proc.returncode}")
        return proc.stdout.strip()
    sys.path.insert(0, str(SCRIPTS_LIB))
    from claude_cli import NO_TOOLS_ARGS, claude_cli_call
    return asyncio.run(claude_cli_call(prompt, timeout_secs=llm["timeout_secs"],
                                       model=llm["model"], extra_args=NO_TOOLS_ARGS))


PROMPT = """You answer a question about an agent's past work, using only the memories below.

Memories:
{memories}

Question: {question}

Answer with the answer only, in as few words as the question allows."""


# --- events ------------------------------------------------------------------------------------

def handle_event(state_dir, request: dict) -> dict:
    state = fresh_tokens(load_state(state_dir), state_dir)
    cfg = state["config"]
    bench, conf, sid = request.get("benchmark"), request.get("config"), request.get("scenario_id")
    key = scenario_key(bench, conf, sid)
    marker = scenario_marker(state["run_id"], bench, conf, sid)
    event = request.get("event")

    if event == "observe":
        created = write_memories(state, marker, [memory_from_turn(request)], "observe")
        append_ledger(state_dir, {"event": "observe", "scenario": key, "created": created})
        return {"ok": True, "metadata": {"memory_writes": created}}
    if event != "answer":
        raise AdapterError(f"unknown event {event!r}")

    # Seed phase (write token), once per scenario.
    seed_writes = 0
    if key not in state["seeded"]:
        mem = cfg["memory"]
        texts = memories_from_seed(bench, request.get("seed_context"), mem["max_seed_items"],
                                   mem["max_chars"])
        seed_writes = write_memories(state, marker, texts, "seed")
        state["seeded"][key] = len(texts)
        save_state(state_dir, state)
        append_ledger(state_dir, {"event": "seed", "scenario": key, "created": seed_writes})

    question = str((request.get("turn") or {}).get("prompt") or "")
    prediction, memories, meta = answer_phase(state, state_dir, key, marker, question, PROMPT)
    return {
        "prediction": prediction,
        "retrieved_context": memories,
        "metadata": dict(meta, memory_writes=0, answer_phase_writes=0,
                         seed_writes=seed_writes, k=cfg["recall"]["k"],
                         model=cfg["llm"]["model"], adapter=ADAPTER_VERSION),
    }


def answer_phase(state, state_dir, key, marker, question, prompt_template):
    """ONE recall and ONE LLM call with the read-only client only.

    Reads the visible claim count before and after and raises AnswerPhaseWrote
    when it changed. The ledger entry is written even when the phase fails
    (answer_phase_writes stays None: unmeasured). `prompt_template` takes
    {memories} and {question}. Returns (prediction, memories, metadata).
    """
    cfg = state["config"]
    api = ReadOnlyApi(state["base_url"], state["read_token"]["token"])
    rc = cfg["recall"]
    entry = {"event": "answer", "scenario": key, "created": 0, "answer_phase_writes": None}
    try:
        before = api.claims_total()
        hits = api.search(f"{marker} {question}", rc["overfetch"], rc["min_similarity"])
        mine = [h for h in hits if str(h.get("statement", "")).startswith(marker + " ")]
        memories = [h["statement"][len(marker) + 1:] for h in mine[: rc["k"]]]
        prompt = prompt_template.format(
            memories="\n".join(f"- {m}" for m in memories) or "(none)", question=question)
        prediction = llm_call(cfg, prompt)
        after = api.claims_total()
        entry["answer_phase_writes"] = after - before
    finally:
        append_ledger(state_dir, entry)
    if after != before:
        raise AnswerPhaseWrote(f"the answer phase saw the claim count change by "
                               f"{after - before}")
    return prediction, memories, {"memory_reads": api.reads, "recall_hits": len(hits),
                                  "recall_hits_in_scenario": len(mine)}


# --- commands -------------------------------------------------------------------------------------

def cmd_init(args) -> int:
    cfg = load_config(args.config)
    creds = read_env_file(args.bench_env)
    base = creds.get("EPIGRAPH_BENCH_BASE_URL", "")
    require_loopback(base)
    write = mint(base, creds, cfg["scopes"]["write"])
    status, me = http(base, "GET", "/api/v1/agents/me", write["token"])
    if status != 200:
        raise AdapterError(f"GET /api/v1/agents/me answered {status}")
    run_id = secrets.token_hex(4)
    status, group = http(base, "POST", "/api/v1/groups", write["token"], body={
        "name": f"memory-bench {run_id}", "group_public_key": secrets.token_hex(32)})
    if status not in (200, 201):
        raise AdapterError(f"creating the bench group answered {status}")
    read = mint(base, creds, cfg["scopes"]["read"])
    check_read_only(base, read, me["agent_id"], group["group_id"])
    save_state(args.state_dir, {
        "base_url": base, "bench_env": str(Path(args.bench_env).resolve()),
        "agent_id": me["agent_id"], "group_id": group["group_id"], "run_id": run_id,
        "write_token": write, "read_token": read, "seeded": {}, "config": cfg,
    })
    print(f"epigraph_adapter: ready (run {run_id}); answer-phase token scopes "
          f"{read['scopes']}", file=sys.stderr)
    return 0


def cmd_event(args) -> int:
    request = json.loads(sys.stdin.read())
    print(json.dumps(handle_event(args.state_dir, request)))
    return 0


def cmd_run(args) -> int:
    state = load_state(args.state_dir)
    cfg = state["config"]
    if load_config(args.config) != cfg:
        print("epigraph_adapter: --config differs from the config init pinned in the "
              "state; re-run init", file=sys.stderr)
        return 2
    harness = cfg["harness"]
    head = subprocess.run(["git", "-C", args.harness_dir, "rev-parse", "HEAD"],
                          capture_output=True, text=True)
    if head.returncode != 0 or head.stdout.strip() != harness["commit"]:
        print("epigraph_adapter: the harness checkout is not at the pinned commit "
              f"{harness['commit']}", file=sys.stderr)
        return 2
    state = fresh_tokens(state, args.state_dir)
    reader = ReadOnlyApi(state["base_url"], state["read_token"]["token"])
    ledger = Path(args.state_dir) / LEDGER_FILE
    ledger_start = len(ledger.read_text().splitlines()) if ledger.exists() else 0
    claims_start = reader.claims_total()

    adapter_cmd = " ".join(shlex.quote(p) for p in (
        sys.executable, str(Path(__file__).resolve()), "event", "--state-dir",
        str(Path(args.state_dir).resolve())))
    b = cfg["benchmark"]
    cmd = [p.replace("{harness_dir}", args.harness_dir) for p in harness["command"]] + [
        "run", "--benchmarks", b["name"], "--adapter-command", adapter_cmd,
        "--limit", str(b["limit"]), "--offset", str(b["offset"]),
        "--max-turns-per-scenario", str(b["max_turns_per_scenario"]),
        "--concurrency", "1", "--out", args.out]
    harness_rc = subprocess.run(cmd).returncode

    state = fresh_tokens(load_state(args.state_dir), args.state_dir)
    reader = ReadOnlyApi(state["base_url"], state["read_token"]["token"])
    claims_end = reader.claims_total()
    entries = [json.loads(line) for line in ledger.read_text().splitlines()[ledger_start:]]
    answers = [e for e in entries if e["event"] == "answer"]
    writes = sum(e["created"] for e in entries if e["event"] in ("seed", "observe"))
    answer_writes = sum(e["answer_phase_writes"] or 0 for e in answers)
    clean = (answer_writes == 0 and claims_end - claims_start == writes
             and all(e["answer_phase_writes"] is not None for e in answers))
    audit = {
        "pins": {"harness_repository": harness["repository"], "harness_commit": harness["commit"],
                 "benchmark": b["name"], "limit": b["limit"], "offset": b["offset"],
                 "max_turns_per_scenario": b["max_turns_per_scenario"],
                 "k": cfg["recall"]["k"], "overfetch": cfg["recall"]["overfetch"],
                 "model": cfg["llm"]["model"], "seed": cfg["seed"],
                 "adapter": ADAPTER_VERSION},
        "harness_exit_code": harness_rc,
        "answer_events": len(answers),
        "answer_events_unmeasured": sum(e["answer_phase_writes"] is None for e in answers),
        "answer_phase_writes_total": answer_writes,
        "seed_and_observe_writes": writes,
        "claims_delta": claims_end - claims_start,
        "no_answer_phase_writes": clean,
    }
    Path(args.out + ".epigraph.json").write_text(json.dumps(audit, indent=2, sort_keys=True))
    print(json.dumps(audit, indent=2, sort_keys=True), file=sys.stderr)
    if harness_rc != 0:
        return harness_rc
    return 0 if clean else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="EpiGraph CommandAdapter for "
                                             "memory-benchmark-harness")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init", help="mint the tokens, create the bench group, write state")
    p.add_argument("--config", required=True)
    p.add_argument("--state-dir", required=True)
    p.add_argument("--bench-env", required=True, help="bench.env written by scratch-db.sh up")
    p = sub.add_parser("event", help="one harness event: request on stdin, response on stdout")
    p.add_argument("--state-dir", required=True)
    p = sub.add_parser("run", help="run the pinned harness with this adapter, then audit")
    p.add_argument("--config", required=True,
                   help="must be the config init used (init copied it into the state)")
    p.add_argument("--state-dir", required=True)
    p.add_argument("--harness-dir", required=True)
    p.add_argument("--out", required=True, help="the harness's score file")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "init":
            return cmd_init(args)
        if args.cmd == "event":
            return cmd_event(args)
        return cmd_run(args)
    except AdapterError as exc:
        print(f"epigraph_adapter: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
