#!/usr/bin/env python3
"""Replay a query set through two retrieval arms and report how they differ.

Two questions, one tool:

  * Is `route=auto` worth making recall's default (backlog a47df8ed)?
        recall_route_ab.py --queries stored.jsonl
  * How different are `/api/v1/search/semantic` and `/api/v1/recall`
    (backlog 29b93cd6)?
        recall_route_ab.py --queries scripts/recall_compare_queries.txt \\
            --baseline similarity --candidate semantic --min-truth 0

Arms: similarity, auto and hierarchical are `POST /api/v1/recall` with that
`route` (the core MCP `recall` runs); semantic and semantic-diverse are
`POST /api/v1/search/semantic`.

It only reads claims, but every recall call writes a `recall_events` audit row
holding the query text, two per recall arm and query (one is the warm-up). Run
it against a staging server, and take any `recall_events` measurement of that
database first.

Queries: a `.jsonl` file holds one `{"query": "...", "limit": 10}` per line
(`limit` optional), which is the only form that carries a multi-line query; any
other file holds one query per line, blank lines and lines starting with `#`
skipped. The report never contains a query: a query is named by its line number.

Reading the report:

  * `overlap` of one query is |A and B| / max(|A|, |B|) over the two pages. A
    short page is the case `auto` exists for, so the denominator is the longer
    page, not the limit. Queries where both pages are empty have no overlap;
    they are counted in `both_empty` and left out of the mean.
  * `auto` differs from `similarity` only where the theme leg ran, so the
    overall mean is near 1 whatever the leg is worth. Read `theme_leg_fired`:
    its `share` is the true sparse-page rate by the server's own test, and its
    overlap, `added` and latency cover those queries alone.
    `changed_without_theme_leg` is the noise floor (approximate index scans,
    concurrent writes).
  * A server whose embedder is down answers recall from its lexical leg alone:
    `auto` can never fire there and `/search/semantic` ranks by a mock vector.
    Such a query is counted in `no_dense_leg` and excluded.
  * Latency is the client's wall clock. Each query is first sent to both arms
    unrecorded, so neither arm pays alone for embedding it, and the arm that
    goes first alternates.

Exit codes: 0 a complete report; 1 a request failed, or no query was usable
(the report is still printed); 2 bad arguments or query file.

Credentials and the API base come from the environment (`_api_client.py`);
the token needs `claims:read`.
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Callable, Optional

import requests

from _api_client import EpiGraphClient

RECALL_PATH = "/api/v1/recall"
SEMANTIC_PATH = "/api/v1/search/semantic"
RECALL_ARMS = ("similarity", "auto", "hierarchical")
SEMANTIC_ARMS = ("semantic", "semantic-diverse")
ARMS = RECALL_ARMS + SEMANTIC_ARMS

# recall clamps a larger limit to 50, /search/semantic to 100: above 50 the two
# arms would be asked for different page sizes.
MAX_LIMIT = 50
MAX_RATE_LIMIT_WAITS = 5
MAX_RETRY_AFTER_SECS = 60.0


class RequestFailed(Exception):
    """An arm did not answer a usable page; never treated as an empty page."""


def load_queries(path: Path, default_limit: int) -> list[dict[str, Any]]:
    """`[{"line", "query", "limit"}]`, or ValueError naming the bad line."""
    out = []
    for n, raw in enumerate(path.read_text(encoding="utf-8").split("\n"), start=1):
        if not raw.strip():
            continue
        limit: Any = default_limit
        if path.suffix == ".jsonl":
            try:
                row = json.loads(raw)
            except ValueError:
                raise ValueError(f"line {n}: not JSON") from None
            query = row.get("query") if isinstance(row, dict) else None
            if not isinstance(query, str) or not query.strip():
                raise ValueError(f'line {n}: needs a non-empty string "query"')
            if row.get("limit") is not None:
                limit = row["limit"]
        elif raw.lstrip().startswith("#"):
            continue
        else:
            query = raw.strip()
        if type(limit) is not int or not 1 <= limit <= MAX_LIMIT:
            raise ValueError(f"line {n}: limit must be an integer in 1..{MAX_LIMIT}")
        out.append({"line": n, "query": query, "limit": limit})
    if not out:
        raise ValueError("no queries")
    return out


def request_for(arm: str, query: str, limit: int, min_truth: Optional[float]) -> tuple[str, dict]:
    if arm in RECALL_ARMS:
        body: dict[str, Any] = {"query": query, "limit": limit, "route": arm}
        if min_truth is not None:
            body["min_truth"] = min_truth
        return RECALL_PATH, body
    body = {"query": query, "limit": limit}
    if arm == "semantic-diverse":
        body["diverse"] = True
    return SEMANTIC_PATH, body


def fetch(
    client: Any, arm: str, q: dict, min_truth: Optional[float],
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """One arm's page for one query: `{ids, ms, theme_leg, no_dense_leg}`.

    A 429 is waited out (its wait is not in `ms`); any other non-200, and a 200
    without a `results` list, raises RequestFailed.
    """
    path, body = request_for(arm, q["query"], q["limit"], min_truth)
    for attempt in range(MAX_RATE_LIMIT_WAITS + 1):
        start = time.perf_counter()
        try:
            resp = client.post(path, json=body, allow_redirects=False)
        except requests.RequestException as e:
            raise RequestFailed(type(e).__name__) from None
        ms = (time.perf_counter() - start) * 1000.0
        if resp.status_code != 429 or attempt == MAX_RATE_LIMIT_WAITS:
            break
        try:
            wait = float(resp.headers.get("Retry-After", ""))
        except ValueError:
            wait = 1.0
        sleep(min(max(wait, 0.0), MAX_RETRY_AFTER_SECS))
    if resp.status_code != 200:
        raise RequestFailed(f"HTTP {resp.status_code}")
    try:
        data = resp.json()
        ids = [r["claim_id"] for r in data["results"]]
    except (ValueError, KeyError, TypeError):
        raise RequestFailed("unexpected response shape") from None
    theme_leg = data.get("theme_leg")
    return {
        "ids": ids,
        "ms": ms,
        "theme_leg": theme_leg,
        # The hybrid path always reports its pool; only the embedder-down
        # lexical fallback reports neither a pool nor a theme leg.
        "no_dense_leg": arm in RECALL_ARMS
        and "n_total_candidates" not in data
        and theme_leg is None,
    }


def overlap(a: list[str], b: list[str]) -> Optional[float]:
    longest = max(len(set(a)), len(set(b)))
    return len(set(a) & set(b)) / longest if longest else None


def percentile(values: list[float], p: float) -> Optional[float]:
    """Nearest-rank percentile, `p` in (0, 100]."""
    if not values:
        return None
    return sorted(values)[math.ceil(p / 100.0 * len(values)) - 1]


def _latency(pages: list[dict]) -> dict[str, Optional[float]]:
    ms = [p["ms"] for p in pages]
    return {
        "median_ms": round(statistics.median(ms), 1) if ms else None,
        "p95_ms": round(percentile(ms, 95), 1) if ms else None,
    }


def _compare(rows: list[dict]) -> dict[str, Any]:
    overlaps = [o for r in rows if (o := overlap(r["a"]["ids"], r["b"]["ids"])) is not None]
    gained = [len(set(r["b"]["ids"]) - set(r["a"]["ids"])) for r in rows]
    lost = [len(set(r["a"]["ids"]) - set(r["b"]["ids"])) for r in rows]
    return {
        "queries": len(rows),
        "both_empty": len(rows) - len(overlaps),
        "overlap_mean": round(statistics.fmean(overlaps), 4) if overlaps else None,
        "overlap_median": round(statistics.median(overlaps), 4) if overlaps else None,
        "overlap_min": round(min(overlaps), 4) if overlaps else None,
        "same_set": sum(1 for g, l in zip(gained, lost) if g == l == 0),
        "same_ranking": sum(1 for r in rows if r["a"]["ids"] == r["b"]["ids"]),
        "gained_by_candidate": sum(gained),
        "lost_by_candidate": sum(lost),
        "baseline_latency": _latency([r["a"] for r in rows]),
        "candidate_latency": _latency([r["b"] for r in rows]),
    }


def summarize(rows: list[dict], failures: list[dict], baseline: str, candidate: str) -> dict:
    """`rows`: `{"line", "limit", "a": page, "b": page}` per answered query."""
    usable = [r for r in rows if not (r["a"]["no_dense_leg"] or r["b"]["no_dense_leg"])]
    report: dict[str, Any] = {
        "baseline": baseline,
        "candidate": candidate,
        "complete": bool(usable) and not failures,
        "requested": len(rows) + len(failures),
        "failed": failures,
        "no_dense_leg": len(rows) - len(usable),
        "all": _compare(usable),
        "baseline_short_pages": sum(
            1 for r in usable if len(r["a"]["ids"]) < min(5, r["limit"])
        ),
    }
    if candidate == "auto":
        fired = [r for r in usable if r["b"]["theme_leg"] is not None]
        report["theme_leg_fired"] = {
            "share": round(len(fired) / len(usable), 4) if usable else None,
            "added": sum(r["b"]["theme_leg"]["added"] for r in fired),
            "queries_with_added": sum(1 for r in fired if r["b"]["theme_leg"]["added"]),
            **_compare(fired),
        }
        report["changed_without_theme_leg"] = sum(
            1
            for r in usable
            if r["b"]["theme_leg"] is None and r["a"]["ids"] != r["b"]["ids"]
        )
    return report


def replay(
    client: Any, queries: list[dict], baseline: str, candidate: str,
    min_truth: Optional[float],
) -> tuple[list[dict], list[dict]]:
    rows, failures = [], []
    for i, q in enumerate(queries):
        order = (baseline, candidate) if i % 2 == 0 else (candidate, baseline)
        pages: dict[str, dict] = {}
        arm = order[0]
        try:
            for arm in order:  # warm-up, discarded
                fetch(client, arm, q, min_truth)
            for arm in order:
                pages[arm] = fetch(client, arm, q, min_truth)
        except RequestFailed as e:
            failures.append({"line": q["line"], "arm": arm, "error": str(e)})
            continue
        rows.append(
            {"line": q["line"], "limit": q["limit"], "a": pages[baseline], "b": pages[candidate]}
        )
    return rows, failures


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(
        description="Replay a query set through two retrieval arms and report overlap and latency."
    )
    p.add_argument("--queries", type=Path, required=True, help="query file (.jsonl, or one per line)")
    p.add_argument("--baseline", choices=ARMS, default="similarity")
    p.add_argument("--candidate", choices=ARMS, default="auto")
    p.add_argument("--limit", type=int, default=10, help="page size where the file names none")
    p.add_argument(
        "--min-truth", type=float,
        help="recall's min_truth (default: the server's); /search/semantic has no such gate, "
        "so pass 0 to compare the two on ranking alone",
    )
    p.add_argument(
        "--per-query", type=Path,
        help="also write one JSON line per query here: line number, claim ids, latencies",
    )
    args = p.parse_args(argv)
    if args.baseline == args.candidate:
        p.error("--baseline and --candidate must differ")
    if not {args.baseline, args.candidate} & set(RECALL_ARMS):
        p.error(
            "one arm must be a recall arm: /search/semantic does not say when its embedder is "
            "down, so two semantic arms could compare mock-vector rankings unnoticed"
        )
    try:
        queries = load_queries(args.queries, args.limit)
    except (OSError, ValueError) as e:
        p.error(f"--queries {args.queries}: {e}")

    client = EpiGraphClient(scopes=["claims:read"])
    rows, failures = replay(client, queries, args.baseline, args.candidate, args.min_truth)
    if args.per_query:
        with args.per_query.open("w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")
    report = summarize(rows, failures, args.baseline, args.candidate)
    print(json.dumps(report, indent=2))
    if not report["all"]["queries"]:
        print("no usable query: see failed / no_dense_leg", file=sys.stderr)
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
