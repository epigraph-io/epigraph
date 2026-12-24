#!/usr/bin/env python3
"""Daily reconciler: catch backlog items that were resolved via free-text
"Resolves <UUID>" claims without using the resolve_backlog_item tool.

Scans open backlog claims, looks for [resolved] claims created in the past
RECON_WINDOW_DAYS that mention the backlog UUID. PATCHes unambiguous matches.
Ambiguous matches are appended to docs/superpowers/reports/reconciler-needs-review.log
for human triage.

A match is unambiguous when exactly one [resolved] claim names the item, that
claim STATES that it resolves it (`match_resolutions`: "Resolves <id>" opening
the claim or a sentence, and nothing in the claim says part of the work is
left), and no other open item shares the 8-character prefix it used. An item
that is only named near a resolution word (a follow-up, a negated or partial
resolution) goes to review and is never patched.

Output, last line: `Reconciler: patched=N needs_review=M apply=<bool>`.

- Dry run (default): N is the number of unambiguous matches an `--apply`
  run WOULD patch. Each one is also printed, before the summary, as
  `WOULD-PATCH <backlog_id> via <resolved_claim_id>`; those lines are the
  operator's apply list. No label PATCH is sent.
- `--apply`: N is the number of PATCHes that SUCCEEDED. A failed PATCH
  (HTTP error or transport error) prints `FAIL <backlog_id>: <error>` to
  stderr, and the run exits 1 if any FAIL was printed, so a scheduled apply
  alerts instead of reporting a quiet `patched=0`.

In both modes, ambiguous matches are appended to the needs-review log
(its directory is created if missing).

M counts open backlog items whose match is ambiguous, in both modes.

Schedule: daily. Idempotent. Safe to run repeatedly.
"""
import argparse
import datetime
import os
import re
import sys
from pathlib import Path

import httpx

# PR-03: the token is MANDATORY now, not just for the PATCH.
#
# Every route this script reads — including `/api/v1/claims/by-labels` — moved
# from the anonymous router to the authenticated one, so degrading to no
# Authorization header no longer means "read-only mode", it means every request
# 401s. Failing loudly at startup beats a run that reports zero backlog items
# because it could not read any.
#
# Mint it through the token endpoint, e.g. with `python3 scripts/_api_client.py`
# (a client_credentials exchange for a service client), never by signing one
# locally. The API derives the token's `agent_id` (the caller's read authority)
# from the OAuth client.
TOKEN = os.environ.get("EPIGRAPH_TOKEN")
if not TOKEN:
    sys.exit(
        "EPIGRAPH_TOKEN is required.\n"
        "  Mint one through the token endpoint, e.g.\n"
        "    EPIGRAPH_SERVICE_CLIENT_ID=<client_id> EPIGRAPH_SERVICE_SECRET=<secret> \\\n"
        "      python3 scripts/_api_client.py claims:read claims:write"
    )
AUTH_HEADERS = {"Authorization": f"Bearer {TOKEN}"}

# `GET /api/v1/claims/by-labels` pages by keyset cursor: a full page carries
# this response header, passed back unchanged as `after` for the next page; no
# header means the set is exhausted. Offset paging re-read a row whenever a
# claim was written between two page reads (backlog b444e39f).
NEXT_CURSOR_HEADER = "x-next-cursor"

# A MENTION: an id within ~40 characters after a resolution word. It says the
# claim is about the item, not that the item is done: "Does not resolve <id>"
# and "fixes the parser; the rest is filed as <id>" match too. So a mention
# alone only sends the item to review. Shared with cleanup_backlog_labels.py.
KEYWORD_RE = re.compile(
    r"\b(?:resolves?|supersedes?|closes?|fixes?)\b[^\n]{0,40}?"
    r"\b([0-9a-f]{8}(?:-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?)\b",
    re.IGNORECASE,
)
# A STATEMENT that the item is resolved: the resolution word opens the claim, or
# opens a sentence with a capital ("... parser. Closes <id>"), and the id is its
# direct object, with at most markup or words like "backlog item" between. A
# line break does not open a sentence: wrapped prose breaks lines anywhere.
STATEMENT_RE = re.compile(
    r"(?:\A[\s*_#]*(?i:resolves|supersedes|closes|fixes)"
    r"|(?<=[.!])\s+[*_]*(?:Resolves|Supersedes|Closes|Fixes))"
    r"[\s:*_`#(\[]+(?:(?i:the|open|backlog|item|claim|issue|bug)[\s:*_`#(\[]+){0,4}"
    r"(?P<id>(?i:[0-9a-f]{8}(?:-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?))\b"
    # "Resolves <id> once the migration runs", "Resolves <id>, except ..."
    r"(?![\s,(*_`)\]]*(?:if|once|when|unless|until|pending|except|only|but|not)\b)"
)
# Words saying that part of the work is left, anywhere in the claim.
UNFINISHED_RE = re.compile(
    r"\bpartial(?:ly)?\b|\bpartly\b|(?<!as )\bparts?\b|\bportions?\b"
    r"|\bremain(?:s|ing|der)?\b|\bunresolved\b|\bincomplete\b"
    r"|\bnot\s+(?:yet|fully|completely|entirely)\b"
    r"|\b(?:is|are|still|stays?|left|leav(?:es?|ing)|keep(?:s|ing)?|kept)\s+(?:\w+\s+){0,2}open\b",
    re.IGNORECASE,
)
RECON_WINDOW_DAYS = int(os.environ.get("RECON_WINDOW_DAYS", "7"))


def match_resolutions(
    open_backlog: list[dict], resolved: list[dict]
) -> tuple[dict[str, list[dict]], set[str]]:
    """Which [resolved] claims name which open backlog items, and how.

    Returns `(matches, unclear)`: the resolved claims naming each backlog id,
    and the backlog ids with at least one mention that is not a statement that
    the item is resolved. An `unclear` item must not be closed automatically,
    even when another mention of it is a plain statement. Shared with
    cleanup_backlog_labels.py.
    """
    by_full = {bc["id"].lower(): bc for bc in open_backlog}
    by_prefix: dict[str, list[dict]] = {}
    for bc in open_backlog:
        by_prefix.setdefault(bc["id"][:8].lower(), []).append(bc)

    matches: dict[str, list[dict]] = {}
    unclear: set[str] = set()
    for rc in resolved:
        text = rc["content"]
        # Two passes keyed by the id's position: a mention can start before a
        # statement and swallow it ("Fixes the parser. Closes <id>").
        found = {m.start(1): m.group(1).lower() for m in KEYWORD_RE.finditer(text)}
        stated = {m.start("id"): m.group("id").lower() for m in STATEMENT_RE.finditer(text)}
        found.update(stated)
        unfinished = bool(UNFINISHED_RE.search(text))
        for pos, token in found.items():
            if len(token) == 36:
                named = [by_full[token]] if token in by_full else []
            else:
                named = by_prefix.get(token, [])
            for bc in named:
                claims = matches.setdefault(bc["id"], [])
                if not any(c is rc for c in claims):
                    claims.append(rc)
                if unfinished or pos not in stated:
                    unclear.add(bc["id"])
    return matches, unclear


def page_claims(base_url: str, labels: list[str], exclude: list[str]) -> list[dict]:
    """Page through all claims matching the filter, following the keyset cursor.

    See `cleanup_backlog_labels.page_claims` for the shared semantics. We
    keep the parameter list slimmer here (no `current_only`) to minimize
    collateral with the existing reconciler call sites; pagination is the
    only behavior change.
    """
    out: list[dict] = []
    page_size = 100
    cursor: str | None = None
    seen_cursors: set[str] = set()
    while True:
        params: dict[str, object] = {
            "labels": ",".join(labels),
            "limit": page_size,
        }
        if cursor is not None:
            params["after"] = cursor
        if exclude:
            params["exclude_labels"] = ",".join(exclude)
        # PR-03: this read moved behind Bearer auth; without AUTH_HEADERS it 401s.
        r = httpx.get(
            f"{base_url}/api/v1/claims/by-labels",
            params=params,
            headers=AUTH_HEADERS,
            timeout=30,
        )
        r.raise_for_status()
        page = r.json()
        out.extend(page)
        cursor = r.headers.get(NEXT_CURSOR_HEADER)
        if not cursor:
            if len(page) >= page_size:
                # The route sends the header on every full page. Its absence
                # means a server that predates keyset paging; stopping here
                # would silently truncate the walk at one page.
                raise RuntimeError(
                    f"by-labels returned a full page ({len(page)} rows) with no "
                    f"{NEXT_CURSOR_HEADER} header; the API predates keyset paging"
                )
            break
        if cursor in seen_cursors:
            raise RuntimeError(
                f"by-labels repeated the {NEXT_CURSOR_HEADER} cursor {cursor!r}; "
                "refusing to loop on the same page"
            )
        seen_cursors.add(cursor)
        if len(out) >= 10_000:  # safety belt
            print(
                f"WARN: page_claims hit 10k cap at labels={labels}",
                file=sys.stderr,
            )
            break
    return out


def patch_labels(base_url: str, claim_id: str, add: list[str]) -> dict:
    r = httpx.patch(
        f"{base_url}/api/v1/claims/{claim_id}/labels",
        json={"add": add, "remove": []},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    r.raise_for_status()
    return r.json()


def main() -> int:
    p = argparse.ArgumentParser()
    # Default DRY-RUN. Cron entry MUST pass --apply explicitly.
    p.add_argument("--apply", action="store_true", help="Actually PATCH labels (default: dry-run)")
    p.add_argument("--base-url", default=os.environ.get("EPIGRAPH_API", "http://localhost:8080"))
    args = p.parse_args()

    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=RECON_WINDOW_DAYS)
    open_backlog = page_claims(args.base_url, ["backlog"], ["resolved"])
    backlog_by_prefix: dict[str, list[dict]] = {}
    for bc in open_backlog:
        backlog_by_prefix.setdefault(bc["id"][:8].lower(), []).append(bc)

    # Page resolved claims (page_claims follows the cursor to exhaustion or the 10k cap).
    resolved_page = page_claims(args.base_url, ["resolved"], [])
    resolved_recent = [
        rc for rc in resolved_page
        if datetime.datetime.fromisoformat(rc["created_at"].replace("Z", "+00:00")) >= cutoff
    ]

    matches_for_backlog, unclear = match_resolutions(open_backlog, resolved_recent)

    log_path = Path("docs/superpowers/reports/reconciler-needs-review.log")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    # `patched` = successful PATCHes under --apply, would-patch count in a
    # dry run (see the module docstring).
    patched = 0
    review = 0
    failed = 0
    for bc in open_backlog:
        matches = matches_for_backlog.get(bc["id"], [])
        prefix_peers = backlog_by_prefix.get(bc["id"][:8].lower(), [])
        prefix_ambiguous = len(prefix_peers) > 1
        if not matches:
            continue
        if len(matches) == 1 and not prefix_ambiguous and bc["id"] not in unclear:
            if args.apply:
                try:
                    patch_labels(args.base_url, bc["id"], ["resolved"])
                    patched += 1
                except httpx.HTTPError as e:
                    print(f"FAIL {bc['id']}: {e}", file=sys.stderr)
                    failed += 1
            else:
                print(f"WOULD-PATCH {bc['id']} via {matches[0]['id']}")
                patched += 1
        else:
            with log_path.open("a") as f:
                f.write(
                    f"{datetime.datetime.utcnow().isoformat()} AMBIGUOUS {bc['id']} "
                    f"matches={[m['id'] for m in matches]} prefix_peers={len(prefix_peers)} "
                    f"states_resolution={bc['id'] not in unclear}\n"
                )
            review += 1

    print(f"Reconciler: patched={patched} needs_review={review} apply={args.apply}")
    # Non-zero when any PATCH was refused, so a scheduled --apply run alerts.
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
