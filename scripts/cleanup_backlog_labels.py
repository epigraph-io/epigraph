#!/usr/bin/env python3
"""One-shot cleanup: retire stale backlog claims by patching ["resolved"] label.

Walks every [backlog] claim, looks for a downstream resolution signal:
  - A [resolved] claim that states it resolves the backlog UUID (full or 8-char
    prefix), as reconcile_backlog_labels.match_resolutions reads it, OR
  - A backlog claim that is no longer current because a later claim replaced it,
    read from the typed `retirement` record of `GET /api/v1/claims/:id`. The
    row's own `supersedes` column cannot tell: a dedup mark points it at the
    canonical, and a replaced original has it NULL. An item retired any other
    way (a duplicate, a merge, a retraction, no record) goes to needs-review.

Auto-patches unambiguous matches; buckets ambiguous ones (multiple resolution
claims with conflicting narratives, prefix collisions among backlog UUIDs, an
item named in any other way than by a plain statement that is the whole claim, or
one that changed after the resolution claim and so may have been reopened) into
a "needs-review" report. A
resolution claim naming an old version of an item is listed there with the open
successor, which it does not close.

Usage:
    python3 scripts/cleanup_backlog_labels.py            # dry-run, write report only
    python3 scripts/cleanup_backlog_labels.py --apply    # also patch labels
    python3 scripts/cleanup_backlog_labels.py --base-url http://localhost:8080

Output: docs/superpowers/reports/backlog-cleanup-YYYY-MM-DD.md. Under --apply
its patched sections list only the items whose PATCH succeeded; a failed one is
listed under "Failed to patch" and the run exits 1.
"""
import argparse
import datetime
import os
import re
import sys
from pathlib import Path

import httpx

from reconcile_backlog_labels import (
    ALREADY_RESOLVED,
    changed_since,
    fetch_claim,
    match_resolutions,
    open_successor,
)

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

FULL_UUID_RE = re.compile(
    r"\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b",
    re.IGNORECASE,
)


def page_claims(base_url: str, labels: list[str], exclude: list[str], current_only: bool) -> list[dict]:
    """Page through all claims matching the filter, following the keyset cursor.

    Calls `GET /api/v1/claims/by-labels` with a fixed `page_size=100`,
    passing each page's `X-Next-Cursor` response header back as `after`, so
    a claim written mid-walk neither duplicates nor skips a row. Stops when a
    page carries no cursor (the result set is exhausted) or the safety belt
    of 10,000 rows is hit (whichever comes first). Raises `RuntimeError` on a
    full page without a cursor (an API that predates keyset paging) or on a
    repeated cursor, rather than returning a silently truncated walk.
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
        if current_only:
            params["current_only"] = "true"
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


# `retirement.kind` values (migration 398) that mean a later claim replaced this one.
REPLACED_KINDS = {"revision", "replaced"}


def fetch_retirement(base_url: str, claim_id: str) -> dict:
    """The claim's typed retirement record, or {} when it has none."""
    return fetch_claim(base_url, claim_id).get("retirement") or {}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--apply", action="store_true", help="Actually PATCH labels (default: dry-run)")
    p.add_argument("--base-url", default="http://localhost:8080")
    args = p.parse_args()

    # 1. Pull all open backlog claims
    open_backlog = page_claims(args.base_url, ["backlog"], ["resolved"], current_only=False)
    print(f"Found {len(open_backlog)} open backlog claims (not already labelled resolved)")

    # Build a lookup of 8-char prefix → backlog claims
    backlog_by_prefix: dict[str, list[dict]] = {}
    for bc in open_backlog:
        backlog_by_prefix.setdefault(bc["id"][:8].lower(), []).append(bc)

    # 2. Pull all resolved claims and extract keyword-anchored UUID/prefix references.
    resolved_claims = page_claims(args.base_url, ["resolved"], [], current_only=False)
    matches_for_backlog, unclear = match_resolutions(open_backlog, resolved_claims)
    print(f"Scanned {len(resolved_claims)} resolved claims; "
          f"matched references to {len(matches_for_backlog)} backlog UUIDs")

    auto_patch: list[tuple[dict, dict]] = []
    needs_review: list[tuple[dict, list[dict], str]] = []
    old_version_named: list[tuple[dict, str, list[dict]]] = []
    still_open: list[dict] = []
    superseded: list[tuple[dict, dict]] = []
    retired_otherwise: list[tuple[dict, str]] = []

    open_ids = {bc["id"] for bc in open_backlog if bc.get("is_current", True)}
    for bc in open_backlog:
        matches = matches_for_backlog.get(bc["id"], [])
        if not bc.get("is_current", True):
            try:
                retirement = fetch_retirement(args.base_url, bc["id"])
            except httpx.HTTPError as e:
                retired_otherwise.append((bc, f"retirement record not read: {e}"))
                continue
            successor = open_successor(args.base_url, retirement, open_ids) if matches else None
            if successor:
                old_version_named.append((bc, successor, matches))
            kind = retirement.get("kind")
            if kind in REPLACED_KINDS:
                superseded.append((bc, retirement))
            else:
                into = retirement.get("retired_into")
                how = kind or "no retirement record"
                retired_otherwise.append((bc, f"{how}, into `{into}`" if into else how))
            continue
        prefix_peers = backlog_by_prefix.get(bc["id"][:8].lower(), [])
        prefix_ambiguous = len(prefix_peers) > 1
        if not matches:
            still_open.append(bc)
        elif len(matches) == 1 and not prefix_ambiguous and bc["id"] not in unclear:
            reason = changed_since(args.base_url, bc, matches[0])
            if reason == ALREADY_RESOLVED:
                continue
            if reason:
                needs_review.append((bc, matches, reason))
            else:
                auto_patch.append((bc, matches[0]))
        else:
            needs_review.append((bc, matches, ""))

    # 3. Apply (or report)
    failed: list[tuple[dict, str]] = []
    if args.apply:
        for bc, note in [(bc, "") for bc, _ in auto_patch] + [
            (bc, " (superseded)") for bc, _ in superseded
        ]:
            try:
                patch_labels(args.base_url, bc["id"], ["resolved"])
                print(f"PATCHED resolved{note} → {bc['id']}")
            except httpx.HTTPError as e:
                print(f"FAIL {bc['id']}: {e}", file=sys.stderr)
                failed.append((bc, str(e)))
        failed_ids = {bc["id"] for bc, _ in failed}
        auto_patch = [t for t in auto_patch if t[0]["id"] not in failed_ids]
        superseded = [t for t in superseded if t[0]["id"] not in failed_ids]

    # 4. Write report
    today = datetime.date.today().isoformat()
    report_dir = Path("docs/superpowers/reports")
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"backlog-cleanup-{today}.md"
    with report_path.open("w") as f:
        f.write(f"# Backlog cleanup — {today}\n\n")
        f.write(f"Mode: {'APPLY' if args.apply else 'DRY-RUN'}\n\n")
        f.write(f"## Auto-patched ({len(auto_patch)})\n\n")
        for bc, rc in auto_patch:
            f.write(f"- `{bc['id']}` → resolved by `{rc['id']}`\n")
            f.write(f"  - backlog: {bc['content'][:120].strip()}…\n")
            f.write(f"  - resolution: {rc['content'][:120].strip()}…\n")
        f.write(f"\n## Superseded, auto-patched ({len(superseded)})\n\n")
        for bc, retirement in superseded:
            f.write(
                f"- `{bc['id']}` ({retirement['kind']}, "
                f"replaced by `{retirement.get('retired_into')}`)\n"
            )
        f.write(f"\n## Failed to patch ({len(failed)})\n\n")
        for bc, error in failed:
            f.write(f"- `{bc['id']}`: {error}\n")
        f.write(f"\n## Needs review — not current, not superseded ({len(retired_otherwise)})\n\n")
        for bc, how in retired_otherwise:
            f.write(f"- `{bc['id']}` ({how}): {bc['content'][:120].strip()}\n")
        f.write(
            f"\n## Needs review — resolution names an old version ({len(old_version_named)})\n\n"
        )
        for bc, successor, matches in old_version_named:
            f.write(f"- `{successor}` is open; its old version `{bc['id']}` is named by "
                    + ", ".join(f"`{rc['id']}`" for rc in matches) + "\n")
        f.write(f"\n## Needs review — no single clear resolution ({len(needs_review)})\n\n")
        for bc, matches, reason in needs_review:
            f.write(f"### `{bc['id']}`\n")
            if reason:
                f.write(f"- why: {reason}\n")
            f.write(f"- backlog: {bc['content'][:200].strip()}\n")
            for rc in matches:
                f.write(f"- candidate `{rc['id']}`: {rc['content'][:200].strip()}\n")
            f.write("\n")
        f.write(f"\n## Still open ({len(still_open)})\n\n")
        for bc in still_open:
            f.write(f"- `{bc['id']}`: {bc['content'][:120].strip()}…\n")
    print(f"Report: {report_path}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
