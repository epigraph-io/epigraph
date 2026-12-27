"""Tests for scripts/cleanup_backlog_labels.py.

`main` closes an item only on a claim that states it resolves it, the same
reading as the daily reconciler (`match_resolutions`), and it must not count
an item it could not label.

`page_claims` paged `GET /api/v1/claims/by-labels` by `offset`, so a claim written
between two page reads shifted every later row by one and the walk returned the
last row of the earlier page twice (backlog b444e39f). It now follows the
route's keyset cursor: the `X-Next-Cursor` header passed back as `after`.
"""
import contextlib
import io
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
# The module sys.exit()s at import time without a token.
os.environ.setdefault("EPIGRAPH_TOKEN", "t")
import cleanup_backlog_labels as cbl  # noqa: E402
from _by_labels_fake import (  # noqa: E402
    KeysetServer,
    LegacyServer,
    StuckCursorServer,
    cursor_of,
    make_rows,
    newer_row,
)


def _page(server, current_only=False):
    with mock.patch.object(cbl.httpx, "get", side_effect=server.get), \
            contextlib.redirect_stderr(io.StringIO()):
        return cbl.page_claims("http://fake", ["backlog"], ["resolved"], current_only=current_only)


class CleanupPageClaimsTests(unittest.TestCase):
    def test_a_write_between_pages_neither_duplicates_nor_drops_a_row(self):
        rows = make_rows(250)
        newer = newer_row()
        server = KeysetServer(rows, insert_after_first_page=newer)

        got = [r["id"] for r in _page(server)]

        self.assertEqual(len(got), len(set(got)), "a row came back twice")
        self.assertEqual(got, [r["id"] for r in rows])

    def test_the_cursor_row_leaving_the_filter_between_pages_drops_nothing(self):
        # The row page one ended on stops matching between pages (another
        # process labels it). The cursor names a position, not a row, so the
        # walk resumes just below it. Offset paging shifted every later row
        # up by one and skipped the first row of page two.
        rows = make_rows(250)
        cut = rows[99]["id"]

        def drop_cut_row(live):
            live[:] = [r for r in live if r["id"] != cut]

        server = KeysetServer(rows, after_first_page=drop_cut_row)

        got = [r["id"] for r in _page(server)]

        self.assertEqual(len(got), len(set(got)), "a row came back twice")
        self.assertEqual(got, [r["id"] for r in rows], "a row was skipped")

    def test_pages_by_cursor_never_by_offset(self):
        server = KeysetServer(make_rows(250))

        _page(server)

        self.assertEqual(len(server.calls), 3, server.calls)
        self.assertNotIn("after", server.calls[0])
        for call in server.calls:
            self.assertFalse(call.get("offset"), f"offset sent: {call!r}")
        self.assertEqual(server.calls[1]["after"], cursor_of(make_rows(250)[99]))

    def test_filters_are_forwarded_on_every_page(self):
        server = KeysetServer(make_rows(150))

        _page(server, current_only=True)

        for call in server.calls:
            self.assertEqual(call["labels"], "backlog")
            self.assertEqual(call["exclude_labels"], "resolved")
            self.assertEqual(call["current_only"], "true")

    def test_exact_multiple_of_page_size_ends_on_the_empty_page(self):
        server = KeysetServer(make_rows(200))

        got = _page(server)

        self.assertEqual(len(got), 200)
        self.assertEqual(len(server.calls), 3)

    def test_a_full_page_without_a_cursor_header_is_an_error(self):
        # A server that predates keyset paging: stopping here would silently
        # truncate the walk at 100 rows.
        with self.assertRaises(RuntimeError) as cm:
            _page(LegacyServer(make_rows(250)))
        self.assertIn("x-next-cursor", str(cm.exception).lower())

    def test_a_repeated_cursor_is_an_error(self):
        server = StuckCursorServer()

        with self.assertRaises(RuntimeError) as cm:
            _page(server)

        self.assertIn("repeated", str(cm.exception))
        self.assertEqual(server.calls, 2)


B1 = "11111111-aaaa-4aaa-8aaa-000000000001"
B2 = "22222222-bbbb-4bbb-8bbb-000000000002"
B3 = "33333333-cccc-4ccc-8ccc-000000000003"
B4 = "44444444-dddd-4ddd-8ddd-000000000004"
R1 = "aaaaaaaa-0000-4000-8000-0000000000a1"


class _Resp:
    def __init__(self, payload):
        self._payload = payload
        self.headers = cbl.httpx.Headers()

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


def _item(claim_id, **fields):
    return {"id": claim_id, "content": f"text of {claim_id[:8]}", "is_current": True,
            "supersedes": None, "created_at": "2026-01-01T00:00:00Z", **fields}


class CleanupMainTests(unittest.TestCase):
    def setUp(self):
        # main() writes its report under docs/superpowers/reports/ in the cwd.
        self._old_cwd = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        os.chdir(self._tmp.name)

    def tearDown(self):
        os.chdir(self._old_cwd)
        self._tmp.cleanup()

    def _run(self, argv, backlog, resolved, retirements=None, refuse=(), updated=None):
        """Run main(); return (exit code, ids PATCHed, report sections).

        `retirements` maps a claim id to its typed retirement record (None: the
        claim has none), or to an HTTP status its GET is refused with; `refuse`
        names the ids whose PATCH answers 403; `updated` maps an id to its
        updated_at (default: the time every claim here was created)."""
        patched = []

        def refused(method, url, status):
            req = cbl.httpx.Request(method, url)
            return cbl.httpx.HTTPStatusError(
                f"{status} refused", request=req, response=cbl.httpx.Response(status, request=req)
            )

        def get(url, params=None, headers=None, timeout=None):
            if not url.endswith("/claims/by-labels"):
                claim_id = url.rsplit("/", 1)[1]
                row = {"updated_at": (updated or {}).get(claim_id, "2026-01-01T00:00:00Z")}
                record = (retirements or {}).get(claim_id)
                if isinstance(record, int):
                    raise refused("GET", url, record)
                return _Resp({**row, "retirement": record} if record else row)
            return _Resp({"backlog": backlog, "resolved": resolved}[params["labels"]])

        def patch(url, json=None, headers=None, timeout=None):
            self.assertEqual(json, {"add": ["resolved"], "remove": []})
            claim_id = url.rsplit("/", 2)[-2]
            if claim_id in refuse:
                raise refused("PATCH", url, 403)
            patched.append(claim_id)
            return _Resp({})

        with mock.patch.object(cbl.httpx, "get", side_effect=get), \
                mock.patch.object(cbl.httpx, "patch", side_effect=patch), \
                mock.patch.object(sys, "argv", ["cleanup_backlog_labels.py", *argv]), \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            rc = cbl.main()
        report, = Path("docs/superpowers/reports").glob("backlog-cleanup-*.md")
        sections = {}
        for part in report.read_text().split("\n## ")[1:]:
            title, body = part.split("\n", 1)
            sections[re.sub(r" \(\d+\)$", "", title)] = body
        return rc, patched, sections

    def test_only_a_stated_resolution_closes_an_item(self):
        for content, closed in [
            (f"Resolves {B1}: done", [B1]),
            (f"Resolves {B1[:8]}: fixes the parser; the rest is filed as {B2[:8]}", []),
            (f"Does not resolve {B2[:8]}", []),
            (f"Resolves {B2[:8]}. Awaiting merge.", []),
            (f"Resolves the k-means portion of {B2[:8]}; the rest is open", []),
        ]:
            with self.subTest(content=content):
                rc, patched, sections = self._run(
                    ["--apply"], [_item(B1), _item(B2)], [_item(R1, content=content)]
                )
                self.assertEqual((rc, patched), (0, closed))
                review = sections["Needs review — no single clear resolution"]
                self.assertEqual(f"### `{B2}`" in review, B2[:8] in content)

    def test_a_retracted_resolution_claim_closes_nothing(self):
        rc, patched, sections = self._run(
            ["--apply"], [_item(B1)], [_item(R1, content=f"Resolves {B1}", is_current=False)]
        )
        self.assertEqual((rc, patched), (0, []))
        self.assertIn(B1, sections["Still open"])

    def test_an_item_changed_after_the_resolution_claim_goes_to_review(self):
        rc, patched, sections = self._run(
            ["--apply"], [_item(B1)], [_item(R1, content=f"Resolves {B1}")],
            updated={B1: "2026-01-02T00:00:00Z"},
        )
        self.assertEqual((rc, patched), (0, []))
        review = sections["Needs review — no single clear resolution"]
        self.assertIn(f"### `{B1}`", review)
        self.assertIn("may have been reopened", review)

    def test_an_item_resolved_since_it_was_listed_is_left_alone(self):
        with mock.patch.object(cbl, "changed_since", return_value=cbl.ALREADY_RESOLVED):
            rc, patched, sections = self._run(
                ["--apply"], [_item(B1)], [_item(R1, content=f"Resolves {B1}")]
            )
        self.assertEqual((rc, patched), (0, []))
        self.assertFalse([title for title, body in sections.items() if B1 in body])

    def test_a_resolution_naming_an_old_version_names_the_open_successor(self):
        backlog = [_item(B1, is_current=False), _item(B2), _item(B3, is_current=False)]
        rc, patched, sections = self._run(
            ["--apply"], backlog, [_item(R1, content=f"Resolves {B1}")],
            {B1: {"kind": "revision", "retired_into": B2},
             B3: {"kind": "revision", "retired_into": B2}},
        )
        self.assertEqual((rc, patched), (0, [B1, B3]))
        line, = [ln for ln in
                 sections["Needs review — resolution names an old version"].splitlines() if ln]
        self.assertEqual(
            line, f"- `{B2}` is open; its old version `{B1}` is named by `{R1}`"
        )
        self.assertIn(B2, sections["Still open"])

    def test_a_superseded_item_is_patched_and_a_dedup_mark_is_not(self):
        # The row shapes the API returns: a replaced original carries no
        # `supersedes` pointer, a dedup mark points at its canonical, and so
        # does a middle version of a chain (at the version before it).
        backlog = [
            _item(B1, is_current=False),
            _item(B2, is_current=False, supersedes=R1),
            _item(B3, is_current=False, supersedes=B1),
        ]
        rc, patched, sections = self._run(["--apply"], backlog, [], {
            B1: {"kind": "revision", "retired_into": B3},
            B2: {"kind": "identity", "retired_into": R1},
            B3: {"kind": "replaced", "retired_into": R1},
        })
        self.assertEqual((rc, patched), (0, [B1, B3]))
        done = sections["Superseded, auto-patched"]
        review = sections["Needs review — not current, not superseded"]
        self.assertIn(f"`{B1}` (revision, replaced by `{B3}`)", done)
        self.assertNotIn(f"- `{B2}`", done)
        self.assertIn(f"- `{B2}` (identity, into `{R1}`)", review)

    def test_any_other_retirement_goes_to_review(self):
        backlog = [_item(b, is_current=False, supersedes=R1) for b in (B1, B2, B3, B4)]
        rc, patched, sections = self._run(["--apply"], backlog, [], {
            B1: {"kind": "merge", "retired_into": R1},
            B2: {"kind": "retraction"},
            B3: None,
            B4: 404,
        })
        self.assertEqual((rc, patched), (0, []))
        review = sections["Needs review — not current, not superseded"]
        for line in (f"- `{B1}` (merge, into `{R1}`)", f"- `{B2}` (retraction)",
                     f"- `{B3}` (no retirement record)", f"- `{B4}` (retirement record not read"):
            self.assertIn(line, review)

    def test_a_refused_patch_is_not_reported_as_patched_and_fails_the_run(self):
        backlog = [_item(B1), _item(B2), _item(B3, is_current=False), _item(B4, is_current=False)]
        resolved = [_item(R1, content=f"Resolves {B1}"),
                    _item(R1.replace("a1", "a2"), content=f"Resolves {B2}")]
        replaced = {b: {"kind": "revision", "retired_into": R1} for b in (B3, B4)}

        rc, patched, sections = self._run(
            ["--apply"], backlog, resolved, replaced, refuse=(B1, B3)
        )

        self.assertEqual((rc, patched), (1, [B2, B4]))
        self.assertIn(B2, sections["Auto-patched"])
        self.assertNotIn(B1, sections["Auto-patched"])
        self.assertIn(B4, sections["Superseded, auto-patched"])
        self.assertNotIn(B3, sections["Superseded, auto-patched"])
        for b in (B1, B3):
            self.assertIn(f"- `{b}`: 403", sections["Failed to patch"])

    def test_a_dry_run_patches_nothing_and_exits_zero(self):
        rc, patched, sections = self._run(
            [], [_item(B1)], [_item(R1, content=f"Resolves {B1}")], refuse=(B1,)
        )
        self.assertEqual((rc, patched), (0, []))
        self.assertIn(B1, sections["Auto-patched"])


if __name__ == "__main__":
    unittest.main()
