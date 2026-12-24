"""Tests for scripts/reconcile_backlog_labels.py.

The reconciler's dry run used to count `patched` only inside `if args.apply:`,
so every dry run printed `patched=0` however many unambiguous free-text
resolutions existed: the operator was never told what an apply would do. And
`--apply` exited 0 even when every PATCH was refused (403), so a host timer
running it could never alert. These tests drive `main()` against a stubbed
`/api/v1/claims/by-labels` and PATCH endpoint.
"""
import contextlib
import datetime
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
# The module sys.exit()s at import time without a token.
os.environ.setdefault("EPIGRAPH_TOKEN", "t")
import reconcile_backlog_labels as rbl  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _by_labels_fake import (  # noqa: E402
    KeysetServer,
    LegacyServer,
    StuckCursorServer,
    cursor_of,
    make_rows,
    newer_row,
)

B1 = "11111111-aaaa-4aaa-8aaa-000000000001"
B2 = "22222222-bbbb-4bbb-8bbb-000000000002"
# Two open backlog items sharing an 8-hex prefix: ambiguous by construction.
B3 = "33333333-cccc-4ccc-8ccc-000000000003"
B3_PEER = "33333333-dddd-4ddd-8ddd-000000000004"
R1 = "aaaaaaaa-0000-4000-8000-0000000000a1"
R2 = "bbbbbbbb-0000-4000-8000-0000000000b2"
R3 = "cccccccc-0000-4000-8000-0000000000c3"
# An open backlog item with a unique prefix, named by TWO resolved claims:
# ambiguous by multiplicity, not by prefix collision.
B4 = "44444444-eeee-4eee-8eee-000000000005"
R4A = "dddddddd-0000-4000-8000-0000000000d4"
R4B = "eeeeeeee-0000-4000-8000-0000000000e4"

_P1, _P2 = B1[:8], B2[:8]
# (content of the [resolved] claim, ids it closes)
STATED = [
    (f"Resolves {B1}", [B1]),
    (f"Resolves {B1}: done", [B1]),
    (f"**Resolves** `{_P1}`: done", [B1]),
    (f"RESOLVES backlog item {_P1.upper()}", [B1]),
    (f"Supersedes {_P1}.", [B1]),
    (f"Resolves {_P1} (PR #12)", [B1]),
    (f"Resolves {_P1} in PR 12: merged.", [B1]),
    (f"Resolves {_P1} in commit 0a1b2c3d4e.", [B1]),
    (f"\n**Resolves {_P1}.**\n", [B1]),
]
# A statement beside any other sentence: that sentence may qualify it.
NOT_THE_WHOLE_CLAIM = [
    (f"Resolves {_P2}. Awaiting merge.", 1),
    (f"Resolves {_P2}. The scheduler still needs work.", 1),
    (f"Resolves {_P2}. Phase 1 of 3.", 1),
    (f"Resolves {_P2}. Rolled back on Monday.", 1),
    (f"Resolves {_P2}. No, it failed in staging.", 1),
    (f"Resolves {_P2} in PR 12. The PR was closed unmerged.", 1),
    (f"Resolves {_P2}: merged. Deployment outstanding.", 1),
    (f"Resolves {_P2}.\n\nAwaiting merge.", 1),
    (f"Planned. Resolves {_P2}.", 1),
    (f"It is false that this works. Resolves {_P2}.", 1),
    # Probably true.
    (f"Resolves {_P2}. The parser now reads both forms.", 1),
    (f"The parser is fixed as part of the rewrite. Closes {_P2}.", 1),
    (f"Fixes the parser. Closes {_P2}.", 1),
    (f"Fixes {_P1}. Closes {_P2}.", 2),
]
# (content, items sent to review); none of these closes anything.
ONLY_NAMED = [
    # Named as a follow-up.
    (f"Resolves {_P1}: fixes the parser; the rest is filed as {_P2}", 2),
    # Negated.
    (f"Does not resolve {_P2}", 1),
    (f"This change doesn't fix the cause, nor closes {_P2}", 1),
    (f"The change to the parser does not\nresolves {_P2}", 1),
    # Partial.
    (f"Resolves the k-means portion of {_P2}; the rest is open", 1),
    (f"Resolves {_P2} in part", 1),
    (f"Partially resolves {_P2}", 1),
    (f"Resolves {_P2} (partial; keep open)", 1),
    (f"Resolves {_P2}: the parser. The scheduler half stays open.", 1),
    (f"Resolves {_P2}: step one. REMAINING: the scheduler.", 1),
    (f"Resolves {_P2}: step 1 of 3", 1),
    (f"Resolves {_P2}'s parser half; the scheduler is untouched", 1),
    (f"Resolves {_P2}: the parser. TODO: the scheduler", 1),
    (f"Resolves {_P2} - except the scheduler", 1),
    (f"Resolves {_P2}: all but the scheduler", 1),
    (f"Resolves {_P2}\n\nNot done: the scheduler", 1),
    # The statement ends; a word in the next sentence takes it back.
    (f"Resolves {_P2}. Not done: the scheduler", 1),
    (f"Resolves {_P2}. TODO: the scheduler", 1),
    (f"Resolves {_P2}. Step 1 of 3", 1),
    (f"Resolves {_P2}. The scheduler is a follow-up", 1),
    (f"Resolves {_P2}. The scheduler is incomplete", 1),
    (f"Resolves {_P2}. The scheduler is unresolved", 1),
    (f"Resolves {_P2}. Later reverted", 1),
    (f"Resolves {_P2}. To be reopened", 1),
    (f"Resolves {_P2}. Except the scheduler", 1),
    (f"Resolves {_P2}. DRAFT", 1),
    # Conditional, planned, or said of something else.
    *[
        (f"Resolves {_P2} {word} the migration ran", 1)
        for word in ("if", "once", "when", "unless", "until", "pending", "except",
                     "only", "but", "not", "after", "provided", "as soon as")
    ],
    (f"Resolves {_P2} after the migration runs", 1),
    (f"Resolves {_P2} provided the operator approves", 1),
    (f"Resolves {_P2} as soon as PR 12 merges", 1),
    (f"Resolves {_P2} in staging; production is unchanged", 1),
    (f"Resolves {_P2}: DRAFT, do not merge", 1),
    (f"Resolves {_P2}? No: the fix was reverted", 1),
    (f"Resolves {_P2}: attempted, the fix was reverted, so the item must be reopened", 1),
    (f"Resolves {_P2} was the PR title, and that is wrong", 1),
    (f'The reviewer wrote "Not done. Resolves {_P2} is false."', 1),
    (f"Resolve {_P2} next", 1),
    (f"A later change closes {_P2}", 1),
    # Stated and then taken back by the same claim.
    (f"Resolves {_P2}. On review it does not resolve {_P2}", 1),
    # The verb and the id on separate lines.
    (f"Resolves\n{_P2}", 1),
    (f"Closes the backlog item\n{_P2}", 1),
    (f"Resolves\n{_P2}: step 1 of 3", 1),
    (f"Resolves\n{_P2}: the parser. TODO: the scheduler", 1),
    # A list: every id is listed for review.
    (f"Resolves {_P1} and {_P2}", 2),
    (f"Resolves {_P1}, {_P2}", 2),
    (f"Resolves {_P1}, {R1[:8]} and {_P2}", 2),
    (f"Resolves {_P1}/{_P2}: done", 2),
    (f"Resolves {_P1}; also closes {_P2}", 2),
    (f"Resolved {_P2}: done", 1),
    (f"Resolved: {_P2}", 1),
    # Probably true, in words the reconciler does not accept.
    (f"Supersedes {_P2}; agent claim was stale memory", 1),
    (f"Resolves {_P2}: added a partial index", 1),
    (f"Resolves {_P2}: the remaining rows were backfilled", 1),
    (f"Resolves {_P2}: the parts list now renders", 1),
    (f"Resolves {_P2}: no longer returns unresolved ids", 1),
    (f"This PR resolves {_P2}", 1),
    (f"- Resolves {_P2}", 1),
    (f"> Resolves {_P2}", 1),
    (f"[resolved] Resolves {_P2}", 1),
    (f"Done; Resolves {_P2}", 1),
    (f"## Parser fix\nResolves {_P2}", 1),
    (f"Resolves {_P2}: done. {_P1} stays open", 1),
]


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class _Resp:
    def __init__(self, payload):
        self._payload = payload
        # A short (stub) page carries no X-Next-Cursor header: the walk ends.
        self.headers = rbl.httpx.Headers()

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


def _fake_get(backlog: list[dict], resolved: list[dict], details: dict | None = None):
    """by-labels, and `GET /claims/:id`: the item's row, unchanged since it was
    filed unless `details` says otherwise (a dict, or an error status)."""
    rows = {bc["id"]: {"updated_at": bc["created_at"]} for bc in backlog}

    def fake_get(url, params=None, headers=None, timeout=None):
        if not url.endswith("/claims/by-labels"):
            claim_id = url.rsplit("/", 1)[1]
            detail = (details or {}).get(claim_id, rows.get(claim_id))
            if isinstance(detail, int):
                req = rbl.httpx.Request("GET", url)
                raise rbl.httpx.HTTPStatusError(
                    f"{detail} refused", request=req,
                    response=rbl.httpx.Response(detail, request=req),
                )
            return _Resp(detail)
        labels = params["labels"]
        if labels == "backlog":
            return _Resp(backlog)
        if labels == "resolved":
            return _Resp(resolved)
        raise AssertionError(f"unexpected by-labels query {params!r}")

    return fake_get


def _refused(url, json=None, headers=None, timeout=None):
    req = rbl.httpx.Request("PATCH", url)
    resp = rbl.httpx.Response(403, request=req)
    raise rbl.httpx.HTTPStatusError("403 Forbidden", request=req, response=resp)


class ReconcilerMainTests(unittest.TestCase):
    def setUp(self):
        # main() mkdirs docs/superpowers/reports/ relative to cwd.
        self._old_cwd = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        os.chdir(self._tmp.name)

    def tearDown(self):
        os.chdir(self._old_cwd)
        self._tmp.cleanup()

    def _run(self, argv, backlog, resolved, patch_side_effect, details=None):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(rbl.httpx, "get", side_effect=_fake_get(backlog, resolved, details)), \
                mock.patch.object(rbl.httpx, "patch", side_effect=patch_side_effect) as patch, \
                mock.patch.object(sys, "argv", ["reconcile_backlog_labels.py", *argv]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = rbl.main()
        return rc, out.getvalue(), err.getvalue(), patch

    def _summary(self, stdout: str) -> str:
        lines = [ln for ln in stdout.splitlines() if ln.startswith("Reconciler:")]
        self.assertEqual(len(lines), 1, stdout)
        # The summary is the last line; WOULD-PATCH lines come before it.
        self.assertEqual(stdout.splitlines()[-1], lines[0], stdout)
        return lines[0]

    def test_dry_run_reports_unambiguous_match_without_patching(self):
        now = _now_iso()
        backlog = [{"id": B1, "content": "x", "created_at": now}]
        resolved = [{"id": R1, "content": f"Resolves {B1}: done", "created_at": now}]

        rc, out, _err, patch = self._run(
            [], backlog, resolved, AssertionError("dry run must not PATCH")
        )

        self.assertEqual(rc, 0)
        patch.assert_not_called()
        self.assertEqual(
            self._summary(out), "Reconciler: patched=1 needs_review=0 apply=False"
        )
        self.assertIn(f"WOULD-PATCH {B1} via {R1}", out.splitlines())

    def test_dry_run_lists_only_unambiguous_matches(self):
        # B1: full-UUID match (would patch). B2: 8-hex prefix match (would
        # patch). B3: prefix shared with B3_PEER -> needs review, NOT listed.
        now = _now_iso()
        backlog = [
            {"id": B1, "content": "x", "created_at": now},
            {"id": B2, "content": "x", "created_at": now},
            {"id": B3, "content": "x", "created_at": now},
            {"id": B3_PEER, "content": "x", "created_at": now},
        ]
        resolved = [
            {"id": R1, "content": f"closes {B1}", "created_at": now},
            {"id": R2, "content": f"fixes {B2[:8]} in PR 12", "created_at": now},
            {"id": R3, "content": f"resolves {B3[:8]}", "created_at": now},
        ]

        rc, out, _err, patch = self._run(
            [], backlog, resolved, AssertionError("dry run must not PATCH")
        )

        self.assertEqual(rc, 0)
        patch.assert_not_called()
        would = sorted(ln for ln in out.splitlines() if ln.startswith("WOULD-PATCH "))
        self.assertEqual(would, [f"WOULD-PATCH {B1} via {R1}", f"WOULD-PATCH {B2} via {R2}"])
        # B3 and B3_PEER both carry the ambiguous prefix; both go to review.
        self.assertEqual(
            self._summary(out), "Reconciler: patched=2 needs_review=2 apply=False"
        )

    def test_apply_exits_nonzero_when_a_patch_is_refused(self):
        now = _now_iso()
        backlog = [{"id": B1, "content": "x", "created_at": now}]
        resolved = [{"id": R1, "content": f"Resolves {B1}", "created_at": now}]

        rc, out, err, patch = self._run(["--apply"], backlog, resolved, _refused)

        self.assertEqual(rc, 1)
        patch.assert_called_once()
        self.assertIn(f"FAIL {B1}", err)
        self.assertEqual(
            self._summary(out), "Reconciler: patched=0 needs_review=0 apply=True"
        )
        self.assertNotIn("WOULD-PATCH", out)

    def test_apply_counts_successful_patches_and_exits_zero(self):
        now = _now_iso()
        backlog = [
            {"id": B1, "content": "x", "created_at": now},
            {"id": B2, "content": "x", "created_at": now},
        ]
        resolved = [
            {"id": R1, "content": f"Resolves {B1}", "created_at": now},
            {"id": R2, "content": f"Resolves {B2}", "created_at": now},
        ]

        def ok(url, json=None, headers=None, timeout=None):
            return _Resp({"id": url.rsplit("/", 2)[-2], "labels": ["backlog", "resolved"]})

        rc, out, err, patch = self._run(
            ["--apply", "--base-url", "http://api.test"], backlog, resolved, ok
        )

        self.assertEqual(rc, 0)
        self.assertEqual(patch.call_count, 2)
        patched_urls = sorted(c.args[0] for c in patch.call_args_list)
        self.assertEqual(
            patched_urls,
            sorted(f"http://api.test/api/v1/claims/{b}/labels" for b in (B1, B2)),
        )
        # Each PATCH adds exactly the `resolved` label and removes nothing.
        for c in patch.call_args_list:
            self.assertEqual(c.kwargs["json"], {"add": ["resolved"], "remove": []})
        self.assertEqual(err, "")
        self.assertEqual(
            self._summary(out), "Reconciler: patched=2 needs_review=0 apply=True"
        )

    def test_apply_partial_refusal_counts_successes_and_still_fails(self):
        now = _now_iso()
        backlog = [
            {"id": B1, "content": "x", "created_at": now},
            {"id": B2, "content": "x", "created_at": now},
        ]
        resolved = [
            {"id": R1, "content": f"Resolves {B1}", "created_at": now},
            {"id": R2, "content": f"Resolves {B2}", "created_at": now},
        ]

        def ok_for_b1_refused_for_b2(url, json=None, headers=None, timeout=None):
            if B2 in url:
                return _refused(url, json=json, headers=headers, timeout=timeout)
            return _Resp({})

        rc, out, err, _patch = self._run(
            ["--apply"], backlog, resolved, ok_for_b1_refused_for_b2
        )

        self.assertEqual(rc, 1)
        self.assertIn(f"FAIL {B2}", err)
        self.assertNotIn(f"FAIL {B1}", err)
        self.assertEqual(
            self._summary(out), "Reconciler: patched=1 needs_review=0 apply=True"
        )

    def test_dry_run_does_not_list_item_named_by_two_resolution_claims(self):
        # B1: one resolving claim (positive control: must be listed).
        # B4: unique prefix, but named by R4A (full UUID) AND R4B (8-hex
        # prefix) -> ambiguous by multiplicity, so it must NOT reach the
        # operator's WOULD-PATCH apply list.
        now = _now_iso()
        backlog = [
            {"id": B1, "content": "x", "created_at": now},
            {"id": B4, "content": "x", "created_at": now},
        ]
        resolved = [
            {"id": R1, "content": f"Resolves {B1}", "created_at": now},
            {"id": R4A, "content": f"Resolves {B4}", "created_at": now},
            {"id": R4B, "content": f"closes {B4[:8]}", "created_at": now},
        ]

        rc, out, _err, patch = self._run(
            [], backlog, resolved, AssertionError("dry run must not PATCH")
        )

        self.assertEqual(rc, 0)
        patch.assert_not_called()
        would = [ln for ln in out.splitlines() if ln.startswith("WOULD-PATCH ")]
        self.assertEqual(would, [f"WOULD-PATCH {B1} via {R1}"])
        self.assertEqual(
            self._summary(out), "Reconciler: patched=1 needs_review=1 apply=False"
        )
        log = Path("docs/superpowers/reports/reconciler-needs-review.log").read_text()
        ambiguous = [ln for ln in log.splitlines() if " AMBIGUOUS " in ln]
        self.assertEqual(len(ambiguous), 1, log)
        self.assertIn(f"AMBIGUOUS {B4} ", ambiguous[0])
        self.assertIn(R4A, ambiguous[0])
        self.assertIn(R4B, ambiguous[0])
        self.assertIn("prefix_peers=1", ambiguous[0])

    def test_apply_transport_error_is_a_failure_and_the_run_continues(self):
        now = _now_iso()
        backlog = [
            {"id": B1, "content": "x", "created_at": now},
            {"id": B2, "content": "x", "created_at": now},
        ]
        resolved = [
            {"id": R1, "content": f"Resolves {B1}", "created_at": now},
            {"id": R2, "content": f"Resolves {B2}", "created_at": now},
        ]

        def unreachable_for_b1(url, json=None, headers=None, timeout=None):
            if B1 in url:
                raise rbl.httpx.ConnectError(
                    "connection refused", request=rbl.httpx.Request("PATCH", url)
                )
            return _Resp({})

        rc, out, err, patch = self._run(["--apply"], backlog, resolved, unreachable_for_b1)

        self.assertEqual(rc, 1)
        self.assertEqual(patch.call_count, 2)
        self.assertIn(f"FAIL {B1}: connection refused", err)
        self.assertNotIn(f"FAIL {B2}", err)
        self.assertEqual(
            self._summary(out), "Reconciler: patched=1 needs_review=0 apply=True"
        )

    def _one_claim(self, content, *argv):
        """Run over B1 and B2 open and one [resolved] claim; return the ids
        patched (or that would be) and the review count."""
        now = _now_iso()
        backlog = [{"id": b, "content": "x", "created_at": now} for b in (B1, B2)]
        resolved = [{"id": R1, "content": content, "created_at": now}]
        rc, out, err, patch = self._run(
            list(argv), backlog, resolved, lambda *a, **k: _Resp({})
        )
        self.assertEqual((rc, err), (0, ""))
        if argv:
            closed = [c.args[0].rsplit("/", 2)[-2] for c in patch.call_args_list]
        else:
            patch.assert_not_called()
            closed = [ln.split()[1] for ln in out.splitlines() if ln.startswith("WOULD-PATCH ")]
        review = int(self._summary(out).split("needs_review=")[1].split()[0])
        return closed, review

    def test_only_a_stated_resolution_closes_an_item(self):
        for content, closed in STATED:
            for argv in ((), ("--apply",)):
                with self.subTest(content=content, argv=argv):
                    self.assertEqual(self._one_claim(content, *argv), (closed, 0))

    def test_an_item_that_is_only_named_goes_to_review_and_stays_open(self):
        for content, review in ONLY_NAMED + NOT_THE_WHOLE_CLAIM:
            for argv in ((), ("--apply",)):
                with self.subTest(content=content, argv=argv):
                    self.assertEqual(self._one_claim(content, *argv), ([], review))

    def test_a_long_run_of_markup_is_not_part_of_a_statement(self):
        """The runs of markup after the id are bounded, which keeps the match
        linear. Asserted on the size accepted, not on the time taken. After a
        bare id two runs meet, so 16 characters fit there and 8 elsewhere."""
        for before, longest in (("", 16), (": done", 8), (".", 8)):
            for size in (longest, longest + 1, 100_000):
                with self.subTest(before=before, size=size):
                    closed, review = self._one_claim(f"Resolves {_P1}{before}{'*' * size}")
                    self.assertEqual((closed, review), ([B1], 0) if size == longest else ([], 1))
        self.assertEqual(self._one_claim(f"Resolves {_P1}{'*' * 20_000}x"), ([], 1))

    def test_a_named_item_is_logged_with_the_reason(self):
        self._one_claim(f"Does not resolve {B2[:8]}")
        log = Path("docs/superpowers/reports/reconciler-needs-review.log").read_text()
        self.assertIn(f"AMBIGUOUS {B2} ", log)
        self.assertIn(R1, log)
        self.assertIn("states_resolution=False", log)

    def test_one_statement_and_one_other_mention_go_to_review(self):
        now = _now_iso()
        backlog = [{"id": B1, "content": "x", "created_at": now}]
        resolved = [
            {"id": R1, "content": f"Resolves {B1}: done", "created_at": now},
            {"id": R2, "content": f"This does not resolve {B1[:8]}", "created_at": now},
        ]
        rc, out, _err, patch = self._run(["--apply"], backlog, resolved, _refused)
        self.assertEqual(rc, 0)
        patch.assert_not_called()
        self.assertEqual(
            self._summary(out), "Reconciler: patched=0 needs_review=1 apply=True"
        )

    def _reviewed(self, backlog, resolved, details=None) -> str:
        """An --apply run that closes nothing; return the review log."""
        rc, _out, err, patch = self._run(["--apply"], backlog, resolved, _refused, details)
        self.assertEqual((rc, err), (0, ""))
        patch.assert_not_called()
        log = Path("docs/superpowers/reports/reconciler-needs-review.log")
        return log.read_text() if log.exists() else ""

    def test_a_retracted_resolution_claim_closes_nothing(self):
        now = _now_iso()
        log = self._reviewed(
            [{"id": B1, "content": "x", "created_at": now}],
            [{"id": R1, "content": f"Resolves {B1}", "created_at": now, "is_current": False}],
        )
        self.assertEqual(log, "")

    def test_an_item_no_longer_current_goes_to_review_with_its_open_successor(self):
        # B1 was replaced by B3, itself a duplicate of the open item B2.
        now = _now_iso()
        backlog = [
            {"id": B1, "content": "x", "created_at": now, "is_current": False},
            {"id": B2, "content": "x", "created_at": now, "is_current": True},
        ]
        resolved = [{"id": R1, "content": f"Resolves {B1}", "created_at": now}]
        log = self._reviewed(backlog, resolved, {
            B1: {"retirement": {"kind": "revision", "retired_into": B3}},
            B3: {"retirement": {"kind": "identity", "retired_into": B2}},
        })
        self.assertIn(f"AMBIGUOUS {B1} ", log)
        self.assertIn(f"not_current=revision open_successor={B2}", log)
        self.assertNotIn(f"AMBIGUOUS {B2} ", log)

    def test_an_item_changed_after_the_resolution_claim_is_not_closed_again(self):
        # Taking `resolved` off by hand moves the item's updated_at.
        backlog = [{"id": B1, "content": "x", "created_at": "2026-01-01T00:00:00Z"}]
        written = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
        resolved = [{"id": R1, "content": f"Resolves {B1}", "created_at": written.isoformat()}]
        for hours, closes in ((-1, True), (1, False)):
            touched = (written + datetime.timedelta(hours=hours)).isoformat()
            with self.subTest(hours=hours):
                _rc, out, _err, _patch = self._run(
                    [], backlog, resolved, _refused, {B1: {"updated_at": touched}}
                )
                self.assertEqual(f"WOULD-PATCH {B1} via {R1}" in out, closes)
        self.assertIn("may have been reopened", self._reviewed(
            backlog, resolved, {B1: {"updated_at": touched}}
        ))

    def test_an_item_resolved_since_it_was_listed_is_left_alone(self):
        # Closed between the page read and the item's own read: no work, no log.
        now = _now_iso()
        later = (datetime.datetime.now(datetime.timezone.utc)
                 + datetime.timedelta(minutes=1)).isoformat()
        backlog = [{"id": B1, "content": "x", "created_at": now}]
        resolved = [{"id": R1, "content": f"Resolves {B1}", "created_at": now}]
        row = {"updated_at": later, "labels": ["backlog", "resolved"]}
        self.assertEqual(self._reviewed(backlog, resolved, {B1: row}), "")
        row["labels"] = ["backlog"]
        self.assertIn("may have been reopened", self._reviewed(backlog, resolved, {B1: row}))

    def test_an_item_that_cannot_be_read_is_not_closed(self):
        now = _now_iso()
        backlog = [{"id": B1, "content": "x", "created_at": now}]
        resolved = [{"id": R1, "content": f"Resolves {B1}", "created_at": now}]
        self.assertIn("item not read: 503", self._reviewed(backlog, resolved, {B1: 503}))
        self.assertIn("no updated_at", self._reviewed(backlog, resolved, {B1: {}}))


def _page(server):
    with mock.patch.object(rbl.httpx, "get", side_effect=server.get), \
            contextlib.redirect_stderr(io.StringIO()):
        return rbl.page_claims("http://fake", ["resolved"], [])


class ReconcilerPageClaimsTests(unittest.TestCase):
    """`page_claims` follows the by-labels keyset cursor, not `offset`.

    Offset paging re-read the last row of a page whenever a claim was written
    between two page reads (backlog b444e39f). For the reconciler that turns
    one resolution claim into two matches, so an unambiguous item is logged as
    AMBIGUOUS and never patched.
    """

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

    def test_a_full_page_without_a_cursor_header_is_an_error(self):
        with self.assertRaises(RuntimeError) as cm:
            _page(LegacyServer(make_rows(250)))
        self.assertIn("x-next-cursor", str(cm.exception).lower())

    def test_a_repeated_cursor_is_an_error(self):
        server = StuckCursorServer()

        with self.assertRaises(RuntimeError) as cm:
            _page(server)

        self.assertIn("repeated", str(cm.exception))
        self.assertEqual(server.calls, 2)


if __name__ == "__main__":
    unittest.main()
