"""run_assessment_worker.py never reports a database failure as an empty queue.

`psql_query` used to answer a failed read with an empty list. The queue read
then printed TASK_SILENT ("nothing to do") and exited 0, and a failed claim read
marked the entry `skipped`, which no later run picks up. A failed status write
was only logged, and the run exited 0.

The failing reads here are real: they connect to a port nothing listens on.
"""
import asyncio
import contextlib
import io
import os
import socket
import sys
import unittest
from pathlib import Path
from unittest import mock

import psycopg2

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
# See test_assessment_worker_calibration.py: the worker needs both DSNs at import.
_DSN = "postgres://worker:worker@localhost:5432/assessment_worker_test"
with mock.patch.dict(os.environ, {"DATABASE_URL": _DSN, "MAINTENANCE_DATABASE_URL": _DSN}):
    import run_assessment_worker as worker  # noqa: E402



class WorkerDatabaseErrorTest(unittest.TestCase):
    def setUp(self):
        self.statuses = []
        self.refused = set()
        # Bound but not listening: a connection is refused at once.
        sock = socket.socket()
        self.addCleanup(sock.close)
        sock.bind(("127.0.0.1", 0))
        self.closed = f"postgres://w:w@127.0.0.1:{sock.getsockname()[1]}/closed_test"

    def write(self, queue_id, status):
        """The queue's status write: refused for the statuses in `refused`."""
        if status in self.refused:
            return False
        self.statuses.append((queue_id, status))
        return True

    def fail_reads(self, *_args, **_kwargs):
        return self.real_query("SELECT 1", (), self.closed)

    def run_main(self, *patches):
        self.real_query = worker.psql_query
        out = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(
                worker, "psql_exec",
                lambda _sql, params: self.write(params[1], params[0])))
            stack.enter_context(mock.patch.object(worker, "_acquire_token", lambda: None))
            stack.enter_context(mock.patch.object(sys, "argv", ["run_assessment_worker.py"]))
            stack.enter_context(contextlib.redirect_stdout(out))
            for p in patches:
                stack.enter_context(p)
            code = asyncio.run(worker.main())
        return code, out.getvalue()

    def test_a_failed_connection_raises(self):
        with self.assertRaises(worker.DatabaseError):
            worker.psql_query("SELECT 1", (), self.closed)

    def test_a_failed_statement_raises(self):
        # What a database without the queue table answers.
        cur = mock.MagicMock()
        cur.__enter__.return_value.execute.side_effect = psycopg2.ProgrammingError("no table")
        conn = mock.MagicMock()
        conn.cursor.return_value = cur
        with mock.patch.object(worker.psycopg2, "connect", return_value=conn):
            with self.assertRaises(worker.DatabaseError):
                worker.get_pending_assessments(1, include_failed=False)
        conn.close.assert_called_once()

    def test_an_unreadable_queue_is_a_failure_not_an_empty_queue(self):
        code, out = self.run_main(mock.patch.object(worker, "psql_query", self.fail_reads))
        self.assertEqual(code, 1)
        self.assertNotIn("TASK_SILENT", out)

    def test_an_empty_queue_is_still_silent_and_successful(self):
        code, out = self.run_main(mock.patch.object(worker, "psql_query", lambda *a, **k: []))
        self.assertEqual((code, out.strip()), (0, "TASK_SILENT"))

    def test_an_unreadable_claim_keeps_its_queue_status_and_the_batch_goes_on(self):
        def query(sql, params=(), *_):
            if "FROM assessment_queue" in sql:
                return [("queue-a", "claim-a", "t", "0.9", "high"),
                        ("queue-b", "claim-b", "t", "0.8", "high")]
            if params[0] == "claim-a":
                return self.fail_reads()
            return []  # claim-b does not exist: a real `skipped`

        code, _ = self.run_main(mock.patch.object(worker, "psql_query", query))
        self.assertEqual(self.statuses, [("queue-b", "skipped")])
        self.assertEqual(code, 1)

    def run_two_entries(self, refused, content="a claim", tier=None):
        self.refused = {refused}

        def query(sql, params=(), *_):
            if "FROM assessment_queue" in sql:
                return [("queue-a", "claim-a", "t", "0.9", "high"),
                        ("queue-b", "claim-b", "t", "0.8", "high")]
            return [(content,)] if "SELECT content" in sql and content else []

        self.tier = tier or mock.AsyncMock(return_value=mock.Mock(
            tier=1, methodology="m", confidence=0.5, supports_claim=True))
        with self.assertLogs(worker.log, "ERROR") as logs:
            code, _ = self.run_main(
                mock.patch.object(worker, "psql_query", query),
                mock.patch.object(worker, "auto_tier", self.tier))
        return code, "\n".join(logs.output)

    def test_a_refused_status_write_fails_the_run_and_names_the_entry(self):
        broken = mock.AsyncMock(side_effect=RuntimeError("model"))
        for refused, kwargs, written in (
            ("skipped", {"content": None}, []),
            ("assessing", {}, []),
            ("completed", {}, ["assessing"]),
            ("failed", {"tier": broken}, ["assessing"]),
        ):
            with self.subTest(refused):
                self.statuses = []
                code, log = self.run_two_entries(refused, **kwargs)
                self.assertEqual(code, 1)
                # The batch goes on, and both entries are reported by id.
                self.assertEqual(self.statuses, [
                    (q, s) for q in ("queue-a", "queue-b") for s in written])
                self.assertIn("Entry ids: queue-a, queue-b", log)
                self.assertEqual(self.tier.await_count, 2 * len(written))

    def test_a_write_that_matches_no_row_is_a_failed_write(self):
        for rowcount, expected in ((0, False), (1, True)):
            conn = mock.MagicMock()
            conn.cursor.return_value.__enter__.return_value.rowcount = rowcount
            with mock.patch.object(worker.psycopg2, "connect", return_value=conn):
                self.assertIs(worker.psql_exec("UPDATE t SET a = 1"), expected)

    def test_a_connection_lost_during_the_write_is_a_failed_write(self):
        for step in ("execute", "commit"):
            with self.subTest(step):
                conn = mock.MagicMock()
                cur = conn.cursor.return_value.__enter__.return_value
                cur.rowcount = 1
                broken = cur.execute if step == "execute" else conn.commit
                broken.side_effect = psycopg2.OperationalError("server closed the connection")
                # What psycopg2 answers on a connection it knows is closed.
                conn.rollback.side_effect = psycopg2.InterfaceError("connection already closed")
                with mock.patch.object(worker.psycopg2, "connect", return_value=conn):
                    self.assertIs(worker.psql_exec("UPDATE t SET a = 1"), False)
                conn.close.assert_called_once()

    def test_a_refused_connection_is_a_failed_status_write(self):
        with mock.patch.object(worker, "DATABASE_ADMIN_URL", self.closed):
            with self.assertRaises(worker.StatusWriteError):
                worker.set_assessment_status("queue-a", "assessing")

    def test_the_prompt_reads_leave_out_what_was_retracted(self):
        seen = []
        with mock.patch.object(worker, "psql_query", lambda sql, *_: seen.append(sql) or []):
            worker.get_ds_belief_state("c")
            worker.get_surrounding_claims("c")
            worker.get_cross_source_history("c")
        self.assertIn("retracted_at IS NULL", seen[0])
        for sql in seen[1:]:
            self.assertIn("(e.valid_to IS NULL OR e.valid_to > now())", sql)


if __name__ == "__main__":
    unittest.main()
