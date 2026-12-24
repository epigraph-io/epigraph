"""run_assessment_worker.py never reports a database failure as an empty queue.

`psql_query` used to answer a failed read with an empty list. The queue read
then printed TASK_SILENT ("nothing to do") and exited 0, and a failed claim read
marked the entry `skipped`, which no later run picks up.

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
        # Bound but not listening: a connection is refused at once.
        sock = socket.socket()
        self.addCleanup(sock.close)
        sock.bind(("127.0.0.1", 0))
        self.closed = f"postgres://w:w@127.0.0.1:{sock.getsockname()[1]}/closed_test"

    def fail_reads(self, *_args, **_kwargs):
        return self.real_query("SELECT 1", (), self.closed)

    def run_main(self, *patches):
        self.real_query = worker.psql_query
        out = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(
                worker, "set_assessment_status",
                lambda qid, status: self.statuses.append((qid, status)) or True))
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


if __name__ == "__main__":
    unittest.main()
