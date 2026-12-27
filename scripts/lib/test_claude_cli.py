"""Unit tests for claude_cli.claude_cli_call's argv (no network, no real CLI).

Run: python3 -m unittest scripts/lib/test_claude_cli.py  (or pytest)

A stub `claude` on PATH records the argv it was started with and answers with
the CLI's JSON result envelope, so these tests pin exactly which flags reach
the CLI.
"""
import asyncio
import json
import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import claude_cli  # noqa: E402

STUB = """#!/usr/bin/env python3
import json, sys
with open({argv_path!r}, "w") as f:
    json.dump(sys.argv[1:], f)
sys.stdin.read()
print(json.dumps({{"type": "result", "is_error": False, "result": "ok"}}))
"""


class ClaudeCliArgvTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.argv_path = os.path.join(self.tmp.name, "argv.json")
        stub = os.path.join(self.tmp.name, "claude")
        with open(stub, "w") as f:
            f.write(STUB.format(argv_path=self.argv_path))
        os.chmod(stub, os.stat(stub).st_mode | stat.S_IXUSR)
        self.stub = stub
        self.old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = self.tmp.name + os.pathsep + self.old_path

    def tearDown(self):
        os.environ["PATH"] = self.old_path
        self.tmp.cleanup()

    def _argv(self):
        with open(self.argv_path) as f:
            return json.load(f)

    def test_default_call_keeps_its_argv(self):
        out = asyncio.run(claude_cli.claude_cli_call("hi", model="m1"))
        self.assertEqual(out, "ok")
        self.assertEqual(
            self._argv(),
            ["-p", "--output-format", "json", "--max-turns", "1", "--model", "m1"],
        )

    def test_extra_args_reach_the_cli_after_the_base_flags(self):
        asyncio.run(
            claude_cli.claude_cli_call("hi", model="m1", extra_args=claude_cli.NO_TOOLS_ARGS)
        )
        argv = self._argv()
        self.assertEqual(argv[:7], ["-p", "--output-format", "json", "--max-turns", "1",
                                    "--model", "m1"])
        self.assertEqual(argv[7:], list(claude_cli.NO_TOOLS_ARGS))

    def test_no_tools_args_reach_the_cli_exactly(self):
        # A literal argv tail, so dropping or changing any flag fails here:
        # `--tools ""` (no built-in tool), `--strict-mcp-config` with no
        # `--mcp-config` (no MCP server, so no EpiGraph one), `--safe-mode`
        # (no CLAUDE.md, plugin or hook, so the context does not depend on
        # the working directory and no user hook sees the prompt).
        asyncio.run(
            claude_cli.claude_cli_call("hi", model="m1", extra_args=claude_cli.NO_TOOLS_ARGS)
        )
        self.assertEqual(self._argv()[7:],
                         ["--tools", "", "--strict-mcp-config", "--safe-mode"])

    def _answer(self, envelope):
        """Make the stub print `envelope` as its JSON output."""
        with open(self.stub, "w") as f:
            f.write("#!/usr/bin/env python3\nimport sys\nsys.stdin.read()\n"
                    f"print({json.dumps(envelope)!r})\n")

    def test_a_null_result_is_no_answer(self):
        for envelope in ({"is_error": False, "result": None}, {"is_error": False}):
            self._answer(envelope)
            self.assertEqual(asyncio.run(claude_cli.claude_cli_call("hi")), "")
            with self.assertRaisesRegex(RuntimeError, "empty answer"):
                claude_cli.claude_cli_text("hi")

    def test_output_that_holds_no_answer_text_is_a_failed_call(self):
        for envelope in ({"result": {"a": 1}}, {"result": 0}, [{"result": "ok"}], None):
            self._answer(envelope)
            with self.assertRaises(RuntimeError):
                asyncio.run(claude_cli.claude_cli_call("hi"))
            with self.assertRaises(RuntimeError):
                claude_cli.claude_cli_text("hi")


if __name__ == "__main__":
    unittest.main()
