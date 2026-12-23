"""Every theme script that names a Claude CLI model runs it on Haiku 5.5 (backlog 5f24b68d).

Each test runs the real function against a stub `claude` first on PATH that
records its argv, so it checks the model the CLI is started with, not the text
of the source. No database.
"""
import json
import os

import pytest

from scripts import anchor_papers_to_themes as A
from scripts import label_themes_llm as L
from scripts import refine_clusters as R

HAIKU = "claude-haiku-5-5"

# The stub finds its files beside itself: the CLI's environment is an
# allow-list, so no variable of the test's own would reach it.
STUB = """#!/usr/bin/env python3
import json, pathlib, sys
here = pathlib.Path(__file__).parent
(here / "argv.json").write_text(json.dumps(sys.argv[1:]))
sys.stdout.write(json.dumps({"result": (here / "answer.json").read_text()}))
"""


@pytest.fixture
def cli(tmp_path, monkeypatch):
    """Put a stub `claude` on PATH; return (set_answer, read_argv)."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    exe = bindir / "claude"
    exe.write_text(STUB)
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")

    def set_answer(answer):
        (bindir / "answer.json").write_text(json.dumps(answer))

    return set_answer, lambda: json.loads((bindir / "argv.json").read_text())


def _model(argv):
    assert argv.count("--model") == 1, argv
    return argv[argv.index("--model") + 1]


def test_theme_labeller_runs_on_haiku(cli, tmp_path):
    set_answer, argv = cli
    answer = {"label": "Adatom diffusion", "description": "d"}
    set_answer(answer)
    assert L.call_claude_cli("prompt", str(tmp_path / "result.json"), str(tmp_path)) == answer
    assert _model(argv()) == HAIKU


def test_subcluster_labeller_runs_on_haiku(cli):
    set_answer, argv = cli
    set_answer({})
    R.llm_label_subcluster(["a sample claim"])
    assert _model(argv()) == HAIKU


def test_anchor_judge_runs_on_the_model_it_records(cli):
    """The judge's model is stored on every edge as `judge_model`, so it has to
    be the model the CLI was told to run."""
    set_answer, argv = cli
    set_answer({"verdict": "yes", "confidence": 0.9})
    assert A.judge_via_claude("paper", "label", "description")["verdict"] == "yes"
    assert _model(argv()) == A.JUDGE_MODEL == HAIKU
