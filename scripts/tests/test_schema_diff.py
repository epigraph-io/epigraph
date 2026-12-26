"""schema_diff.py without a database: the comparison, the accepted list, refusals."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))

import schema_diff as sd  # noqa: E402

SECRET = "hunter2-not-a-real-password"


def side(**over):
    base = {
        ("table", None, "claims"): ("table",),
        ("column", "claims", "id"): ("uuid", True),
        ("function", None, "public.f(uuid)"): ("body",),
    }
    base.update(over.get("add", {}))
    for key in over.get("drop", []):
        del base[key]
    return base


def lines(target, reference):
    return [line for line, _, _ in sd.differences(target, reference)]


def test_equal_sides_have_no_difference():
    assert lines(side(), side()) == []


def test_each_verdict_names_the_side_that_differs():
    col = ("column", "claims", "id")
    fn = ("function", None, "public.f(uuid)")
    (missing,) = lines(side(drop=[col]), side())
    assert missing.startswith("missing\tcolumn\tclaims.id\t")
    (extra,) = lines(side(), side(drop=[fn]))
    assert extra.startswith("extra\tfunction\tpublic.f(uuid)\t")
    (changed,) = lines(side(add={fn: ("other body",)}), side())
    assert changed.startswith("changed\tfunction\tpublic.f(uuid)\t")


def test_a_one_sided_table_is_one_difference():
    more = side(add={("table", None, "t"): ("table",), ("column", "t", "a"): ("int", False)})
    assert [line.split("\t")[:3] for line in lines(more, side())] == [["extra", "table", "t"]]
    assert [line.split("\t")[:3] for line in lines(side(), more)] == [["missing", "table", "t"]]


def test_an_accepted_difference_that_moves_is_a_new_line():
    fn = ("function", None, "public.f(uuid)")
    first = lines(side(add={fn: ("b1",)}), side())
    target_moved = lines(side(add={fn: ("b2",)}), side())
    reference_moved = lines(side(add={fn: ("b1",)}), side(add={fn: ("b3",)}))
    assert len({*first, *target_moved, *reference_moved}) == 3


def test_a_printed_line_is_an_accepted_line():
    odd = ("column", "claims", "a\tb\nc")
    (line,) = lines(side(add={odd: ("text", False)}), side())
    assert "\n" not in line and line.count("\t") == 3
    assert sd.parse_accepted(f"# why\n\n{line}\n") == {line}


@pytest.mark.parametrize("bad", ["extra table t abc", "extra\ttable\tt", "gone\ttable\tt\tabc",
                                 "extra\tthing\tt\tabc"])
def test_a_malformed_accepted_line_is_refused(bad):
    with pytest.raises(sd.NotCompared, match="line 2"):
        sd.parse_accepted(f"# x\n{bad}\n")


def cli(tmp_path, env, *args):
    accepted = tmp_path / "accepted"
    accepted.write_text("")
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "schema_diff.py"), "--accepted", str(accepted), *args],
        env={"PATH": "/usr/bin:/bin", **env}, capture_output=True, text=True, timeout=60,
    )


def test_without_both_dsns_nothing_is_compared(tmp_path):
    for env in ({}, {sd.TARGET_ENV: "x"}, {sd.REFERENCE_ENV: "x"}):
        r = cli(tmp_path, env)
        assert r.returncode == 2 and sd.TARGET_ENV in r.stderr, r


@pytest.mark.parametrize("dsn", [
    f"postgres://someone:{SECRET}@127.0.0.1:1/nowhere",
    f"no such keyword {SECRET}",
])
def test_a_dsn_is_never_printed(tmp_path, dsn):
    pytest.importorskip("psycopg2")
    r = cli(tmp_path, {sd.TARGET_ENV: dsn, sd.REFERENCE_ENV: dsn})
    assert r.returncode == 2, r
    for hidden in (SECRET, "someone", "127.0.0.1", "nowhere", "keyword"):
        assert hidden not in r.stdout + r.stderr, r
    assert "cannot read the target" in r.stderr
