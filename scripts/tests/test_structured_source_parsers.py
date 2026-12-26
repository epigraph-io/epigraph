"""Offline tests for the structured-source preprocessors (backlog b5518801).

Run: python3 -m unittest scripts/tests/test_structured_source_parsers.py
No network, no API keys, no LLM — pure stdlib parsing of committed fixtures.
Also (re)writes the Rust fixtures consumed by
crates/epigraph-ingest/tests/structured_source_glue.rs (the two default-mode
sample_*_extraction.json and the two --equations=tex
sample_*_equations_extraction.json) so Python and Rust never drift.
"""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import extract_html  # noqa: E402
import extract_textbook  # noqa: E402
import xml.etree.ElementTree as ET  # noqa: E402

from lib.document_extraction import EVIDENCE_TYPES, SOURCE_TYPES  # noqa: E402
from lib.mathml import render_math  # noqa: E402

FIX = REPO / "crates" / "epigraph-ingest" / "tests" / "fixtures"

# The committed default-mode fixtures, read at import time, BEFORE any test
# below regenerates them. The byte-identity tests compare against these, so a
# default-path change shows up as a failure in the same run rather than being
# silently written over (backlog 3b8df970: --equations defaults to off and the
# default output must not change, or a re-ingest would mint new paragraph
# hashes).
_COMMITTED = {
    name: (FIX / name).read_text()
    for name in ("sample_arxiv_extraction.json", "sample_openstax_extraction.json")
}

ARXIV_URL = "https://arxiv.org/html/2603.04139v1"


def _dump(doc: dict) -> str:
    """The exact serialisation the fixtures are written with."""
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def _paragraph_text(doc: dict) -> str:
    return " ".join(p["text"] for s in doc["sections"] for p in s["paragraphs"])


def _openstax_module_doc(module_path: Path, **kwargs) -> dict:
    """The single-module doc the OpenStax fixture is built from."""
    mod = extract_textbook.parse_module(module_path, **kwargs)
    chapter = extract_textbook.Chapter(
        title="Electrostatics", chapter_number=1, module_ids=[mod.module_id]
    )
    section = extract_textbook._module_to_section(mod, chapter, "Sample Physics")
    assert section is not None
    return extract_textbook.DocumentExtractionOut(
        title=mod.title,
        source_type="Textbook",
        doi="openstax:sample-physics",
        authors=[
            extract_textbook.Author(
                name="OpenStax", affiliations=["Rice University"], roles=["publisher"]
            )
        ],
        journal="OpenStax Textbook",
        sections=[section],
        metadata={
            "extractor": "extract_textbook.py",
            "extraction_stage": "structure_recovery_only",
            "book_slug": "sample-physics",
            "license": "",
        },
    ).to_dict()


def _openstax_repo(root: Path, module_fixture: str) -> Path:
    """A minimal OpenStax checkout (books.xml -> collection -> one module), so
    a test can go through book_to_document_extraction and its metadata."""
    (root / "META-INF").mkdir(parents=True)
    (root / "collections").mkdir()
    (root / "modules" / "m1").mkdir(parents=True)
    (root / "modules" / "m1" / "index.cnxml").write_text((FIX / module_fixture).read_text())
    (root / "META-INF" / "books.xml").write_text(
        '<container xmlns="https://openstax.org/namespaces/book-container">'
        '<book slug="sample-physics" style="x" href="../collections/s.collection.xml"/>'
        "</container>"
    )
    (root / "collections" / "s.collection.xml").write_text(
        '<col:collection xmlns:col="http://cnx.rice.edu/collxml" xmlns:md="http://cnx.rice.edu/mdml">'
        "<col:metadata><md:title>Sample Physics</md:title><md:slug>sample-physics</md:slug>"
        '<md:license url="http://creativecommons.org/licenses/by/4.0/"/></col:metadata>'
        "<col:content><col:subcollection><md:title>Electrostatics</md:title>"
        '<col:content><col:module document="m1"/></col:content>'
        "</col:subcollection></col:content></col:collection>"
    )
    return root


def _assert_canonical(doc: dict) -> None:
    """Every contract the Rust ingester depends on, checked structurally."""
    assert doc["source"]["source_type"] in SOURCE_TYPES
    for sec in doc["sections"]:
        assert sec["title"], "section title required"
        for p in sec["paragraphs"]:
            assert p["text"].strip(), "verbatim text required + non-empty"
            assert p["atoms"] == [], "structure recovery emits no atoms"
            assert isinstance(p["generality"], list)
            if "evidence_type" in p:
                assert p["evidence_type"] in EVIDENCE_TYPES
    for rel in doc["relationships"]:
        assert "source_path" in rel and "target_path" in rel, (
            "relationships use source_path/target_path (Rust shape), "
            "NOT source_atom/target_atom (SKILL.md shape)"
        )


class TestArxivHtml(unittest.TestCase):
    def test_maps_and_skips_math(self):
        html = (FIX / "sample_arxiv.html").read_text()
        doc = extract_html.html_to_document_extraction(
            html, "https://arxiv.org/html/2603.04139v1"
        ).to_dict()
        _assert_canonical(doc)
        self.assertEqual(doc["source"]["source_type"], "Paper")
        self.assertEqual(doc["source"]["doi"], "10.48550/arXiv.2603.04139")
        self.assertEqual(len(doc["source"]["authors"]), 3)
        self.assertEqual(len(doc["sections"]), 2, "two h2 sections (abstract excluded)")
        self.assertTrue(doc["thesis"], "abstract becomes thesis")
        body = " ".join(
            p["text"] for s in doc["sections"] for p in s["paragraphs"]
        )
        self.assertNotIn("E=m", body, "<math> must be skipped")
        # Regenerate the Rust fixture deterministically.
        (FIX / "sample_arxiv_extraction.json").write_text(
            json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        )


class TestOpenStaxCnxml(unittest.TestCase):
    def test_module_maps_filters_transitional_and_placeholders_math(self):
        doc = _openstax_module_doc(FIX / "sample_openstax_module.cnxml")
        _assert_canonical(doc)
        paras = doc["sections"][0]["paragraphs"]
        self.assertEqual(len(paras), 2, "1 real para + 1 definition; transitional dropped")
        joined = " ".join(p["text"] for p in paras)
        self.assertIn("[equation]", joined, "inline MathML -> [equation] placeholder")
        self.assertNotIn("In this section, we will explore", joined)
        (FIX / "sample_openstax_extraction.json").write_text(
            json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        )


class TestDefaultOutputIsByteIdentical(unittest.TestCase):
    """--equations defaults to off; the default output must be the committed
    fixtures byte for byte, whether the mode is omitted or passed as "off"."""

    def test_arxiv_default_matches_the_committed_fixture(self):
        html = (FIX / "sample_arxiv.html").read_text()
        for kwargs in ({}, {"equations": "off"}):
            with self.subTest(**kwargs):
                doc = extract_html.html_to_document_extraction(html, ARXIV_URL, **kwargs)
                self.assertEqual(_dump(doc.to_dict()), _COMMITTED["sample_arxiv_extraction.json"])

    def test_openstax_default_matches_the_committed_fixture(self):
        for kwargs in ({}, {"equations": "off"}):
            with self.subTest(**kwargs):
                doc = _openstax_module_doc(FIX / "sample_openstax_module.cnxml", **kwargs)
                self.assertEqual(_dump(doc), _COMMITTED["sample_openstax_extraction.json"])

    def test_default_mode_on_the_equation_fixtures_keeps_the_old_behaviour(self):
        html = (FIX / "sample_arxiv_equations.html").read_text()
        doc = extract_html.html_to_document_extraction(html, ARXIV_URL).to_dict()
        body = _paragraph_text(doc)
        self.assertNotIn("E=mc", body, "default mode still drops <math>")
        self.assertNotIn("$", body)
        self.assertNotIn("equation_mode", doc["source"]["metadata"])
        with tempfile.TemporaryDirectory() as tmp:
            repo = _openstax_repo(Path(tmp), "sample_openstax_equations_module.cnxml")
            book = extract_textbook.parse_books_xml(repo)[0]
            doc = extract_textbook.book_to_document_extraction(repo, book).to_dict()
        body = _paragraph_text(doc)
        self.assertNotIn("$", body, "default mode still placeholders every <math>")
        self.assertEqual(body.count("[equation]"), 8)
        self.assertNotIn("equation_mode", doc["source"]["metadata"])


class TestEquationsTex(unittest.TestCase):
    """--equations=tex keeps each <math> as $<tex>$ (backlog 3b8df970)."""

    def test_arxiv_alttext_is_kept_as_tex(self):
        html = (
            "<html><body><h1>T</h1><section><h2>Energy</h2><p>The rest energy is "
            "<math alttext='E=mc^2'><mi>E</mi><mo>=</mo><mi>m</mi>"
            "<msup><mi>c</mi><mn>2</mn></msup></math> for a body at rest, "
            "as derived in the original paper.</p></section></body></html>"
        )
        doc = extract_html.html_to_document_extraction(html, ARXIV_URL, equations="tex").to_dict()
        self.assertEqual(len(doc["sections"]), 1)
        self.assertIn("The rest energy is $E=mc^2$ for a body", _paragraph_text(doc))
        self.assertEqual(doc["source"]["metadata"]["equation_mode"], "tex")
        default = extract_html.html_to_document_extraction(html, ARXIV_URL).to_dict()
        self.assertIn("The rest energy is for a body", _paragraph_text(default))

    def test_arxiv_fixture_renders_tex_linearises_and_placeholders_unknown(self):
        html = (FIX / "sample_arxiv_equations.html").read_text()
        doc = extract_html.html_to_document_extraction(html, ARXIV_URL, equations="tex").to_dict()
        _assert_canonical(doc)
        self.assertEqual(len(doc["sections"]), 2, "paragraph boundaries unchanged")
        intro, method = (s["paragraphs"][0]["text"] for s in doc["sections"])
        self.assertIn("given by $E=mc^2$ where", intro, "alttext wins over the presentation tree")
        self.assertIn("photon is $p=(E)/(c)$ in natural form", intro, "mfrac linearised")
        self.assertIn("such as [equation] has no linear form", method, "unknown <menclose>")
        body = _paragraph_text(doc)
        self.assertNotIn("nav junk", body)
        self.assertNotIn("$x$", body, "<math> inside <footer> stays skipped")
        self.assertEqual(doc["source"]["metadata"]["equation_mode"], "tex")
        (FIX / "sample_arxiv_equations_extraction.json").write_text(_dump(doc))

    def test_cnxml_msup_mfrac_fixture_renders_tex(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _openstax_repo(Path(tmp), "sample_openstax_equations_module.cnxml")
            book = extract_textbook.parse_books_xml(repo)[0]
            doc = extract_textbook.book_to_document_extraction(repo, book, equations="tex").to_dict()
        _assert_canonical(doc)
        self.assertEqual(doc["source"]["metadata"]["equation_mode"], "tex")
        texts = [p["text"] for p in doc["sections"][0]["paragraphs"]]
        self.assertEqual(len(texts), 7, "5 paras + 1 table + 1 definition; boundaries unchanged")
        p1, p2, p3, p4, p5, table, definition = texts
        self.assertIn("charges is $F=(kq_{1}q_{2})/(r^{2})$, where", p1, "msub/msup/mfrac")
        self.assertIn("gives $r=sqrt(kq^{2}/F)$ in standard", p2, "msqrt")
        self.assertIn(r"as $k = \frac{1}{4\pi\varepsilon_0}$ in vacuum", p3, "TeX annotation")
        self.assertIn("such as [equation] when", p4, "unknown <menclose> -> placeholder")
        self.assertIn("the sum $F_{net}$ of all", p5, "list items get the mode")
        self.assertEqual(table, "Table: Charge of the electron $q_{e}$ — electron | $-1.6$")
        self.assertTrue(definition.endswith("with magnitude $(kqQ)/(r^{2})$"), "glossary")
        self.assertEqual(doc["source"]["metadata"]["equations"],
                         {"total": 8, "tex": 7, "marker": 1, "left_out": {}})
        (FIX / "sample_openstax_equations_extraction.json").write_text(_dump(doc))

    def test_an_unknown_mode_is_refused(self):
        with self.assertRaises(ValueError):
            extract_html.html_to_document_extraction("<html></html>", ARXIV_URL, equations="latex")
        with self.assertRaises(ValueError):
            extract_textbook.parse_module(FIX / "sample_openstax_module.cnxml", equations="latex")

    def test_html_cli_flag_records_the_mode(self):
        for argv_tail, expected in (([], None), (["--equations=tex"], "tex")):
            with self.subTest(argv=argv_tail), tempfile.TemporaryDirectory() as tmp:
                argv = ["extract_html.py", str(FIX / "sample_arxiv_equations.html"), "--from-file",
                        "--uri", ARXIV_URL, "--output", tmp, *argv_tail]
                with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
                    extract_html.main()
                (out,) = Path(tmp).glob("*_extraction.json")
                doc = json.loads(out.read_text())
                self.assertEqual(doc["source"]["metadata"].get("equation_mode"), expected)
                self.assertEqual("$E=mc^2$" in _paragraph_text(doc), expected == "tex")

    def test_textbook_cli_flag_records_the_mode(self):
        for argv_tail, expected in (([], None), (["--equations=tex"], "tex")):
            with self.subTest(argv=argv_tail), tempfile.TemporaryDirectory() as tmp:
                repo = _openstax_repo(Path(tmp) / "repo", "sample_openstax_equations_module.cnxml")
                out_dir = Path(tmp) / "out"
                argv = ["extract_textbook.py", str(repo), "--output", str(out_dir), *argv_tail]
                with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
                    extract_textbook.main()
                doc = json.loads((out_dir / "openstax_sample-physics_extraction.json").read_text())
                self.assertEqual(doc["source"]["metadata"].get("equation_mode"), expected)
                self.assertEqual("$F=(kq_{1}q_{2})/(r^{2})$" in _paragraph_text(doc), expected == "tex")



_CNXML_HEAD = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<document xmlns="http://cnx.rice.edu/cnxml" xmlns:md="http://cnx.rice.edu/mdml" '
    'xmlns:m="http://www.w3.org/1998/Math/MathML" class="">'
    "<title>Edge</title><metadata><md:content-id>m1</md:content-id></metadata>"
    "<content><section><title>Edge</title>"
)
_CNXML_TAIL = "</section></content></document>"


class TestTexModeKeepsTheOffModeStructure(unittest.TestCase):
    """--equations=tex never loses a paragraph the default keeps. In HTML the
    length / heading gates are evaluated on the off-mode text, so both modes
    keep the same sections. In CNXML a <para> that holds an equation is kept
    whatever its length, and a math-free one is gated as in the default. Each
    input sits next to a gate so the rendered TeX alone would move it across."""

    def _module(self, para_xml: str, equations: str):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "index.cnxml"
            path.write_text(_CNXML_HEAD + para_xml + _CNXML_TAIL)
            return extract_textbook.parse_module(path, equations=equations)

    def _cnxml_paragraphs(self, para_xml: str, equations: str) -> list[str]:
        mod = self._module(para_xml, equations)
        chapter = extract_textbook.Chapter(title="C", chapter_number=1, module_ids=[mod.module_id])
        section = extract_textbook._module_to_section(mod, chapter, "Book")
        return [] if section is None else [p.text for p in section.paragraphs]

    def _off_len(self, para_xml: str) -> int:
        (block,) = self._module(para_xml, "off").content_blocks or [{"text": ""}]
        return len(block["text"])

    def test_cnxml_50_char_block_gate_never_drops_an_equation(self):
        # 54 chars off ("[equation]"), 47 in tex ("$F$"): kept in both modes.
        shrink = '<para id="a">The force on the charge is written here as <m:math><m:mi>F</m:mi></m:math>.</para>'
        # 30 chars off: dropped by the default, kept for its equation in tex.
        grow = ('<para id="b">The relation <m:math alttext="E^{2}=(pc)^{2}+(m_{0}c^{2})^{2}">'
                "<m:mi>E</m:mi></m:math> holds.</para>")
        # 37 chars and no equation: dropped in both modes.
        prose = '<para id="c">The relation holds for every charge.</para>'
        for xml, kept in ((shrink, (1, 1)), (grow, (0, 1)), (prose, (0, 0))):
            with self.subTest(xml=xml):
                off = self._module(xml, "off").content_blocks
                tex = self._module(xml, "tex").content_blocks
                self.assertEqual((len(off), len(tex)), kept)
        self.assertIn("as $F$.", self._module(shrink, "tex").content_blocks[0]["text"])

    def test_cnxml_80_char_paragraph_gate_never_drops_an_equation(self):
        # 83 chars off, 76 in tex: a paragraph in both modes.
        shrink = ('<para id="a">The net force on the small test charge in this setup is written '
                  "as <m:math><m:mi>F</m:mi></m:math> here.</para>")
        # 58 chars off: a paragraph only in tex, for its equation.
        grow = ('<para id="b">The relativistic energy of a moving body obeys '
                '<m:math><m:semantics><m:mi>E</m:mi><m:annotation encoding="TeX">'
                "E^{2}=(pc)^{2}+(m_{0}c^{2})^{2}</m:annotation></m:semantics></m:math>.</para>")
        self.assertTrue(80 <= self._off_len(shrink) < 87 and 50 <= self._off_len(grow) < 80)
        # 62 chars and no equation: in neither mode.
        prose = '<para id="c">The relativistic energy of a moving body is always positive.</para>'
        self.assertTrue(50 <= self._off_len(prose) < 80)
        for xml, kept in ((shrink, (1, 1)), (grow, (0, 1)), (prose, (0, 0))):
            with self.subTest(xml=xml):
                self.assertEqual(
                    (len(self._cnxml_paragraphs(xml, "off")), len(self._cnxml_paragraphs(xml, "tex"))), kept)
        (text,) = self._cnxml_paragraphs(shrink, "tex")
        self.assertTrue(text.endswith("written as $F$ here."), text)

    def test_cnxml_transitional_filter_never_drops_an_equation(self):
        # Off: one period and a leading "See" -> transitional, dropped.
        xml = ('<para id="t">See the figure for the field strength measured at each of the probe '
               'positions, which is <m:math alttext="E = 1.5, 2.5, 3.5"><m:mi>E</m:mi></m:math>.</para>')
        self.assertGreaterEqual(self._off_len(xml), 80)
        self.assertEqual(self._cnxml_paragraphs(xml, "off"), [])
        (text,) = self._cnxml_paragraphs(xml, "tex")
        self.assertTrue(text.endswith("which is $E = 1.5, 2.5, 3.5$."), text)
        prose = xml.replace('<m:math alttext="E = 1.5, 2.5, 3.5"><m:mi>E</m:mi></m:math>', "uniform")
        for equations in ("off", "tex"):
            self.assertEqual(self._cnxml_paragraphs(prose, equations), [])

    def _html_sections(self, body: str, equations: str) -> list[tuple[str, str]]:
        html = f"<html><body><h1>T</h1>{body}</body></html>"
        doc = extract_html.html_to_document_extraction(html, ARXIV_URL, equations=equations).to_dict()
        return [(s["title"], s["paragraphs"][0]["text"]) for s in doc["sections"]]

    def test_html_50_char_section_gate_uses_the_off_text(self):
        # Under 50 chars of prose; the alttext alone would carry it past 50.
        body = ("<section><h2>Short</h2><p>Mass and energy obey "
                "<math alttext='E^{2}=(pc)^{2}+(m_{0}c^{2})^{2}'><mi>E</mi></math>.</p></section>")
        self.assertEqual(self._html_sections(body, "off"), [])
        self.assertEqual(self._html_sections(body, "tex"), [])

    def test_html_math_only_heading_does_not_open_a_section(self):
        prose = "This paragraph carries well over fifty characters of ordinary prose text."
        body = (f"<section><h2>Intro</h2><p>{prose}</p>"
                "<h2><math alttext='x'><mi>x</mi></math></h2>"
                f"<p>{prose} Again, with <math alttext='y^2'><mi>y</mi></math> inline.</p></section>")
        off = self._html_sections(body, "off")
        tex = self._html_sections(body, "tex")
        self.assertEqual([t for t, _ in off], ["Intro"])
        self.assertEqual([t for t, _ in tex], ["Intro"])
        self.assertIn("with $y^2$ inline.", tex[0][1])

    def test_html_author_blob_ignores_math(self):
        # A TeX comma in an author block would otherwise split off an author.
        html = ("<html><body><h1>T</h1><div class='authors'>Ann Lee <math alttext='a, b'>"
                "<mi>a</mi></math></div><section><h2>A</h2><p>This paragraph carries well "
                "over fifty characters of ordinary prose text.</p></section></body></html>")
        for equations in ("off", "tex"):
            with self.subTest(equations=equations):
                doc = extract_html.html_to_document_extraction(html, ARXIV_URL, equations=equations).to_dict()
                self.assertEqual([a["name"] for a in doc["source"]["authors"]], ["Ann Lee"])


def _eq(name: str) -> str:
    return f'<m:math alttext="{name}"><m:mi>{name}</m:mi></m:math>'


_LONG = ("A sentence of ordinary prose that is long enough to pass both of the length gates "
         "without any equation in it.")


# One small fixture per container: (name, CNXML, the tex paragraphs in order,
# the equations left out by container). Every <math> is named by its alttext.
_CONTAINERS = [
    ("equation after a para", f"<para>{_LONG}</para><equation>{_eq('a')}</equation><equation>{_eq('b')}</equation>"
     f"<para>where {_eq('c')} is a length.</para>", [f"{_LONG} $a$ $b$", "where $c$ is a length."], {}),
    ("equation alone", f"<figure/><equation>{_eq('a')}</equation>", ["$a$"], {}),
    ("list", f"<list><item>first {_eq('a')}</item><item>second<equation>{_eq('b')}</equation></item></list>",
     ["first $a$; second$b$"], {}),
    ("figure caption", f"<figure><media/><caption>The force {_eq('a')}</caption></figure>", ["The force $a$"], {}),
    ("table without a caption", f"<table><title>Forces</title><tgroup><tbody><row><entry>net</entry>"
     f"<entry>{_eq('a')}</entry></row></tbody><tfoot><row><entry>{_eq('b')}</entry></row></tfoot></tgroup></table>",
     ["Table: Forces — net | $a$; $b$"], {}),
    ("table with many rows", "<table><caption>Long</caption><tgroup><tbody>"
     + "".join(f"<row><entry>{'x' * 200}</entry><entry>{_eq(f'r{i}')}</entry></row>" for i in range(9))
     + "</tbody></tgroup></table>",
     ["Table: Long — " + "; ".join(f"{'x' * 200} | $r{i}$" for i in range(9))], {}),
    ("note", f'<note class="tips"><title>Tip</title><para>Use {_eq("a")}.</para><para>{_LONG}</para>'
     f"<note><equation>{_eq('b')}</equation></note></note>", ["Use $a$.", _LONG, "$b$"], {}),
    ("note inside a para", f"<para>{_LONG}<note><para>Recall {_eq('a')}.</para></note></para>",
     [_LONG, "Recall $a$."], {}),
    ("example", f"<example><para>Find {_eq('a')}.</para><exercise><problem><para>Two forces act.</para>"
     f"<list><item>a. Which is bigger?</item><item>b. How big is it?</item></list></problem>"
     f"<solution><para>a. The first.</para><equation>{_eq('b')}</equation></solution></exercise></example>",
     ["Find $a$.", "Two forces act. a. Which is bigger?; b. How big is it? a. The first. $b$"], {}),
    ("math-free exercise in an example", f"<example><para>Find {_eq('a')}.</para><exercise><problem>"
     f"<para>{_LONG}</para></problem></exercise></example>", ["Find $a$."], {}),
    ("worked-example note", '<note class="worked-example os-interactive"><exercise><problem><para>Find '
     f"{_eq('a')}.</para></problem><solution><para>It is {_eq('b')}.</para></solution>"
     f"<commentary><para>So {_eq('c')}.</para></commentary></exercise></note>",
     ["Find $a$. It is $b$. So $c$."], {}),
    ("math-free data and caption in a worked exercise", "<example><exercise><problem><para>Compare.</para>"
     "<table><tgroup><tbody>" + "".join(f"<row><entry>day {i}</entry><entry>{'9' * 150}</entry></row>" for i in range(8))
     + "</tbody></tgroup></table><table><title>Costs</title></table>"
     "<figure><media/><caption>The plot.</caption></figure></problem>"
     f"<solution><para>It is {_eq('a')}.</para></solution></exercise></example>",
     ["Compare. Table: " + "; ".join(f"day {i} | {'9' * 150}" for i in range(8))
      + " Table: Costs The plot. It is $a$."], {}),
    ("teacher notes", f'<note class="os-teacher"><para>Ask for {_eq("a")}.</para><para>{_LONG}</para>'
     f'<exercise><problem><para>{_eq("b")}</para></problem></exercise></note>'
     f'<note class="Teacher-demonstration"><note><equation>{_eq("c")}</equation></note></note>', [],
     {"teacher note": 3}),
    ("teacher notes nested in kept blocks", f"<para>{_LONG}<note class=\"os\u2010teacher\"><para>Ask {_eq('a')}.</para>"
     f"</note></para><note><para>Use {_eq('b')}.</para><note class=\"os-teacher\"><para>Tell {_eq('c')}.</para></note>"
     f"</note><example><exercise><problem><para>Find it.</para><note class=\"os-teacher\"><para>Hint {_eq('d')}.</para>"
     f"<para>Praise them.</para></note></problem><solution><para>{_eq('e')}</para></solution></exercise></example>",
     [_LONG, "Use $b$.", "Find it. $e$"], {"teacher note": 3}),
    ("a note with only a teacher's equation", f"<note><para>{_LONG}</para><note class=\"os-teacher\">"
     f"<para>{_eq('a')}</para></note></note>", [], {"teacher note": 1}),
    ("student exercise", f"<exercise><problem><para>What is {_eq('a')}?</para>"
     f"<note><para>Use {_eq('b')}.</para></note></problem><solution><para>{_eq('c')}</para></solution></exercise>",
     [], {"exercise": 3}),
    ("student exercise in a note", f'<note class="try"><para>{_LONG}</para><exercise><problem><para>What is '
     f"{_eq('a')}?</para></problem></exercise></note>", [], {"exercise": 1}),
    ("skipped section", f'<section class="references"><para>See {_eq("a")}.</para></section>', [],
     {"section:references": 1}),
    ("media", f"<para>{_LONG}<media>{_eq('a')}</media></para>", [_LONG], {"para": 1}),
]


class TestEveryEquationIsKeptOrCounted(unittest.TestCase):
    """--equations=tex: an equation is in the text, or an '[equation]' marker,
    or counted as left out with its container; never silently gone."""

    def _doc(self, content: str, equations: str = "tex", extra_module: str = "") -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _openstax_repo(Path(tmp), "sample_openstax_module.cnxml")
            (repo / "modules" / "m1" / "index.cnxml").write_text(_CNXML_HEAD + content + _CNXML_TAIL)
            if extra_module:
                (repo / "modules" / "m2").mkdir()
                (repo / "modules" / "m2" / "index.cnxml").write_text(_CNXML_HEAD + extra_module + _CNXML_TAIL)
                col = repo / "collections" / "s.collection.xml"
                col.write_text(col.read_text().replace("<col:content>", '<col:content><col:module document="m2"/>', 1))
            book = extract_textbook.parse_books_xml(repo)[0]
            return extract_textbook.book_to_document_extraction(repo, book, equations=equations).to_dict()

    def _texts(self, doc: dict) -> list[str]:
        return [p["text"] for s in doc["sections"] for p in s["paragraphs"]]

    def test_each_container(self):
        for name, xml, expected, left_out in _CONTAINERS:
            with self.subTest(container=name):
                doc = self._doc(xml)
                _assert_canonical(doc)
                self.assertEqual(self._texts(doc), expected)
                total = xml.count("<m:math")
                self.assertEqual(
                    doc["source"]["metadata"]["equations"],
                    {"total": total, "tex": total - sum(left_out.values()), "marker": 0, "left_out": left_out})

    def test_the_default_mode_still_leaves_them_out(self):
        for name, xml, _, _ in _CONTAINERS:
            with self.subTest(container=name):
                doc = self._doc(xml, equations="off")
                self.assertNotIn("equations", doc["source"]["metadata"])
                for text in self._texts(doc):
                    self.assertTrue(text == _LONG or text.startswith("Table: Long"), text)

    def test_the_counts_add_up_and_a_marker_is_visible(self):
        # All containers in one module, with an equation render_math cannot do.
        bad = "<m:math><m:menclose><m:mi>z</m:mi></m:menclose></m:math>"
        content = "".join(f"<section>{xml}</section>" for _, xml, _, _ in _CONTAINERS)
        doc = self._doc(content + f"<section><equation>{bad}</equation></section>",
                        extra_module=f"<para>{_eq('z')}</para>")
        counts = doc["source"]["metadata"]["equations"]
        self.assertEqual(counts["total"], content.count("<m:math") + 2)
        self.assertEqual(counts["marker"], 1)
        self.assertEqual(counts["left_out"], {
            "exercise": 4, "section:references": 1, "para": 1, "module outside a chapter": 1,
            "teacher note": 7})
        self.assertEqual(counts["total"], counts["tex"] + counts["marker"] + sum(counts["left_out"].values()))
        body = " ".join(self._texts(doc))
        self.assertEqual(body.count("$"), 2 * counts["tex"], "each one once")
        self.assertEqual(body.count("[equation]"), counts["marker"])

    def test_deeply_nested_notes_are_counted_not_fatal(self):
        # The default never enters a note, so it reads such a file; tex mode must too.
        depth = 3000
        for opened, closed in (("<note>", "</note>"), ("<para><note>", "</note></para>")):
            with self.subTest(nesting=opened):
                xml = (f"<para>{_LONG}</para><note><para>Near {_eq('a')}.</para></note>" + opened * depth
                       + f"<para>Deep {_eq('b')}.</para>" + closed * depth)
                doc = self._doc(xml)
                self.assertEqual(self._texts(doc), [_LONG, "Near $a$."])
                (left_out,) = [doc["source"]["metadata"]["equations"]["left_out"]]
                self.assertEqual(sum(left_out.values()), 1)
                self.assertEqual(self._texts(self._doc(xml, equations="off")), [_LONG])

    def test_the_count_is_of_the_text_not_of_a_second_rendering(self):
        # At the recursion limit a second rendering can differ from the one in
        # the text; here the second call always does.
        calls = []

        def once(math_el):
            calls.append(math_el)
            return "$a$" if calls.count(math_el) == 1 else "[equation]"

        with mock.patch.object(extract_textbook, "render_math", once):
            doc = self._doc(f"<para>{_LONG} {_eq('a')}</para>")
        self.assertEqual(self._texts(doc), [f"{_LONG} $a$"])
        self.assertEqual(doc["source"]["metadata"]["equations"],
                         {"total": 1, "tex": 1, "marker": 0, "left_out": {}})

    def test_the_cli_reports_the_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _openstax_repo(Path(tmp) / "repo", "sample_openstax_equations_module.cnxml")
            argv = ["extract_textbook.py", str(repo), "--output", str(Path(tmp) / "out"), "--equations=tex"]
            out = io.StringIO()
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(out):
                extract_textbook.main()
        self.assertIn("Equations: 8 in the source, 7 as TeX, 1 as [equation], 0 left out\n", out.getvalue())


class TestRenderMath(unittest.TestCase):
    """The shapes the fixtures do not reach."""

    def _render(self, xml: str) -> str:
        return render_math(ET.fromstring(xml))

    def test_msubsup_and_mstyle(self):
        self.assertEqual(
            self._render("<math><mstyle><msubsup><mi>x</mi><mi>i</mi><mn>2</mn></msubsup></mstyle></math>"),
            "$x_{i}^{2}$",
        )

    def test_a_compound_script_base_is_braced(self):
        self.assertEqual(
            self._render("<math><msup><msub><mi>x</mi><mi>i</mi></msub><mn>2</mn></msup></math>"),
            "${x_{i}}^{2}$",
        )

    def test_alttext_wins_over_an_annotation(self):
        self.assertEqual(
            self._render(
                "<math alttext='a+b'><semantics><mi>z</mi>"
                "<annotation encoding='application/x-tex'>z</annotation></semantics></math>"
            ),
            "$a+b$",
        )

    def test_the_shapes_textbook_mathml_uses(self):
        x, y, two = "<mi>x</mi>", "<mi>y</mi>", "<mn>2</mn>"
        for xml, tex in (
            (f"<mover>{x}<mo>\u00af</mo></mover>", r"\bar{x}"),
            (f"<mover><mrow>{x}{y}</mrow><mo>\u00af</mo></mover>", r"\overline{xy}"),
            (f"<mover>{x}<mo>\u2192</mo></mover>", r"\vec{x}"),
            (f"<mover>{x}<mo>^</mo></mover>", r"\hat{x}"),
            (f"<mover>{x}{two}</mover>", r"\overset{2}{x}"),
            (f"<munder><mo>\u2211</mo>{x}</munder>{y}", "\u2211_{x}y"),
            (f"<munder>{x}{two}</munder>", r"\underset{2}{x}"),
            (f"<munder>{x}<mo>_</mo></munder>", r"\underline{x}"),
            (f"<munderover><mo>\u2211</mo>{x}{two}</munderover>", "\u2211_{x}^{2}"),
            (f"<munderover>{y}{x}{two}</munderover>", r"\overset{2}{\underset{x}{y}}"),
            (f"<mfenced>{x}{y}</mfenced>", "(x,y)"),
            (f'<mfenced open="{{" close="}}" separators="|;">{x}{y}{two}{x}</mfenced>', "{x|y;2;x}"),
            (f"<mmultiscripts>{x}{two}<none/><mprescripts/><none/>{y}</mmultiscripts>", "{}^{y}x_{2}"),
            (f"<mroot>{x}{two}</mroot>", r"\sqrt[2]{x}"),
            (f"<mtext>a</mtext><mspace/>{x}", "a x"),
            (f"<mn>$5.00</mn><mo>+</mo>{x}", r"\$5.00+x"),
            (f"<mtable><mtr><mtd>{x}<mo>=</mo>{y}</mtd></mtr></mtable>", r"\begin{matrix} x=y \end{matrix}"),
            (f"<munder><mo>\u2211 \u200b</mo>{x}</munder>", "\u2211_{x}"),
            (f"<mtable><mtr><mtd>{x}</mtd><mtd>{y}</mtd></mtr><mtr><mtd>{two}</mtd></mtr></mtable>",
             r"\begin{matrix} x & y \\ 2 \end{matrix}"),
        ):
            with self.subTest(xml=xml):
                self.assertEqual(self._render(f"<math>{xml}</math>"), f"${tex}$")

    def test_a_fraction_keeps_its_grouping(self):
        # (a)/(b) reads as a division, so it needs parentheses wherever the bar
        # grouped it more tightly than the text around it does.
        half = "<mfrac><mi>a</mi><mi>b</mi></mfrac>"
        x, two = "<mi>x</mi>", "<mn>2</mn>"
        for xml, tex in (
            (f"<mi>ln</mi>{half}", "ln((a)/(b))"),
            (f"<mrow><mi>arccos</mi><mo>\u2061</mo></mrow><mstyle>{half}</mstyle>", "arccos\u2061((a)/(b))"),
            (f"<msup><mi>sin</mi>{two}</msup><mspace/>{half}", "sin^{2} ((a)/(b))"),
            (f"<msub><mi>log</mi>{two}</msub><mo>-</mo>{half}", "log_{2}-((a)/(b))"),
            (f"<mn>3</mn><mtext>cos</mtext>{two}{x}{half}", "3cos2x((a)/(b))"),
            (f"{x}<mo>/</mo>{half}", "x/((a)/(b))"),
            (f"{half}<mo>!</mo>", "((a)/(b))!"),
            (f"<msup>{half}{two}</msup>", "((a)/(b))^{2}"),
            (f"<msup><mrow>{half}</mrow>{two}</msup>", "((a)/(b))^{2}"),
            (f"<mtable><mtr><mtd><mi>ln</mi>{half}</mtd></mtr></mtable>",
             r"\begin{matrix} ln((a)/(b)) \end{matrix}"),
            # Unchanged: the text already groups like the bar.
            (f"<mo>-</mo>{half}", "-(a)/(b)"),
            (f"<mi>ln</mi>{x}<mo>+</mo>{half}", "lnx+(a)/(b)"),
            (f"<mi>ln</mi><mo>(</mo>{x}<mo>)</mo>{half}", "ln(x)(a)/(b)"),
            (f"<mi>ln</mi><mfenced>{x}</mfenced>{half}", "ln(x)(a)/(b)"),
            (f"<mi>ln</mi><mo>(</mo>{half}<mo>)</mo>", "ln((a)/(b))"),
            (f"<mi>begin</mi>{half}", "begin(a)/(b)"),
            (f"{two}{half}{x}", "2(a)/(b)x"),
        ):
            with self.subTest(xml=xml):
                self.assertEqual(self._render(f"<math>{xml}</math>"), f"${tex}$")

    def test_a_fraction_without_a_bar_is_a_binomial(self):
        for thickness, tex in (("0", r"\binom{n}{x}"), ("0pt", r"\binom{n}{x}"), ("0.0em", r"\binom{n}{x}"),
                               ("1", "(n)/(x)"), ("0.5pt", "(n)/(x)"), ("thin", "(n)/(x)")):
            with self.subTest(linethickness=thickness):
                self.assertEqual(self._render(
                    f'<math><mfrac linethickness="{thickness}"><mi>n</mi><mi>x</mi></mfrac></math>'), f"${tex}$")

    def test_unlinearisable_trees_fall_back_to_the_placeholder(self):
        for xml in (
            "<math><msup><mi>x</mi></msup></math>",  # wrong arity
            "<math><mi>x</mi><menclose><mi>x</mi></menclose></math>",  # unknown element
            "<math><mtable><mi>x</mi></mtable></math>",  # not rows
            "<math><mtable><mtr><mtd/></mtr></mtable></math>",  # an empty table
            "<math></math>",  # nothing to render
        ):
            with self.subTest(xml=xml):
                self.assertEqual(self._render(xml), "[equation]")

    def test_a_too_deep_tree_degrades_to_the_placeholder(self):
        depth = 3000  # well past the default recursion limit of 1000
        html = (
            "<html><body><h1>T</h1><section><h2>Deep</h2><p>This paragraph carries well over "
            "fifty characters of prose before the equation "
            + "<math>" + "<mrow>" * depth + "<mi>x</mi>" + "</mrow>" * depth + "</math>"
            + " and after it.</p></section></body></html>"
        )
        doc = extract_html.html_to_document_extraction(html, ARXIV_URL, equations="tex").to_dict()
        self.assertIn("the equation [equation] and after it.", _paragraph_text(doc))


if __name__ == "__main__":
    unittest.main()
