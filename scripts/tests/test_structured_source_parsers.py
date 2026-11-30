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
        self.assertIn("such as [equation] has no linear form", method, "unknown <mtable>")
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
        self.assertIn("such as [equation] when", p4, "unknown <mtable> -> placeholder")
        self.assertIn("the sum $F_{net}$ of all", p5, "list items get the mode")
        self.assertEqual(table, "Table: Charge of the electron $q_{e}$ — electron | $-1.6$")
        self.assertTrue(definition.endswith("with magnitude $(kqQ)/(r^{2})$"), "glossary")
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

    def test_unlinearisable_trees_fall_back_to_the_placeholder(self):
        for xml in (
            "<math><msup><mi>x</mi></msup></math>",  # wrong arity
            "<math><mi>x</mi><mover><mi>x</mi><mo>^</mo></mover></math>",  # unknown element
            "<math></math>",  # nothing to render
        ):
            with self.subTest(xml=xml):
                self.assertEqual(self._render(xml), "[equation]")


if __name__ == "__main__":
    unittest.main()
