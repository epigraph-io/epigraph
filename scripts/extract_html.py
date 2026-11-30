#!/usr/bin/env python3
"""Structured-source-first parser for scientific-paper HTML (arXiv/ar5iv/PMC).

Harvested from EpigraphV2/scripts/extract_html.py (HTMLTextExtractor,
html_to_structure, extract_arxiv_id, fetch_html). Ported LLM-free: this layer
recovers SOURCE STRUCTURE (title/authors/abstract/sections), then maps it onto
the live hierarchical DocumentExtraction (crates/epigraph-ingest/src/document/schema.rs)
so the output can be handed to the extract-claims LLM stage and then
`mcp__epigraph__ingest_document`.

SCOPE — structure recovery only:
  * Emits levels 0-2 (thesis from abstract, one Section per heading, one
    Paragraph per section). atoms/generality are LEFT EMPTY; the extract-claims
    skill's Stage-3 decomposition fills them.
  * HTML collapses each section's prose into a single text blob (no reliable
    paragraph boundaries in arbitrary HTML), so each Section maps to exactly
    ONE Paragraph. (CNXML, by contrast, preserves real <para> boundaries.)
  * <math>/MathML: by default (--equations=off) it is SKIPPED (SKIP_TAGS)
    and equations are not extracted, so the default output is byte-identical
    to the parser's historical output. --equations=tex keeps each equation
    inline as $<tex>$ (alttext, a TeX annotation, or linearised presentation
    MathML; '[equation]' when it cannot be linearised; see lib/mathml.py) and
    records equation_mode: tex in the metadata. The structural checks (the
    50-character section minimum, empty headings, abstract and author
    detection) are evaluated on the off-mode text, so both modes yield the
    same sections; only the text inside them differs.

Usage:
    python3 scripts/extract_html.py https://arxiv.org/html/2603.04139v1 \
        --output extractions/
    python3 scripts/extract_html.py path/to/page.html --from-file \
        --uri https://arxiv.org/html/2603.04139v1 --output extractions/
    python3 scripts/extract_html.py https://arxiv.org/html/2603.04139v1 \
        --equations=tex --output extractions/

--output (the directory the JSON is written to) is required; there is no
default location.

The --from-file mode parses a local HTML file (no network) — used by tests and
for offline/airgapped operation.
"""

import argparse
import hashlib
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

# Import the shared mapping module (scripts/ is the package root at runtime).
sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib.document_extraction import (  # noqa: E402
    Author,
    DocumentExtractionOut,
    ParagraphOut,
    SectionOut,
)
from lib.mathml import EQUATION_MODES, EQUATIONS_HELP, check_equation_mode, render_math  # noqa: E402


class _ParsedSection:
    __slots__ = ("title", "text", "level", "gate_title")

    def __init__(self, title: str, level: int = 2, gate_title: str | None = None):
        self.title = title
        self.text = ""
        self.level = level
        # The title as equations="off" renders it (math dropped). The abstract
        # checks key on it, so both modes pick the same sections.
        self.gate_title = title if gate_title is None else gate_title


def _joined(buf: list[tuple[str, bool]], with_math: bool = True) -> str:
    """Whitespace-normalised text of a buffer of (text, is_math) pieces.

    with_math=False gives the text equations="off" would have produced (it
    never captures math), which is what every structural gate is evaluated on.
    """
    return re.sub(r"\s+", " ", " ".join(t for t, is_math in buf if with_math or not is_math)).strip()


def _has_off_text(buf: list[tuple[str, bool]]) -> bool:
    return any(not is_math for _, is_math in buf)


class HTMLTextExtractor(HTMLParser):
    """Minimal HTML-to-text parser preserving section structure.

    Port of V2 HTMLTextExtractor: h1=title, h2-h4=section boundaries; abstract
    + author blocks detected by class/id substring. <math> stays in SKIP_TAGS,
    so with equations="off" (the default) equations are dropped exactly as in
    V2. With equations="tex" a <math> outside any skipped region is rebuilt as
    an element tree and its render_math text is added where the element stood;
    a <math> inside a skipped region (nav, footer, ...) is still skipped.

    Each text buffer holds (text, is_math) pieces. The structural gates (the
    50-character section minimum, the empty-heading, abstract and author
    checks) are evaluated on the pieces that are not math, i.e. on exactly the
    text equations="off" sees, so both modes yield the same sections; only
    the text inside them differs. The author blob is always the off-mode text.
    """

    SKIP_TAGS = {"script", "style", "nav", "footer", "header", "noscript", "svg", "math"}
    HEADING_TAGS = {"h1", "h2", "h3", "h4"}

    def __init__(self, equations: str = "off"):
        super().__init__()
        self._equations = check_equation_mode(equations)
        # Open elements of the <math> being captured (equations="tex"); [0] is
        # the <math> itself. Empty when not inside a captured equation.
        self._math_stack: list[ET.Element] = []
        self.title = ""
        self.authors = ""
        self.abstract = ""
        self.sections: list[_ParsedSection] = []
        self._current_section: _ParsedSection | None = None
        self._skip_depth = 0
        self._in_abstract = False
        self._abstract_buf: list[tuple[str, bool]] = []
        self._text_buf: list[tuple[str, bool]] = []
        self._heading_buf: list[tuple[str, bool]] = []
        self._in_heading = False
        self._heading_level = 0
        self._title_found = False
        self._in_authors = False
        self._authors_buf: list[tuple[str, bool]] = []

    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)
        if self._math_stack:
            el = ET.SubElement(self._math_stack[-1], tag, {k: v or "" for k, v in attrs})
            self._math_stack.append(el)
            return
        if tag == "math" and self._equations == "tex" and self._skip_depth == 0:
            self._math_stack.append(ET.Element(tag, {k: v or "" for k, v in attrs}))
            return
        if tag in self.SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        cls = attrs_dict.get("class", "") or ""
        tid = attrs_dict.get("id", "") or ""
        if "abstract" in cls.lower() or "abstract" in tid.lower():
            self._in_abstract = True
        if "author" in cls.lower() and tag in ("div", "span", "p", "section"):
            self._in_authors = True
        if tag in self.HEADING_TAGS:
            self._in_heading = True
            self._heading_level = int(tag[1])
            self._heading_buf = []
        if tag == "h1" and not self._title_found:
            self._in_heading = True
            self._heading_level = 1
            self._heading_buf = []

    def handle_endtag(self, tag):
        if self._math_stack:
            self._close_math_element(tag)
            return
        if tag in self.SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._skip_depth > 0:
            return
        if tag in self.HEADING_TAGS or (tag == "h1" and not self._title_found):
            self._in_heading = False
            heading_text = _joined(self._heading_buf)
            heading_gate = _joined(self._heading_buf, with_math=False)
            if self._heading_level == 1 and not self._title_found:
                self.title = heading_text
                self._title_found = True
            elif heading_gate and self._heading_level >= 2:
                self._flush_section()
                self._current_section = _ParsedSection(
                    title=heading_text, level=self._heading_level, gate_title=heading_gate
                )
            self._heading_buf = []
        if tag in ("div", "section", "blockquote") and self._in_abstract and _has_off_text(self._abstract_buf):
            self.abstract = _joined(self._abstract_buf)
            self._in_abstract = False
        if tag in ("div", "section") and self._in_authors:
            self._in_authors = False
            # The author blob is a name list split on commas, not prose: it is
            # always the off-mode text, so a TeX comma cannot add an author.
            authors_text = _joined(self._authors_buf, with_math=False)
            if authors_text and not self.authors:
                self.authors = authors_text

    def _close_math_element(self, tag):
        # Pop to the nearest open element of this name, which also closes any
        # unclosed children (HTML need not be well formed). A stray end tag
        # matches nothing and is ignored.
        for i in range(len(self._math_stack) - 1, -1, -1):
            if self._math_stack[i].tag == tag:
                break
        else:
            return
        root = self._math_stack[0]
        del self._math_stack[i:]
        if not self._math_stack:
            self._add_text(render_math(root), is_math=True)

    def _math_data(self, data):
        cur = self._math_stack[-1]
        if len(cur):
            cur[-1].tail = (cur[-1].tail or "") + data
        else:
            cur.text = (cur.text or "") + data

    def handle_data(self, data):
        if self._math_stack:
            self._math_data(data)
            return
        if self._skip_depth > 0:
            return
        self._add_text(data)

    def _add_text(self, data, is_math: bool = False):
        text = data.strip()
        if not text:
            return
        piece = (text, is_math)
        if self._in_heading:
            self._heading_buf.append(piece)
            return
        if self._in_abstract:
            self._abstract_buf.append(piece)
        if self._in_authors:
            self._authors_buf.append(piece)
        if self._current_section is not None:
            self._text_buf.append(piece)

    def _flush_section(self):
        if self._current_section and _has_off_text(self._text_buf):
            self._current_section.text = _joined(self._text_buf)
            # skip tiny sections (V2 rule), measured on the off-mode text
            if len(_joined(self._text_buf, with_math=False)) > 50:
                self.sections.append(self._current_section)
        self._text_buf = []

    def finalize(self):
        self._flush_section()
        if not self.abstract and self.sections:
            for s in self.sections:
                if "abstract" in s.gate_title.lower():
                    self.abstract = s.text[:2000]
                    break


def extract_arxiv_id(url: str) -> str:
    """Extract an arXiv ID from a URL (verbatim V2 regex)."""
    m = re.search(r"(\d{4}\.\d{4,5})(v\d+)?", url or "")
    return m.group(1) if m else ""


def fetch_html(url: str) -> str:
    """Download HTML content from a URL (verbatim V2 fetch)."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "EpiGraph/1.0 (epistemic-research; +https://github.com/epigraph-io)",
            "Accept": "text/html",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 (trusted source URLs)
        charset = resp.headers.get_content_charset() or "utf-8"
        return resp.read().decode(charset, errors="replace")


def _split_authors(joined: str) -> list[Author]:
    """HTML yields one joined author blob; best-effort comma/semicolon split."""
    if not joined:
        return []
    parts = re.split(r"\s*(?:,|;| and )\s*", joined)
    names = [p.strip() for p in parts if p.strip() and len(p.strip()) > 1]
    return [Author(name=n, roles=["author"]) for n in names] or [Author(name=joined, roles=["author"])]


def html_to_document_extraction(html: str, url: str = "", equations: str = "off") -> DocumentExtractionOut:
    """Parse HTML and map to the live DocumentExtraction shape.

    arXiv: source_type=Paper, uri=url, doi=10.48550/arXiv.<id>; abstract becomes
    the (top-down) thesis; each recovered section -> one Section with one
    Paragraph (HTML has no reliable intra-section paragraph boundaries).
    equations="tex" keeps <math> as $<tex>$ and adds equation_mode: tex to the
    metadata; the default "off" output is unchanged.
    """
    parser = HTMLTextExtractor(equations=equations)
    parser.feed(html)
    parser.finalize()

    doi = None
    arxiv_id = extract_arxiv_id(url) if "arxiv.org" in (url or "") else ""
    if arxiv_id:
        doi = f"10.48550/arXiv.{arxiv_id}"
    if not doi:
        m = re.search(r"10\.\d{4,}/[^\s<>\"]+", html)
        if m:
            doi = m.group(0).rstrip(".,;)")

    sections_out: list[SectionOut] = []
    for s in parser.sections:
        if "abstract" in s.gate_title.lower():
            continue  # abstract becomes the thesis, not a body section
        sections_out.append(
            SectionOut(
                title=s.title,
                # Tier 2 (§2 of the verbatim-spine spec): emit the FULL recovered
                # section text as `text`. No paraphrase/first-sentence compound and
                # no section summary — Task 7's path-seeded claim ids (the section
                # path is folded into the UUID seed) already make L1 sections and
                # their L2 paragraphs hash-distinct, so the old summary collision
                # trick (backlog b5518801) is no longer needed.
                paragraphs=[
                    ParagraphOut(
                        text=s.text,
                        confidence=0.8,
                        methodology="structured_html_parse",
                    )
                ],
            )
        )

    metadata = {
        "extractor": "extract_html.py",
        "extraction_stage": "structure_recovery_only",
        "arxiv_id": arxiv_id or None,
    }
    if equations == "tex":
        metadata["equation_mode"] = "tex"

    return DocumentExtractionOut(
        title=parser.title or (f"arXiv:{arxiv_id}" if arxiv_id else "Untitled"),
        source_type="Paper",
        doi=doi,
        uri=url or None,
        authors=_split_authors(parser.authors),
        thesis=(parser.abstract or None),
        thesis_derivation="TopDown",
        sections=sections_out,
        metadata=metadata,
    )


def _basename_for(url: str, title: str) -> str:
    arxiv_id = extract_arxiv_id(url)
    base = arxiv_id if arxiv_id else hashlib.md5(url.encode()).hexdigest()[:12]  # noqa: S324
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", (title or "")[:50]).strip("_")
    return f"{base}_{slug}" if slug else base


def main():
    ap = argparse.ArgumentParser(description="Parse paper HTML into DocumentExtraction JSON")
    ap.add_argument("input", help="URL, or local .html path with --from-file")
    ap.add_argument("--from-file", action="store_true", help="Treat input as a local HTML file (no network)")
    ap.add_argument("--uri", default="", help="Source URI to record when reading --from-file")
    ap.add_argument(
        "--output", "-o", required=True,
        help="Directory to write <name>_extraction.json to (required; no default)",
    )
    ap.add_argument("--equations", choices=EQUATION_MODES, default="off", help=EQUATIONS_HELP)
    args = ap.parse_args()

    if args.from_file:
        html = Path(args.input).read_text(encoding="utf-8", errors="replace")
        url = args.uri or args.input
    else:
        url = args.input.strip()
        html = fetch_html(url)

    doc = html_to_document_extraction(html, url, equations=args.equations).to_dict()
    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{_basename_for(url, doc['source']['title'])}_extraction.json"
    out_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False))
    print(f"Title:    {doc['source']['title'][:70]}")
    print(f"Sections: {len(doc['sections'])}")
    print(f"DOI:      {doc['source'].get('doi') or '(none)'}")
    print(f"Wrote:    {out_path}")


if __name__ == "__main__":
    main()
