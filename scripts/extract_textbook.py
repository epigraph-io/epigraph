#!/usr/bin/env python3
"""Structured-source-first parser for OpenStax textbooks (CNXML source).

Harvested from EpigraphV2/scripts/extract_textbook.py — STRUCTURAL SYMBOLS ONLY:
parse_books_xml, parse_collection_xml, _parse_content_level, _parse_chapter,
parse_module, _extract_content_blocks, _extract_text, _extract_terms,
_parse_table_rows. The V2 LLM stage (llm_complete / filter_chapter_claims /
extract_relationships, including the litellm `anthropic` provider branch) is
DELIBERATELY NOT PORTED: it is superseded by the extract-claims skill
(hierarchical verbatim-text->atoms decomposition), and the litellm/Anthropic-SDK path
violates the prepaid-OAuth claude-CLI invariant (feedback_claude_cli_oauth).
Structure recovery needs no LLM.

This layer recovers source structure (book/chapter/module/paragraph) and maps it
onto the live hierarchical DocumentExtraction (crates/epigraph-ingest/src/document/schema.rs):
  * source_type=Textbook, doi=openstax:<slug>, authors=[OpenStax publisher].
  * thesis = book title sentence (TopDown).
  * Each module -> one Section (title = 'Ch N: <chapter> > <module>').
  * Each real <para> >=50 chars and each glossary <definition> -> one Paragraph
    (CNXML preserves real paragraph boundaries, unlike arbitrary HTML).
  * atoms/generality LEFT EMPTY — the extract-claims LLM Stage-3 fills them.
  * <math>/MathML: by default (--equations=off) each one is replaced by the
    literal token '[equation]' (V2 _extract_text behaviour), so the default
    output is byte-identical to the parser's historical output.
    --equations=tex keeps each equation inline as $<tex>$ (alttext, a TeX
    annotation, or linearised presentation MathML; '[equation]' when it cannot
    be linearised; see lib/mathml.py) and records equation_mode: tex in the
    metadata. The paragraph gates (the 50- and 80-character minimums and the
    transitional filter) apply only to a paragraph without an equation, so
    every paragraph the default keeps is kept, in the same order.
  * --equations=tex also emits the blocks the default leaves out, when they
    hold an equation: a <para> under the length gates or read as transitional,
    a stand-alone <equation> (joined to the <para> it follows), a <list>, a
    <figure> caption, a table without a <caption> and every row of a table, and
    the content of a <note>, an <example> or a worked example. An exercise
    the book works out becomes one paragraph, so that its answer stays with its
    question, however short either is. The default
    output has none of these, and one without an equation stays out in both.
  * Student exercises (an <exercise> outside an <example> or a worked-example
    note) are left out in both modes: they are questions and answer choices,
    not statements of the book, and every paragraph here becomes a claim with
    methodology textbook_assertion. So are the notes to the teacher (a <note>
    whose class contains "teacher"), wherever they stand, the section classes in
    SKIPPED_SECTION_CLASSES, titles, the module abstract, and modules outside a
    chapter.
  * No equation is lost silently: metadata.equations (tex mode) counts every
    <math> of the book as rendered, as an '[equation]' marker, or as left out,
    by the container it was left out with. With --max-modules, chapter modules
    past the cap are not read and not counted.
  * Re-ingest: a paragraph's claim id includes its position in the document, so
    a paragraph added by a mode or a parser version gives every later one a new
    id, even where its text is the same. The default mode is unaffected.

Usage:
    git clone --depth 1 https://github.com/openstax/osbooks-college-physics.git /tmp/phys
    python3 scripts/extract_textbook.py /tmp/phys --output extractions/
    python3 scripts/extract_textbook.py /tmp/phys --book college-physics --max-modules 5 --output extractions/
    python3 scripts/extract_textbook.py /tmp/phys --equations=tex --output extractions/

--output (the directory the JSON is written to) is required; there is no
default location.
"""

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib.document_extraction import (  # noqa: E402
    Author,
    DocumentExtractionOut,
    ParagraphOut,
    SectionOut,
)
from lib.mathml import (  # noqa: E402
    EQUATION_MODES,
    EQUATION_PLACEHOLDER,
    EQUATIONS_HELP,
    check_equation_mode,
    render_math,
)

NS = {
    "col": "http://cnx.rice.edu/collxml",
    "md": "http://cnx.rice.edu/mdml",
    "cnxml": "http://cnx.rice.edu/cnxml",
    "m": "http://www.w3.org/1998/Math/MathML",
    "container": "https://openstax.org/namespaces/book-container",
}


SKIPPED_SECTION_CLASSES = ("knowledge-check", "references", "learning-objectives")
# How many notes, examples, problems, ... may stand inside each other before the
# tex walk leaves the rest out (and counts it). Real books nest a handful.
MAX_BLOCK_DEPTH = 60


@dataclass
class Module:
    module_id: str
    title: str
    uuid: str
    content_blocks: list[dict] = field(default_factory=list)
    is_introduction: bool = False
    # equations="tex" only: (container it was left out with, <math>) for every
    # <math> of the module, whether a block carries it or not.
    equations: list[tuple] = field(default_factory=list)


@dataclass
class Chapter:
    title: str
    chapter_number: int
    module_ids: list[str] = field(default_factory=list)


@dataclass
class Part:
    title: str
    chapters: list[Chapter] = field(default_factory=list)


@dataclass
class BookStructure:
    title: str
    slug: str
    license: str
    parts: list[Part] = field(default_factory=list)

    def all_chapters(self) -> list[Chapter]:
        return [ch for part in self.parts for ch in part.chapters]


def _local_tag(el) -> str:
    tag = el.tag
    return tag.split("}")[-1] if "}" in tag else tag


def _text_of(el):
    return el.text.strip() if el is not None and el.text else None


# ── Collection (book) parser — verbatim V2 structural logic ──────────────────

def parse_books_xml(repo_path: Path) -> list[dict]:
    tree = ET.parse(repo_path / "META-INF" / "books.xml")
    root = tree.getroot()
    return [
        {"slug": b.get("slug", ""), "style": b.get("style", ""), "href": b.get("href", "")}
        for b in root.findall("container:book", NS)
    ]


def parse_collection_xml(collection_path: Path) -> BookStructure:
    tree = ET.parse(collection_path)
    root = tree.getroot()
    title = _text_of(root.find("col:metadata/md:title", NS)) or ""
    slug = _text_of(root.find("col:metadata/md:slug", NS)) or ""
    license_el = root.find("col:metadata/md:license", NS)
    license_text = license_el.get("url", "") if license_el is not None else ""
    content_el = root.find("col:content", NS)
    parts = _parse_content_level(content_el, chapter_counter=[0])
    return BookStructure(title=title, slug=slug, license=license_text, parts=parts)


def _parse_content_level(content_el, chapter_counter: list[int]) -> list[Part]:
    if content_el is None:
        return []
    parts: list[Part] = []
    for child in content_el:
        tag = _local_tag(child)
        if tag != "subcollection":
            continue
        sub_title = _text_of(child.find("md:title", NS)) or "Untitled"
        sub_content = child.find("col:content", NS)
        has_nested = sub_content is not None and any(
            _local_tag(c) == "subcollection" for c in sub_content
        )
        if has_nested:
            part = Part(title=sub_title)
            for inner in sub_content:
                if _local_tag(inner) == "subcollection":
                    chapter_counter[0] += 1
                    part.chapters.append(_parse_chapter(inner, chapter_counter[0]))
            parts.append(part)
        else:
            chapter_counter[0] += 1
            ch = _parse_chapter(child, chapter_counter[0])
            if not parts or parts[-1].chapters:
                parts.append(Part(title=""))
            parts[-1].chapters.append(ch)
    return parts


def _parse_chapter(subcoll_el, chapter_num: int) -> Chapter:
    title = _text_of(subcoll_el.find("md:title", NS)) or "Untitled"
    content_el = subcoll_el.find("col:content", NS)
    module_ids = []
    if content_el is not None:
        for mod_el in content_el.findall("col:module", NS):
            doc_id = mod_el.get("document", "")
            if doc_id:
                module_ids.append(doc_id)
    return Chapter(title=title, chapter_number=chapter_num, module_ids=module_ids)


# ── Module (CNXML) parser — verbatim V2 structural logic ─────────────────────

def parse_module(module_path: Path, equations: str = "off") -> Module:
    check_equation_mode(equations)
    tree = ET.parse(module_path)
    root = tree.getroot()
    doc_class = root.get("class", "")
    title = _text_of(root.find("cnxml:title", NS)) or ""
    md_id = _text_of(root.find("cnxml:metadata/md:content-id", NS)) or module_path.parent.name
    uuid = _text_of(root.find("cnxml:metadata/md:uuid", NS)) or ""
    module = Module(module_id=md_id, title=title, uuid=uuid,
                    is_introduction=(doc_class == "introduction"))
    content_el = root.find("cnxml:content", NS)
    if content_el is not None:
        if equations == "tex":
            _extract_tex_blocks(list(content_el), module)
        else:
            _extract_content_blocks(content_el, module)
    glossary_el = root.find("cnxml:glossary", NS)
    if glossary_el is not None:
        for defn in glossary_el.findall("cnxml:definition", NS):
            term_el = defn.find("cnxml:term", NS)
            meaning_el = defn.find("cnxml:meaning", NS)
            if term_el is not None and meaning_el is not None:
                math: list = []
                module.content_blocks.append({
                    "type": "definition",
                    "term": _extract_text(term_el, equations, math),
                    "meaning": _extract_text(meaning_el, equations, math),
                    "math": math,
                })
    if equations == "tex":
        module.equations = _math_by_container(root)
    return module


def _extract_content_blocks(element, module: Module, section_title: str = ""):
    """The default (equations="off") walk; _extract_tex_blocks is its tex twin."""
    for child in element:
        tag = _local_tag(child)
        if tag == "section":
            sec_class = child.get("class", "")
            if sec_class in SKIPPED_SECTION_CLASSES:
                continue
            sec_title_el = child.find("cnxml:title", NS)
            sec_title = _extract_text(sec_title_el) if sec_title_el is not None else ""
            _extract_content_blocks(child, module, section_title=sec_title or section_title)
        elif tag == "para":
            text = _extract_text(child).strip()
            if len(text) >= 50:
                module.content_blocks.append({
                    "type": "paragraph",
                    "id": child.get("id", ""),
                    "text": text,
                    "section": section_title,
                })
        elif tag == "table":
            caption_el = child.find("cnxml:caption", NS)
            caption = _extract_text(caption_el) if caption_el is not None else ""
            rows = _parse_table_rows(child)
            if caption or rows:
                row_text = "; ".join(" | ".join(c) for c in rows[:6])
                module.content_blocks.append({
                    "type": "table", "caption": caption, "text": row_text[:1000],
                    "section": section_title,
                })


def _is_math(el) -> bool:
    return _local_tag(el) == "math"


def _is_worked_example(el) -> bool:
    """An <exercise> under one of these is solved by the book: it is content."""
    tag = _local_tag(el)
    return tag == "example" or (tag == "note" and "worked-example" in el.get("class", ""))


def _is_teacher_note(el) -> bool:
    """A note to the teacher (os-teacher, teacher-demonstration, ...): advice on
    the lesson, not a statement of the book."""
    return _local_tag(el) == "note" and "teacher" in el.get("class", "").lower()


def _holds_math(el, worked: bool) -> bool:
    """Whether el holds a <math> outside student exercises and teacher notes.
    Iterative, like _dropped_notes: a file can nest notes without limit."""
    stack = [(el, worked)]
    while stack:
        cur, worked = stack.pop()
        if _is_math(cur):
            return True
        if _is_teacher_note(cur) or (_local_tag(cur) == "exercise" and not worked):
            continue
        worked = worked or _is_worked_example(cur)
        stack.extend((c, worked) for c in cur)
    return False


def _dropped_notes(el) -> list:
    """The outermost <note>s inside el, which _extract_text leaves out."""
    out = []
    stack = list(reversed(el))
    while stack:
        cur = stack.pop()
        if _local_tag(cur) == "note":
            out.append(cur)
        elif not _is_math(cur):
            stack.extend(reversed(cur))
    return out


def _extract_tex_blocks(children: list, module: Module, section_title: str = "",
                        worked: bool = False, gated: bool = True, depth: int = 0):
    """The equations="tex" walk: every block _extract_content_blocks keeps, plus
    the ones that hold an equation (the module docstring lists them). Each block
    carries the (<math>, rendered text) pairs of its text in "math", in order.
    gated=False (inside a worked exercise) also keeps the short and the
    math-free text."""
    if depth > MAX_BLOCK_DEPTH:
        return
    i = 0
    while i < len(children):
        child = children[i]
        i += 1
        tag = _local_tag(child)
        math: list = []
        if _is_teacher_note(child):
            continue
        if tag == "section":
            if child.get("class", "") in SKIPPED_SECTION_CLASSES:
                continue
            title_el = child.find("cnxml:title", NS)
            title = _extract_text(title_el, "tex") if title_el is not None else ""
            _extract_tex_blocks(list(child), module, title or section_title, worked, gated, depth)
            continue
        if tag in ("para", "equation", "list"):
            parts = [_extract_text(child, "tex", math) if tag != "list" else _list_text(child, "tex", math)]
            # A display equation belongs to the paragraph it follows: alone it
            # says nothing about what its symbols mean.
            while tag != "list" and i < len(children) and _local_tag(children[i]) == "equation":
                parts.append(_extract_text(children[i], "tex", math))
                i += 1
            text = " ".join(p.strip() for p in parts if p.strip())
            if math or (text and not gated) or (tag == "para" and len(text) >= 50):
                module.content_blocks.append({
                    "type": "paragraph", "id": child.get("id", ""), "text": text,
                    "section": section_title, "math": math,
                })
        elif tag == "figure":
            for el in child.iter():
                if _local_tag(el) == "caption" and (_holds_math(el, worked) or not gated):
                    math = []
                    text = _extract_text(el, "tex", math).strip()
                    if not text:
                        continue
                    module.content_blocks.append({
                        "type": "paragraph", "id": child.get("id", ""), "text": text,
                        "section": section_title, "math": math,
                    })
        elif tag == "table":
            _append_tex_table(child, module, section_title, gated)
        elif tag == "exercise" and not worked:
            continue
        elif tag == "exercise" and _holds_math(child, worked):
            parts_of = Module(module_id="", title="", uuid="")
            _extract_tex_blocks(list(child), parts_of, section_title, worked, gated=False, depth=depth + 1)
            module.content_blocks.append({
                "type": "paragraph", "id": child.get("id", ""),
                "text": " ".join(_block_text(b) for b in parts_of.content_blocks),
                "section": section_title,
                "math": [m for b in parts_of.content_blocks for m in b["math"]],
            })
            continue
        elif _holds_math(child, worked) or not gated:
            # note, example, problem, solution, commentary, ...
            _extract_tex_blocks(list(child), module, section_title,
                                worked or _is_worked_example(child), gated, depth + 1)
            continue
        for note in _dropped_notes(child):
            _extract_tex_blocks([note], module, section_title, worked, gated, depth + 1)


def _block_text(block: dict) -> str:
    if block["type"] != "table":
        return block["text"]
    # Fold caption + row text so `text` is non-empty even when no rows parsed
    # (Rust `Paragraph.text` is required + the guard rejects empty).
    return "Table: " + " — ".join(t for t in (block["caption"], block["text"]) if t)


def _append_tex_table(table_el, module: Module, section_title: str, gated: bool):
    math: list = []
    caption_el = table_el.find("cnxml:caption", NS)
    caption = _extract_text(caption_el, "tex", math) if caption_el is not None else ""
    title_el = table_el.find("cnxml:title", NS)
    title = _extract_text(title_el, "tex", math).strip() if title_el is not None else ""
    rows = _parse_table_rows(table_el, "tex", math, parts=("thead", "tbody", "tfoot"))
    if math or (not gated and (rows or caption or title)):
        # Every row, and no cut: a cut row loses its equations, and a cut
        # inside $...$ leaves half of one. The data of a worked exercise stays
        # whole too.
        module.content_blocks.append({
            "type": "table", "caption": caption or title,
            "text": "; ".join(" | ".join(c) for c in rows),
            "section": section_title, "math": math,
        })
    elif caption:
        rows = _parse_table_rows(table_el)
        module.content_blocks.append({
            "type": "table", "caption": caption,
            "text": "; ".join(" | ".join(c) for c in rows[:6])[:1000],
            "section": section_title, "math": [],
        })


def _math_by_container(root) -> list[tuple]:
    """(container, <math>) for every <math> under root. The container names what
    leaves the equation out when no block carries it."""
    out = []
    stack = [(root, "", False)]
    while stack:
        el, container, worked = stack.pop()
        tag = _local_tag(el)
        if tag == "math":
            out.append((container or "other", el))
            continue
        fixed = container.startswith(("section:", "exercise", "metadata", "teacher note"))
        if not fixed:
            if tag == "section" and el.get("class", "") in SKIPPED_SECTION_CLASSES:
                container = f"section:{el.get('class')}"
            elif tag == "exercise" and not worked:
                container = "exercise"
            elif _is_teacher_note(el):
                container = "teacher note"
            elif tag in ("metadata", "glossary", "note", "example", "list", "table", "figure",
                         "equation", "para", "title"):
                container = tag
        worked = worked or _is_worked_example(el)
        stack.extend((c, container, worked) for c in reversed(el))
    return out


def _list_text(list_el, equations: str = "off", math: list | None = None) -> str:
    items = [_extract_text(i, equations, math).strip() for i in list_el.findall("cnxml:item", NS)]
    return "; ".join(items)


def _extract_text(el, equations: str = "off", math: list | None = None) -> str:
    """Recursively extract text. <math> becomes the literal token '[equation]'
    (equations="off", the default) or its render_math text (equations="tex").
    Each <math> met is appended to `math`, when a list is given, as (element,
    the text written for it)."""
    if el is None:
        return ""
    parts = []
    if el.text:
        parts.append(el.text)
    for child in el:
        ct = _local_tag(child)
        if ct in ("term", "emphasis", "link", "span", "sup", "sub"):
            parts.append(_extract_text(child, equations, math))
        elif ct == "list":
            parts.append(_list_text(child, equations, math))
        elif ct in ("cite", "note", "media", "iframe"):
            pass
        elif _is_math(child):
            rendered = render_math(child) if equations == "tex" else EQUATION_PLACEHOLDER
            if math is not None:
                math.append((child, rendered))
            parts.append(rendered)
        else:
            parts.append(_extract_text(child, equations, math))
        if child.tail:
            parts.append(child.tail)
    return "".join(parts)


def _parse_table_rows(table_el, equations: str = "off", math: list | None = None,
                      parts: tuple = ("thead", "tbody")) -> list[list[str]]:
    rows = []
    for tgroup in table_el.findall("cnxml:tgroup", NS):
        for sect in parts:
            section = tgroup.find(f"cnxml:{sect}", NS)
            if section is None:
                continue
            for row_el in section.findall("cnxml:row", NS):
                cells = [_extract_text(e, equations, math).strip() for e in row_el.findall("cnxml:entry", NS)]
                if cells:
                    rows.append(cells)
    return rows


# ── Mapping to the live DocumentExtraction ───────────────────────────────────

_TRANSITIONAL = [
    re.compile(r"^in this (section|chapter|module), (we|you) will", re.I),
    re.compile(r"^by the end of this section", re.I),
    re.compile(r"^(refer to |see |consider |imagine )", re.I),
]


def _is_transitional(text: str) -> bool:
    if text.count(".") + text.count("?") + text.count("!") <= 2:
        return any(p.search(text) for p in _TRANSITIONAL)
    return False


def _emitted_blocks(module: Module) -> list[dict]:
    """The blocks that become a paragraph. One that carries an equation always
    does; "math" is only ever non-empty with equations="tex" (and in a
    definition, which has no gate)."""
    out = []
    for block in module.content_blocks:
        if not block.get("math"):
            if block["type"] == "paragraph" and (
                len(block["text"]) < 80 or _is_transitional(block["text"])
            ):
                continue
            if block["type"] == "table" and not block["caption"]:
                continue
        out.append(block)
    return out


def _count_equations(module: Module, counts: dict) -> None:
    """Add the module's <math> elements to counts: each one is in an emitted
    block (rendered, or an '[equation]' marker) or left out with a container.
    The rendering is the one in the text, not a second one: at the recursion
    limit the two could differ."""
    emitted = {id(m): text for block in _emitted_blocks(module) for m, text in block.get("math", ())}
    for container, math_el in module.equations:
        counts["total"] += 1
        if id(math_el) not in emitted:
            left_out = counts["left_out"]
            left_out[container] = left_out.get(container, 0) + 1
        elif emitted[id(math_el)] == EQUATION_PLACEHOLDER:
            counts["marker"] += 1
        else:
            counts["tex"] += 1


def _module_ids_outside_chapters(collection_path: Path, book: BookStructure) -> list[str]:
    """Modules the collection lists but no chapter holds (appendices, ...)."""
    in_chapters = {m for ch in book.all_chapters() for m in ch.module_ids}
    listed = [m.get("document", "") for m in ET.parse(collection_path).getroot().iter(f"{{{NS['col']}}}module")]
    return [m for m in dict.fromkeys(listed) if m and m not in in_chapters]


def _module_to_section(module: Module, chapter: Chapter, book_title: str) -> SectionOut | None:
    sect_title = f"Ch {chapter.chapter_number}: {chapter.title} > {module.title}"
    paragraphs: list[ParagraphOut] = []
    for block in _emitted_blocks(module):
        if block["type"] == "paragraph":
            paragraphs.append(ParagraphOut(
                text=block["text"], confidence=0.85, methodology="textbook_assertion",
            ))
        elif block["type"] == "definition":
            stmt = f"{block['term']} is defined as: {block['meaning']}"
            paragraphs.append(ParagraphOut(
                text=stmt, confidence=0.90, methodology="textbook_assertion",
            ))
        elif block["type"] == "table":
            paragraphs.append(ParagraphOut(
                text=_block_text(block), confidence=0.80, methodology="textbook_assertion",
            ))
    if not paragraphs:
        return None
    # Tier 2 (§2 of the verbatim-spine spec): each paragraph carries its FULL
    # faithful text and the section carries no summary. Task 7's path-seeded claim
    # ids (the section path is folded into the UUID seed) make L1 sections and
    # their L2 paragraphs hash-distinct, so the old summary collision trick
    # (backlog b5518801) is no longer needed.
    return SectionOut(title=sect_title, paragraphs=paragraphs)


def book_to_document_extraction(
    repo_path: Path, book_info: dict, max_modules: int = 0, equations: str = "off"
) -> DocumentExtractionOut:
    """equations="tex" keeps <math> as $<tex>$ and adds equation_mode: tex and
    the equation counts to the metadata; the default "off" output is unchanged."""
    check_equation_mode(equations)
    collection_path = (repo_path / "META-INF" / book_info["href"]).resolve()
    book = parse_collection_xml(collection_path)
    sections_out: list[SectionOut] = []
    counts: dict = {"total": 0, "tex": 0, "marker": 0, "left_out": {}}
    seen = 0
    for chapter in book.all_chapters():
        for mod_id in chapter.module_ids:
            module_path = repo_path / "modules" / mod_id / "index.cnxml"
            if not module_path.exists():
                continue
            module = parse_module(module_path, equations=equations)
            _count_equations(module, counts)
            sec = _module_to_section(module, chapter, book.title)
            if sec is not None:
                sections_out.append(sec)
            seen += 1
            if max_modules and seen >= max_modules:
                break
        if max_modules and seen >= max_modules:
            break
    metadata = {
        "extractor": "extract_textbook.py",
        "extraction_stage": "structure_recovery_only",
        "book_slug": book.slug,
        "license": book.license,
    }
    if equations == "tex":
        for mod_id in _module_ids_outside_chapters(collection_path, book):
            module_path = repo_path / "modules" / mod_id / "index.cnxml"
            if module_path.exists():
                n = sum(1 for el in ET.parse(module_path).iter() if _is_math(el))
                counts["total"] += n
                if n:
                    left_out = counts["left_out"]
                    left_out["module outside a chapter"] = left_out.get("module outside a chapter", 0) + n
        metadata["equation_mode"] = "tex"
        metadata["equations"] = counts
    return DocumentExtractionOut(
        title=book.title or book.slug,
        source_type="Textbook",
        doi=f"openstax:{book.slug}",
        authors=[Author(name="OpenStax", affiliations=["Rice University"], roles=["publisher"])],
        journal="OpenStax Textbook",
        thesis=book.title if book.title else None,
        thesis_derivation="TopDown",
        sections=sections_out,
        metadata=metadata,
    )


def main():
    ap = argparse.ArgumentParser(description="Parse OpenStax CNXML into DocumentExtraction JSON")
    ap.add_argument("repo_path", help="Path to a cloned OpenStax repo")
    ap.add_argument("--book", help="Process only this book slug (default: all)")
    ap.add_argument("--max-modules", type=int, default=0, help="Cap modules per book (0 = all)")
    ap.add_argument(
        "--output", required=True,
        help="Directory to write openstax_<book>_extraction.json to (required; no default)",
    )
    ap.add_argument(
        "--equations", choices=EQUATION_MODES, default="off",
        help=EQUATIONS_HELP + "; 'tex' also emits the notes, examples, lists, captions and "
        "stand-alone equations that hold one, and counts what is left out",
    )
    args = ap.parse_args()

    repo_path = Path(args.repo_path)
    books = parse_books_xml(repo_path)
    if args.book:
        books = [b for b in books if b["slug"] == args.book]
        if not books:
            print(f"book {args.book!r} not found", file=sys.stderr)
            sys.exit(1)
    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    for b in books:
        doc = book_to_document_extraction(
            repo_path, b, max_modules=args.max_modules, equations=args.equations
        ).to_dict()
        out_path = out_dir / f"openstax_{b['slug']}_extraction.json"
        out_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False))
        print(f"Book:     {doc['source']['title'][:60]}")
        print(f"Sections: {len(doc['sections'])}")
        eq = doc["source"]["metadata"].get("equations")
        if eq:
            left_out = ", ".join(f"{k} {n}" for k, n in sorted(eq["left_out"].items()))
            print(f"Equations: {eq['total']} in the source, {eq['tex']} as TeX, {eq['marker']} as "
                  f"[equation], {sum(eq['left_out'].values())} left out" + (f" ({left_out})" if left_out else ""))
        print(f"Wrote:    {out_path}")


if __name__ == "__main__":
    main()
