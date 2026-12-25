"""Render a MathML <math> element as inline TeX for the structured-source parsers.

Shared by extract_html.py (arXiv/ar5iv HTML) and extract_textbook.py (OpenStax
CNXML) behind their `--equations` option (backlog 3b8df970):

  * `off` (the DEFAULT): each parser keeps its historical behaviour, so the
    default output is byte-identical to what it was before this option existed
    (HTML drops <math>; CNXML writes the literal token '[equation]'). A changed
    default would mint new paragraph hashes on re-ingest of an already-ingested
    document.
  * `tex`: each <math> becomes `$<tex>$`, and the parser records
    `equation_mode: tex` in the extraction metadata. Each parser evaluates
    its structural gates (minimum lengths, empty headings, ...) on the
    off-mode text, so tex mode keeps the same sections and paragraphs and
    changes only their text.

`render_math` picks, in order:
  1. the `alttext` attribute (arXiv/LaTeXML carries the author's TeX there);
  2. an <annotation encoding="application/x-tex"|"TeX"> descendant;
  3. a linearisation of presentation MathML: mi/mn/mo/mtext text; msup a^{b};
     msub a_{b}; msubsup a_{b}^{c}; mfrac (a)/(b); msqrt sqrt(a); mrow, mstyle,
     mpadded and the presentation branch of <semantics> concatenate; mspace is
     a space. mroot \\sqrt[n]{a}; mover an accent (\\bar{x}, \\vec{F}, \\hat{p}) or
     \\overset; munder and munderover are limits on a large operator
     (sum_{i}^{n}), else \\underset (or
     \\underline) and \\overset; mfenced its fences;
     mmultiscripts its pre- and post-scripts; mtable a matrix environment. A
     compound base of a script is braced ({x_{i}}^{2}) so the result stays
     unambiguous.
If the tree holds any other element (menclose, maction, ...), nothing renders,
or it is nested too deep to recurse over, the whole equation falls back to
'[equation]'.

Works on xml.etree elements, namespaced (CNXML's m:math) or not (an HTML
<math> rebuilt by HTMLTextExtractor); tags are compared by local name.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

EQUATION_PLACEHOLDER = "[equation]"
EQUATION_MODES = ("off", "tex")
EQUATIONS_HELP = (
    "How to render <math>: 'off' (default) keeps the historical output byte for "
    "byte; 'tex' emits $<tex>$ from alttext / a TeX annotation / linearised "
    "presentation MathML ('[equation]' for an element it cannot linearise) and "
    "records equation_mode: tex in the metadata"
)

_TEX_ENCODINGS = {"application/x-tex", "tex"}
_TOKENS = {"mi", "mn", "mo", "mtext"}
_CONCAT = {"math", "mrow", "mstyle", "mpadded"}
# The mover accents: the accent character -> (command over one token, command
# over a compound base).
_BARS = "\u00af\u203e\u0304\u2013\u2212-_"
_ACCENTS = {
    **dict.fromkeys(_BARS, (r"\bar", r"\overline")),
    **dict.fromkeys("^\u02c6\u0302", (r"\hat", r"\widehat")),
    **dict.fromkeys("~\u02dc\u0303", (r"\tilde", r"\widetilde")),
    **dict.fromkeys("\u2192\u20d7", (r"\vec", r"\overrightarrow")),
    "\u02d9": (r"\dot", r"\dot"),
}
_LIMIT_OPERATORS = {"\u2211", "\u03a3", "\u220f", "\u222b", "\u22c3", "\u22c2", "lim", "max", "min"}


class _Unlinearisable(Exception):
    """The tree holds an element render_math has no linear form for."""


def check_equation_mode(mode: str) -> str:
    if mode not in EQUATION_MODES:
        raise ValueError(f"equations must be one of {EQUATION_MODES}, not {mode!r}")
    return mode


def _local(el: ET.Element) -> str:
    tag = el.tag if isinstance(el.tag, str) else ""
    return tag.rsplit("}", 1)[-1].lower()


def _squash(text: str) -> str:
    return " ".join(text.split())


def _tex_source(math_el: ET.Element) -> str | None:
    alt = _squash(math_el.get("alttext") or "")
    if alt:
        return alt
    for el in math_el.iter():
        if _local(el) == "annotation" and (el.get("encoding") or "").strip().lower() in _TEX_ENCODINGS:
            tex = _squash("".join(el.itertext()))
            if tex:
                return tex
    return None


def _children(el: ET.Element, n: int) -> list[ET.Element]:
    kids = list(el)
    if len(kids) != n:
        raise _Unlinearisable(f"<{_local(el)}> with {len(kids)} children, expected {n}")
    return kids


def _script_base(el: ET.Element) -> str:
    text = _linearise(el)
    return text if _local(el) in _TOKENS else "{" + text + "}"


def _over(base: ET.Element, over: str) -> str:
    text = _linearise(base)
    if over in _ACCENTS:
        return f"{_ACCENTS[over][len(text) > 1]}{{{text}}}"
    return rf"\overset{{{over}}}{{{text}}}"


def _under(base: ET.Element, under: str) -> str:
    text = _linearise(base)
    # Zero-width characters pad some published operators ("\u2211\u200b").
    operator = text.strip("\u200b ")
    if operator in _LIMIT_OPERATORS:
        return f"{operator}_{{{under}}}"
    if under and under in _BARS:
        return rf"\underline{{{text}}}"
    return rf"\underset{{{under}}}{{{text}}}"


def _script_pairs(els: list[ET.Element]) -> str:
    """The (subscript, superscript) pairs of <mmultiscripts>; <none/> is empty."""
    if len(els) % 2:
        raise _Unlinearisable("<mmultiscripts> with an unpaired script")
    texts = ["" if _local(e) == "none" else _linearise(e) for e in els]
    return "".join(
        (f"_{{{sub}}}" if sub else "") + (f"^{{{sup}}}" if sup else "")
        for sub, sup in zip(texts[::2], texts[1::2])
    )


def _multiscripts(el: ET.Element) -> str:
    if not len(el):
        raise _Unlinearisable("<mmultiscripts> without a base")
    base, *scripts = el
    split = next((i for i, s in enumerate(scripts) if _local(s) == "mprescripts"), len(scripts))
    pre = _script_pairs(scripts[split + 1:])
    return ("{}" + pre if pre else "") + _script_base(base) + _script_pairs(scripts[:split])


def _fenced(el: ET.Element) -> str:
    # MathML's defaults: parentheses, and a comma between arguments. The last
    # separator repeats when there are more gaps than separators.
    separators = "".join((el.get("separators") if el.get("separators") is not None else ",").split())
    out = ""
    for i, child in enumerate(el):
        if i and separators:
            out += separators[min(i, len(separators)) - 1]
        out += _linearise(child)
    opening, closing = el.get("open"), el.get("close")
    return ("(" if opening is None else opening) + out + (")" if closing is None else closing)


def _matrix(el: ET.Element) -> str:
    rows = []
    for row in el:
        if _local(row) != "mtr" or any(_local(cell) != "mtd" for cell in row):
            raise _Unlinearisable("<mtable> with something other than mtr/mtd")
        rows.append(" & ".join("".join(_linearise(c) for c in cell) for cell in row))
    if not any(r.replace("&", "").strip() for r in rows):
        return ""
    return r"\begin{matrix} " + r" \\ ".join(rows) + r" \end{matrix}"


def _linearise(el: ET.Element) -> str:
    tag = _local(el)
    if tag in _TOKENS:
        # A dollar sign (currency) would end the surrounding $...$ early.
        return _squash("".join(el.itertext())).replace("$", r"\$")
    if tag in _CONCAT or tag == "msqrt":
        inner = "".join(_linearise(c) for c in el)
        return f"sqrt({inner})" if tag == "msqrt" else inner
    if tag == "semantics":
        presentation = [c for c in el if _local(c) not in ("annotation", "annotation-xml")]
        if len(presentation) != 1:
            raise _Unlinearisable("<semantics> without exactly one presentation child")
        return _linearise(presentation[0])
    if tag == "msup":
        base, sup = _children(el, 2)
        return f"{_script_base(base)}^{{{_linearise(sup)}}}"
    if tag == "msub":
        base, sub = _children(el, 2)
        return f"{_script_base(base)}_{{{_linearise(sub)}}}"
    if tag == "msubsup":
        base, sub, sup = _children(el, 3)
        return f"{_script_base(base)}_{{{_linearise(sub)}}}^{{{_linearise(sup)}}}"
    if tag == "mfrac":
        num, den = _children(el, 2)
        return f"({_linearise(num)})/({_linearise(den)})"
    if tag == "mspace":
        return " "
    if tag == "mroot":
        radicand, index = _children(el, 2)
        return rf"\sqrt[{_linearise(index)}]{{{_linearise(radicand)}}}"
    if tag == "mover":
        base, over = _children(el, 2)
        return _over(base, _linearise(over))
    if tag == "munder":
        base, under = _children(el, 2)
        return _under(base, _linearise(under))
    if tag == "munderover":
        base, under, over = _children(el, 3)
        lower = _under(base, _linearise(under))
        if lower.startswith("\\under"):
            return rf"\overset{{{_linearise(over)}}}{{{lower}}}"
        return f"{lower}^{{{_linearise(over)}}}"
    if tag == "mmultiscripts":
        return _multiscripts(el)
    if tag == "mfenced":
        return _fenced(el)
    if tag == "mtable":
        return _matrix(el)
    raise _Unlinearisable(f"<{tag}>")


def render_math(math_el: ET.Element) -> str:
    """`$<tex>$` for one <math> element, or '[equation]' when it cannot."""
    tex = _tex_source(math_el)
    if tex:
        return f"${tex}$"
    try:
        body = _squash(_linearise(math_el))
    except (_Unlinearisable, RecursionError):
        # RecursionError: a pathologically deep tree (an untrusted page can
        # nest thousands of <mrow>). One equation degrades to the placeholder
        # instead of aborting the whole extraction.
        return EQUATION_PLACEHOLDER
    return f"${body}$" if body else EQUATION_PLACEHOLDER
