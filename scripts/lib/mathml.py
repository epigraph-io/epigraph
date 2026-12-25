"""Render a MathML <math> element as inline TeX for the structured-source parsers.

Shared by extract_html.py (arXiv/ar5iv HTML) and extract_textbook.py (OpenStax
CNXML) behind their `--equations` option (backlog 3b8df970):

  * `off` (the DEFAULT): each parser keeps its historical behaviour, so the
    default output is byte-identical to what it was before this option existed
    (HTML drops <math>; CNXML writes the literal token '[equation]'). A changed
    default would mint new paragraph hashes on re-ingest of an already-ingested
    document.
  * `tex`: each <math> becomes `$<tex>$`, and the parser records
    `equation_mode: tex` in the extraction metadata. The HTML parser evaluates
    its structural gates (minimum lengths, empty headings, ...) on the
    off-mode text, so tex mode keeps the same sections and changes only their
    text. The CNXML parser keeps every off-mode paragraph and adds the blocks
    that hold an equation (see extract_textbook.py).

`render_math` picks, in order:
  1. the `alttext` attribute (arXiv/LaTeXML carries the author's TeX there);
  2. an <annotation encoding="application/x-tex"|"TeX"> descendant;
  3. a linearisation of presentation MathML: mi/mn/mo/mtext text; msup a^{b};
     msub a_{b}; msubsup a_{b}^{c}; mfrac (a)/(b); msqrt sqrt(a); mrow, mstyle,
     mpadded and the presentation branch of <semantics> concatenate; mspace is
     a space. A fraction in the argument of a function, after a slash or before
     a factorial gets its own parentheses (ln ((a)/(b))), and so does one that
     is the base of a script (((a)/(b))^{2}): (a)/(b) alone would bind
     differently there. mfrac linethickness="0" is \\binom{n}{k}. mroot \\sqrt[n]{a}; mover an accent (\\bar{x}, \\vec{F}, \\hat{p}) or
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

import re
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


_FUNCTION = re.compile(
    r"(?:^|[^A-Za-z])(?:(?:arc|a)?(?:sin|cos|tan|cot|sec|csc)h?|ln|log|lg|exp|erf|det|max|min|gcd|arg)$",
    re.I,
)
# Operators that leave a function's argument open: a product, and the
# invisible function application and multiplication.
_IN_ARGUMENT = {"", "\u2061", "\u2062", "\u00b7", "\u22c5", "\u00d7", "*"}
_MINUS = {"-", "\u2212", "\u2013"}
_SLASH = {"/", "\u2215", "\u2044", "\u00f7"}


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


def _presentation(el: ET.Element) -> ET.Element:
    """The presentation branch of <semantics>."""
    presentation = [c for c in el if _local(c) not in ("annotation", "annotation-xml")]
    if len(presentation) != 1:
        raise _Unlinearisable("<semantics> without exactly one presentation child")
    return presentation[0]


def _flat(els) -> list[ET.Element]:
    """els with every element that only groups replaced by its content."""
    out = []
    for el in els:
        if _local(el) in _CONCAT:
            out.extend(_flat(el))
        elif _local(el) == "semantics":
            out.extend(_flat([_presentation(el)]))
        else:
            out.append(el)
    return out


def _is_division(el: ET.Element) -> bool:
    return _local(el) == "mfrac" and not _is_binomial(el)


def _is_binomial(el: ET.Element) -> bool:
    """A fraction without a bar: "0", "0pt", "0.0em", ..."""
    return re.fullmatch(r"\s*(0+\.?0*|\.0+)\s*([a-z]+|%)?\s*", el.get("linethickness") or "1", re.I) is not None


def _is_function(el: ET.Element) -> bool:
    """A function name, also with scripts: ln, sin^{2}, log_{10}."""
    while _local(el) in ("msup", "msub", "msubsup", "munder") and len(el):
        base = _flat([el[0]])
        if len(base) != 1:
            return False
        el = base[0]
    return _local(el) in _TOKENS and _FUNCTION.search(_squash("".join(el.itertext()))) is not None


def _row(els) -> str:
    """The concatenation of els. A fraction reads (a)/(b), which binds like a
    division, so it is parenthesised where the bar grouped it more tightly."""
    flat = _flat(els)
    out = ""
    in_argument = after_slash = just_opened = False
    for i, el in enumerate(flat):
        text = _linearise(el)
        tag = _local(el)
        if _is_division(el):
            factorial = i + 1 < len(flat) and _local(flat[i + 1]) == "mo" and (
                _linearise(flat[i + 1]).startswith("!"))
            if in_argument or after_slash or factorial:
                text = f"({text})"
        out += text
        if tag == "mspace" or (tag in _TOKENS and not text):
            continue
        after_slash = tag in _TOKENS and text in _SLASH
        if _is_function(el):
            in_argument = just_opened = True
            continue
        if tag == "mfenced" or (tag == "mo" and text not in _IN_ARGUMENT
                                and not (just_opened and text in _MINUS)):
            in_argument = False
        if text != "\u2061":
            just_opened = False
    return out


def _script_base(el: ET.Element) -> str:
    text = _linearise(el)
    flat = _flat([el])
    if len(flat) == 1 and _is_division(flat[0]):
        return f"({text})"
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
        rows.append(" & ".join(_row(cell) for cell in row))
    if not any(r.replace("&", "").strip() for r in rows):
        return ""
    return r"\begin{matrix} " + r" \\ ".join(rows) + r" \end{matrix}"


def _linearise(el: ET.Element) -> str:
    tag = _local(el)
    if tag in _TOKENS:
        # A dollar sign (currency) would end the surrounding $...$ early.
        return _squash("".join(el.itertext())).replace("$", r"\$")
    if tag in _CONCAT or tag == "msqrt":
        inner = _row(el)
        return f"sqrt({inner})" if tag == "msqrt" else inner
    if tag == "semantics":
        return _linearise(_presentation(el))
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
        if _is_binomial(el):
            return rf"\binom{{{_linearise(num)}}}{{{_linearise(den)}}}"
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
