"""The Porter stemmer as NLTK's PorterStemmer() runs it by default (NLTK_EXTENSIONS).

LoCoMo's token F1 stems every token with `nltk.stem.PorterStemmer()`, whose
default mode adds NLTK's extensions to Porter's algorithm (an irregular-forms
table, extra step 1a/1b/2 rules and a two-letter cvc case). The original
algorithm stems some words differently, so an F1 computed with it would not be
comparable. CI's Python step is stdlib-only, so this module carries that one
mode, with no dependency.

Ported from NLTK's nltk/stem/porter.py (NLTK_EXTENSIONS mode only).
NLTK: Copyright (C) 2001-2026 NLTK Project (the copyright line of nltk 3.10.4),
licensed under the Apache License, Version 2.0; NLTK ships no NOTICE file. Algorithm: Porter, M. "An algorithm for suffix
stripping." Program 14.3 (1980): 130-137.

tests/test_locomo_scoring.py pins it against outputs nltk 3.10.4 produced.
"""

_VOWELS = frozenset("aeiou")

# NLTK_EXTENSIONS' irregular forms: word -> stem, looked up before any step.
_POOL = {
    "sky": "sky", "skies": "sky", "dying": "die", "lying": "lie", "tying": "tie",
    "news": "news", "innings": "inning", "inning": "inning", "outings": "outing",
    "outing": "outing", "cannings": "canning", "canning": "canning", "howe": "howe",
    "proceed": "proceed", "exceed": "exceed", "succeed": "succeed",
}


def _is_consonant(word, i):
    if word[i] in _VOWELS:
        return False
    if word[i] == "y":
        negate = False
        while i > 0 and word[i] == "y":
            negate = not negate
            i -= 1
        return (word[i] not in _VOWELS) != negate
    return True


def _consonant_flags(word):
    flags = []
    for i, ch in enumerate(word):
        if ch in _VOWELS:
            flags.append(False)
        elif ch == "y":
            flags.append(True if i == 0 else not flags[i - 1])
        else:
            flags.append(True)
    return flags


def _measure(stem):
    return "".join("c" if c else "v" for c in _consonant_flags(stem)).count("vc")


def _positive(stem):
    return _measure(stem) > 0


def _contains_vowel(stem):
    return not all(_consonant_flags(stem))


def _ends_double_consonant(word):
    return len(word) >= 2 and word[-1] == word[-2] and _is_consonant(word, len(word) - 1)


def _ends_cvc(word):
    return (
        len(word) >= 3
        and _is_consonant(word, len(word) - 3)
        and not _is_consonant(word, len(word) - 2)
        and _is_consonant(word, len(word) - 1)
        and word[-1] not in ("w", "x", "y")
    ) or (len(word) == 2 and not _is_consonant(word, 0) and _is_consonant(word, 1))


def _cut(word, suffix):
    return word[: -len(suffix)] if suffix else word


def _apply_rules(word, rules):
    """The first rule whose suffix matches decides: apply it or keep the word."""
    for suffix, replacement, condition in rules:
        if suffix == "*d" and _ends_double_consonant(word):
            stem = word[:-2]
            return stem + replacement if condition is None or condition(stem) else word
        if word.endswith(suffix):
            stem = _cut(word, suffix)
            return stem + replacement if condition is None or condition(stem) else word
    return word


def _step1a(word):
    if word.endswith("ies") and len(word) == 4:
        return _cut(word, "ies") + "ie"
    return _apply_rules(word, [("sses", "ss", None), ("ies", "i", None),
                               ("ss", "ss", None), ("s", "", None)])


def _step1b(word):
    if word.endswith("ied"):
        return _cut(word, "ied") + ("ie" if len(word) == 4 else "i")
    if word.endswith("eed"):
        stem = _cut(word, "eed")
        return stem + "ee" if _measure(stem) > 0 else word
    for suffix in ("ed", "ing"):
        if word.endswith(suffix) and _contains_vowel(_cut(word, suffix)):
            stem = _cut(word, suffix)
            break
    else:
        return word
    return _apply_rules(stem, [
        ("at", "ate", None),
        ("bl", "ble", None),
        ("iz", "ize", None),
        ("*d", stem[-1], lambda _s: stem[-1] not in ("l", "s", "z")),
        ("", "e", lambda s: _measure(s) == 1 and _ends_cvc(s)),
    ])


def _step1c(word):
    return _apply_rules(word, [
        ("y", "i", lambda s: len(s) > 1 and _is_consonant(s, len(s) - 1))])


def _step2(word):
    if word.endswith("alli") and _positive(_cut(word, "alli")):
        return _step2(_cut(word, "alli") + "al")
    p = _positive
    return _apply_rules(word, [
        ("ational", "ate", p), ("tional", "tion", p), ("enci", "ence", p),
        ("anci", "ance", p), ("izer", "ize", p), ("bli", "ble", p), ("alli", "al", p),
        ("entli", "ent", p), ("eli", "e", p), ("ousli", "ous", p), ("ization", "ize", p),
        ("ation", "ate", p), ("ator", "ate", p), ("alism", "al", p), ("iveness", "ive", p),
        ("fulness", "ful", p), ("ousness", "ous", p), ("aliti", "al", p),
        ("iviti", "ive", p), ("biliti", "ble", p), ("fulli", "ful", p),
        ("logi", "log", lambda _s: _positive(word[:-3])),
    ])


def _step3(word):
    p = _positive
    return _apply_rules(word, [
        ("icate", "ic", p), ("ative", "", p), ("alize", "al", p), ("iciti", "ic", p),
        ("ical", "ic", p), ("ful", "", p), ("ness", "", p)])


def _step4(word):
    def gt1(s):
        return _measure(s) > 1
    return _apply_rules(word, [
        ("al", "", gt1), ("ance", "", gt1), ("ence", "", gt1), ("er", "", gt1),
        ("ic", "", gt1), ("able", "", gt1), ("ible", "", gt1), ("ant", "", gt1),
        ("ement", "", gt1), ("ment", "", gt1), ("ent", "", gt1),
        ("ion", "", lambda s: _measure(s) > 1 and s[-1] in ("s", "t")),
        ("ou", "", gt1), ("ism", "", gt1), ("ate", "", gt1), ("iti", "", gt1),
        ("ous", "", gt1), ("ive", "", gt1), ("ize", "", gt1)])


def _step5a(word):
    if word.endswith("e"):
        stem = word[:-1]
        if _measure(stem) > 1 or (_measure(stem) == 1 and not _ends_cvc(stem)):
            return stem
    return word


def _step5b(word):
    return _apply_rules(word, [("ll", "l", lambda _s: _measure(word[:-1]) > 1)])


def stem(word: str) -> str:
    """nltk.stem.PorterStemmer().stem(word)."""
    s = word.lower()
    if s in _POOL:
        return _POOL[s]
    if len(word) <= 2:
        return s
    for step in (_step1a, _step1b, _step1c, _step2, _step3, _step4, _step5a, _step5b):
        s = step(s)
    return s
