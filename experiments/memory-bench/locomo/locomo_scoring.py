"""LoCoMo's QA scoring (token F1 per category), reimplemented without dependencies.

The rules follow the scoring LoCoMo's own evaluation script applies to QA
predictions (snap-research/locomo, task_eval/evaluation.py, function
eval_question_answering at the commit locomo-config.json pins). They are
reimplemented here from that description, not copied: the LoCoMo repository
is CC BY-NC 4.0.

- Normalize: delete commas, lowercase, delete ASCII punctuation, replace the
  words "a", "an", "the" and "and" with a space, collapse whitespace.
- Token F1: Porter-stem each normalized token (NLTK's default mode), count the
  multiset overlap; 0 when nothing overlaps.
- Category 1 (multi-hop): split the prediction and the gold on ","; for each
  gold part take the best F1 over the prediction parts; average over gold
  parts.
- Categories 2 (temporal), 3 (open-domain) and 4 (single-hop): token F1. For
  category 3 the gold keeps only the text before the first ";".
- Category 5 (adversarial, unanswerable): 1 when the prediction, lowercased,
  contains "no information available" or "not mentioned", else 0.
"""
import re
import string
from collections import Counter

from porter_stemmer import stem

CATEGORIES = {1: "multi-hop", 2: "temporal", 3: "open-domain", 4: "single-hop",
              5: "adversarial"}
ABSTAIN_PHRASES = ("no information available", "not mentioned")
# Python's str-pattern \b is Unicode-aware, as the third-party regex
# module LoCoMo uses is (they differ only on combining marks).
_DROPPED_WORDS = re.compile(r"\b(a|an|the|and)\b")
_PUNCT = frozenset(string.punctuation)


def normalize_answer(text: str) -> str:
    text = text.replace(",", "").lower()
    text = "".join(ch for ch in text if ch not in _PUNCT)
    text = _DROPPED_WORDS.sub(" ", text)
    return " ".join(text.split())


def f1_score(prediction: str, gold: str) -> float:
    pred = [stem(w) for w in normalize_answer(prediction).split()]
    ref = [stem(w) for w in normalize_answer(gold).split()]
    same = sum((Counter(pred) & Counter(ref)).values())
    if same == 0:
        return 0.0
    precision, recall = same / len(pred), same / len(ref)
    return 2 * precision * recall / (precision + recall)


def f1_multi(prediction: str, gold: str) -> float:
    preds = [p.strip() for p in prediction.split(",")]
    golds = [g.strip() for g in gold.split(",")]
    return sum(max(f1_score(p, g) for p in preds) for g in golds) / len(golds)


def score_answer(category: int, prediction: str, gold) -> float:
    """The LoCoMo F1 of one prediction. `gold` is ignored for category 5."""
    if category == 5:
        low = prediction.lower()
        return 1.0 if any(p in low for p in ABSTAIN_PHRASES) else 0.0
    if gold is None:
        raise ValueError(f"a category {category} question has no gold answer")
    gold = str(gold)
    if category == 3:
        gold = gold.split(";")[0].strip()
    if category == 1:
        return f1_multi(prediction, gold)
    if category in (2, 3, 4):
        return f1_score(prediction, gold)
    raise ValueError(f"unknown LoCoMo category {category!r}")
