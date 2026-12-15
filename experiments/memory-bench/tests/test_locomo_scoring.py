"""Tests for the LoCoMo arm's scoring (locomo/locomo_scoring.py, locomo/porter_stemmer.py)
and its judge's reply parsing (locomo/locomo_judge.py).

Run: python3 -m unittest discover -s experiments/memory-bench/tests

The expected values are not computed here. STEMS is what nltk 3.10.4's
PorterStemmer().stem returned for each word, and every CASES score is what
LoCoMo's own evaluation script (eval_question_answering, run with nltk 3.10.4
and the regex module) returned for that synthetic prediction and gold.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "locomo"))

import locomo_judge as lj  # noqa: E402
import porter_stemmer  # noqa: E402
from locomo_scoring import normalize_answer, score_answer  # noqa: E402

STEMS = {
    "ab": "ab", "activate": "activ", "adjustable": "adjust", "adjustment": "adjust",
    "adoption": "adopt", "agreed": "agre", "airliner": "airlin", "allowance": "allow",
    "analogi": "analog", "at": "at", "biology": "biolog", "bled": "bled",
    "bowdlerize": "bowdler", "by": "by", "callousness": "callous", "camping": "camp",
    "communism": "commun", "conditional": "condit", "conflated": "conflat",
    "controll": "control", "cried": "cri", "decisiveness": "decis", "defensible": "defens",
    "dependent": "depend", "dies": "die", "digitizer": "digit", "dying": "die",
    "effective": "effect", "electrical": "electr", "exceed": "exceed", "failing": "fail",
    "falling": "fall", "feed": "feed", "feudalism": "feudal", "filing": "file",
    "fizzed": "fizz", "formaliti": "formal", "formalize": "formal", "formative": "form",
    "generalization": "gener", "goodness": "good", "happy": "happi", "hiking": "hike",
    "hissing": "hiss", "hopefully": "hope", "hopefulness": "hope", "hopping": "hop",
    "howe": "howe", "inference": "infer", "innings": "inning", "irritant": "irrit",
    "is": "is", "lying": "lie", "motoring": "motor", "news": "news", "operator": "oper",
    "outings": "outing", "painting": "paint", "paintings": "paint",
    "photographs": "photograph", "plastered": "plaster", "probate": "probat",
    "proceed": "proceed", "radically": "radic", "rate": "rate", "rational": "ration",
    "replacement": "replac", "revival": "reviv", "roll": "roll", "say": "say",
    "sensibiliti": "sensibl", "sensitiviti": "sensit", "sing": "sing", "sized": "size",
    "skies": "sky", "studies": "studi", "succeed": "succeed", "tanned": "tan",
    "tied": "tie", "ties": "tie", "triplicate": "triplic", "troubled": "troubl",
    "tying": "tie", "vietnamization": "vietnam", "vileli": "vile", "was": "wa",
}

# (category, prediction, gold, LoCoMo's score)
CASES = [
    (4, "The red bicycle", "a red bicycle", 1.0),
    (4, "Bicycles and kites", "bicycle, kite", 1.0),
    (4, "kites", "kite", 1.0),
    (4, "flying kites in the park", "kite flying", 0.6666666666666666),
    (4, "Yes!", "yes", 1.0),
    (4, "no", "yes", 0.0),
    (4, "2022", 2022, 1.0),
    (2, "7 May 2023", "7 May, 2023", 1.0),
    (2, "The week before 9 June 2023", "The week before 9 June 2023", 1.0),
    (2, "in May", "7 May 2023", 0.4),
    (3, "Likely yes, since they enjoy hiking", "Likely yes; they enjoy hiking", 0.5),
    (3, "they enjoy hiking", "Likely yes; they enjoy hiking", 0.0),
    (1, "painting, hiking", "hiking, painting, camping", 0.6666666666666666),
    (1, "painting and hiking", "hiking, painting", 0.6666666666666666),
    (1, "camping", "camping", 1.0),
    (1, "swimming", "hiking, painting", 0.0),
    (5, "Not mentioned in the conversation.", "ignored", 1.0),
    (5, "There is no information available about that.", "ignored", 1.0),
    (5, "NOT MENTIONED", "ignored", 1.0),
    (5, "They went camping.", "ignored", 0.0),
    (5, "I don't know", "ignored", 0.0),
    (4, "", "a kite", 0.0),
    (4, "The, a, an, and", "kite", 0.0),
    (4, "the’s kite", "kite", 0.6666666666666666),
]


class StemmerTest(unittest.TestCase):
    def test_matches_nltk_default_mode(self):
        got = {w: porter_stemmer.stem(w) for w in STEMS}
        self.assertEqual({w: s for w, s in got.items() if s != STEMS[w]}, {})

    def test_lowercases(self):
        self.assertEqual(porter_stemmer.stem("Paintings"), "paint")


class ScoringTest(unittest.TestCase):
    def test_matches_locomo_evaluation(self):
        wrong = []
        for cat, pred, gold, want in CASES:
            got = score_answer(cat, pred, gold)
            if abs(got - want) > 1e-12:
                wrong.append((cat, pred, gold, want, got))
        self.assertEqual(wrong, [])

    def test_normalize(self):
        self.assertEqual(normalize_answer("The Cat, and a Dog!"), "cat dog")
        # A word containing a dropped word is kept whole.
        self.assertEqual(normalize_answer("Theory and band"), "theory band")

    def test_category_5_ignores_a_missing_gold(self):
        self.assertEqual(score_answer(5, "not mentioned", None), 1.0)

    def test_refusals(self):
        with self.assertRaises(ValueError):
            score_answer(4, "x", None)
        with self.assertRaises(ValueError):
            score_answer(6, "x", "x")


class JudgeParseTest(unittest.TestCase):
    def test_accepts_one_allowed_grade(self):
        self.assertEqual(lj.parse_grade('{"grade": "partially"}'), "partially")
        self.assertEqual(lj.parse_grade('Sure.\n{"grade": "wrong"}\n'), "wrong")

    def test_refuses_anything_else(self):
        for reply in ("", "correct", '{"grade": "right"}', '{"grade": "correct", "x": 1}',
                      '{"grades": {"R1": "correct"}}', "{not json}", '["correct"]'):
            self.assertIsNone(lj.parse_grade(reply), reply)

    def test_adversarial_prompt_names_the_distractor_not_a_gold(self):
        row = {"category": 5, "question": "Q?", "gold": None,
               "adversarial_answer": "a distractor", "prediction": "P"}
        prompt = lj.build_prompt(row)
        self.assertIn("UNANSWERABLE", prompt)
        self.assertIn("Distractor (wrong if given): a distractor", prompt)
        self.assertNotIn("Gold answer: None", prompt)


if __name__ == "__main__":
    unittest.main()
