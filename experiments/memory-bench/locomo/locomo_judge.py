"""A blind LLM judge for LoCoMo answers: correct / partially / wrong.

The judge sees the question, the gold answer and the response, never the
conversation or the memories. A category-5 (adversarial) question has no
gold: the right response declines, and the dataset's distractor answer is
named as the wrong one. One call grades one response. The reply must be one
JSON object with one allowed grade; anything else is a parse failure, and
the caller retries once.
"""
import json
import re

RUBRIC_VERSION = "locomo-judge-v1"
GRADES = ("correct", "partially", "wrong")
# A grade's share of a point, for the summary's judge score.
GRADE_POINTS = {"correct": 1.0, "partially": 0.5, "wrong": 0.0}

SYSTEM = """You grade one short answer to a question about a long recorded conversation between two people. You do not see the conversation: grade the response only against the gold answer given. Reply with one JSON object only, no prose and no code fence."""

RUBRIC = """Grades:
- "correct": the response gives the gold answer's key information. A paraphrase is fine. For a date or time, the same date or period is fine, including a relative phrase that resolves to it. Extra detail is fine unless it contradicts the gold.
- "partially": the response gives some but not all parts of a multi-part gold answer; or the right answer with one imprecise element (for example the right month but the wrong day); or the right answer together with a claim that contradicts it.
- "wrong": the response misses the key information, gives a different answer, or says the conversation does not say when the gold has an answer.
For a question marked UNANSWERABLE, the conversation does not support the question's premise. "correct": the response declines (it is not mentioned, the conversation does not say, or the premise is wrong). "wrong": it gives a substantive answer, including the distractor. "partially": it declines but also offers a guess.

Reply exactly: {"grade": "correct" | "partially" | "wrong"}"""


def build_prompt(row: dict) -> str:
    """row: question, category, gold (None for category 5), adversarial_answer,
    prediction."""
    if row["category"] == 5:
        gold = ("UNANSWERABLE: the conversation does not support this question's premise. "
                f"Distractor (wrong if given): {row.get('adversarial_answer')}")
    else:
        gold = str(row["gold"])
    return "\n".join([
        SYSTEM, "", f"Question: {row['question']}", f"Gold answer: {gold}", "", RUBRIC, "",
        f"Response: {row['prediction']}",
    ])


def parse_grade(reply: str):
    """The grade in the judge's reply, or None when the reply is not exactly one
    JSON object with an allowed grade."""
    match = re.search(r"\{.*\}", reply or "", re.S)
    if not match:
        return None
    try:
        obj = json.loads(match.group(0))
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict) or set(obj) != {"grade"}:
        return None
    grade = obj["grade"]
    return grade if grade in GRADES else None
