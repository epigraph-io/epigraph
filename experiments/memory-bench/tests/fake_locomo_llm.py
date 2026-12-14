#!/usr/bin/env python3
"""A stand-in for the LoCoMo arm's two LLM calls: prompt on stdin, reply on stdout.

A judge prompt (it carries "Gold answer:") gets {"grade": <g>} when
FAKE_JUDGE_GRADES (a JSON object, question -> grade) names its "Question:"
line, else FAKE_JUDGE_REPLY, by default {"grade": "correct"}. An answer
prompt gets the FAKE_ANSWERS entry (a JSON object, question -> answer) for
its "Question:" line, by default the abstention phrase; FAKE_ANSWER_EXIT,
when set, makes an answer call exit with that status instead. FAKE_LLM_LOG,
when set, collects every prompt (one JSON string per line).
"""
import json
import os
import sys

prompt = sys.stdin.read()
log = os.environ.get("FAKE_LLM_LOG")
if log:
    with open(log, "a") as f:
        f.write(json.dumps(prompt) + "\n")
question = next((line[len("Question: "):] for line in prompt.splitlines()
                 if line.startswith("Question: ")), "")
if "Gold answer:" in prompt:
    grades = json.loads(os.environ.get("FAKE_JUDGE_GRADES") or "{}")
    if question in grades:
        print(json.dumps({"grade": grades[question]}))
    else:
        print(os.environ.get("FAKE_JUDGE_REPLY", '{"grade": "correct"}'))
    sys.exit(0)
if os.environ.get("FAKE_ANSWER_EXIT"):
    sys.exit(int(os.environ["FAKE_ANSWER_EXIT"]))
answers = json.loads(os.environ.get("FAKE_ANSWERS") or "{}")
print(answers.get(question, "Not mentioned in the conversation."))
