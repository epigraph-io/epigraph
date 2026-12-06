#!/usr/bin/env python3
"""A stand-in for `claude -p` in the pilot's tests: prompt on stdin, answer on stdout.

It finds which synthetic claim the prompt carries and answers with canned
triples chosen to exercise each rejection rule and each alias rule. The
names are invented (see PREDICATES.md). `FAKE_EXTRACTOR_LOG`, when set, names
a file the stub appends each prompt's claim id to. `FAKE_EXTRACTOR_FAIL`, when
set, is a CANNED key: the stub exits 1 on that claim, as a failed CLI call
would. One accepted triple's span ("QV led the round") is not in its claim, so
the span check has something to catch.
"""
import json
import os
import sys


def ent(name, type_top):
    return {"name": name, "type_top": type_top}


CANNED = {
    "Mira Kestrel joined Halvren Optics": [
        {"subject": ent("Mira Kestrel", "Person"), "predicate": "employed_by",
         "object": ent("Halvren Optics", "Organization"),
         "span": "Mira Kestrel joined Halvren Optics"},
    ],
    "Dr. Mira Kestrel works for": [
        {"subject": ent("Dr. Mira Kestrel", "Person"), "predicate": "works for",
         "object": ent("Halvren Optics Inc.", "Organization"),
         "span": "Dr. Mira Kestrel works for Halvren Optics Inc."},
    ],
    "Ilsa Morrow and Dev Tanaka-Reyes co-led": [
        {"subject": ent("Ilsa Morrow", "Person"), "predicate": "collaborates_with",
         "object": ent("Dev Tanaka-Reyes", "Person"),
         "span": "Ilsa Morrow and Dev Tanaka-Reyes co-led"},
        {"subject": ent("Ilsa Morrow", "Person"), "predicate": "co-led",
         "object": ent("electrolyte stability study", "Concept"),
         "span": "co-led the 2024 electrolyte stability study"},
    ],
    "Dev Tanaka-Reyes collaborated with": [
        {"subject": ent("Dev Tanaka-Reyes", "Person"), "predicate": "collaborated with",
         "object": ent("Ilsa Morrow", "Person"),
         "span": "Dev Tanaka-Reyes collaborated with Ilsa Morrow"},
        {"subject": ent("Dev Tanaka-Reyes", "Person"), "predicate": "has_h_index",
         "object": {"literal": 12}, "span": "his h-index is 12"},
    ],
    "Vantrell Robotics closed a seed round": [
        {"subject": ent("Vantrell Robotics", "Organization"), "predicate": "funded_by",
         "object": ent("Quillmere Ventures", "Organization"),
         "span": "seed round led by Quillmere Ventures"},
        {"subject": ent("Vantrell Robotics", "Organization"), "predicate": "funded by",
         "object": ent("QV", "Organization"), "span": "QV led the round"},
        {"subject": ent("Quillmere Ventures", "Organization"), "predicate": "employed_by",
         "object": ent("Vantrell Robotics", "Organization"),
         "span": "Vantrell Robotics closed a seed round led by Quillmere Ventures"},
        {"subject": ent("Vantrell Robotics", "Organization"), "predicate": "founded",
         "object": ent("Quillmere Ventures", "Company"),
         "span": "Quillmere Ventures"},
    ],
}


def main():
    prompt = sys.stdin.read()
    claim = prompt.rsplit("CLAIM:", 1)[-1]
    for key, triples in CANNED.items():
        if key in claim:
            if key == os.environ.get("FAKE_EXTRACTOR_FAIL"):
                return 1
            log = os.environ.get("FAKE_EXTRACTOR_LOG")
            if log:
                with open(log, "a") as f:
                    f.write(key + "\n")
            print("```json\n" + json.dumps({"triples": triples}) + "\n```")
            return 0
    print(json.dumps({"triples": []}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
