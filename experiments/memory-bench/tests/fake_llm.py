#!/usr/bin/env python3
"""A stand-in for the pinned LLM call: prompt on stdin, answer on stdout.

When FAKE_LLM_LOG is set it appends the prompt (one JSON string per line) so
a test can read what the answer phase handed the model.
"""
import json
import os
import sys

prompt = sys.stdin.read()
log = os.environ.get("FAKE_LLM_LOG")
if log:
    with open(log, "a") as f:
        f.write(json.dumps(prompt) + "\n")
print("fake answer")
