#!/usr/bin/env python3
"""Offline ontology-triples pilot: extract, resolve and measure G1-G3 (backlog 3592c900).

    python3 experiments/ontology-triples-pilot/pilot_extract.py \\
        --corpus <corpus.jsonl> --out <dir outside the repository>

For each corpus claim it asks `claude -p` (scripts/lib/claude_cli.py, run
with no tools and no MCP server) for (subject, predicate, object) triples
under the closed whitelist in PREDICATES.md, drops every triple that breaks
the whitelist's rejection rule, resolves the surviving entities in a LOCAL
index, and measures:

- G2: the share of extracted triples whose predicate is on the whitelist
  (baseline: 309 distinct predicates over 434 triples with free-text
  predicates), with the drops counted per reason. It passes only when that
  share reaches --g2-min-on-whitelist-share and at least one triple is kept;
- G3: every type_top is one of the 14 values of the `entities.type_top`
  CHECK, and each surface form gets one type (with at least one form);
- G1: the share of the corpus's reworded restatement pairs whose two claims
  resolve to the same entities (baseline: 0.20% of the cross-source
  matcher's candidates connected through the entity layer).

A run where more than --max-extractor-failure-share of the claims failed
extraction is not valid: G2 and G3 fail.

It never calls the EpiGraph API. It imports no HTTP client, and `main()`
blocks every socket connection in its own process before it reads the
corpus; the only network use is the `claude` CLI's own, in a subprocess.
Nothing is written to the `entities`, `entity_mentions` or `triples` tables.

Corpus format: JSON Lines, one claim per line:

    {"id": "<unique id>", "text": "<claim text>", "restates": "<id>"}

`restates` is optional; it is the id of an earlier line (or a list of ids)
that this line rewords. Each UNORDERED (line, restated line) pair is one G1
pair, counted once however often it is listed; a line that restates itself is
refused.

Outputs, all under --out (refused when --out is inside this repository):

- triples.jsonl: per claim, the raw extractor triples, the accepted ones
  (with entity ids) and the dropped ones with their reasons;
- entities.json: the local entity index;
- report.json and aggregate.md: AGGREGATE numbers only (no claim text, no
  ids, no names), for experiments/ontology-triples-pilot/CONCLUSION.md.

Raw outputs hold corpus text and names: keep --out outside the repository.

`--extractor-command CMD` replaces `claude -p` with any command that reads
the prompt on stdin and prints the model's answer on stdout (the tests use a
fake one).
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
import shlex
import socket
import subprocess
import sys
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
PREDICATES_MD = HERE / "PREDICATES.md"
SCRIPTS_LIB = HERE.parent.parent / "scripts" / "lib"

# The 14 values of the `entities_type_top_valid` CHECK constraint
# (migrations/001_initial_schema.sql, re-created in 003 with BusinessFunction).
TYPE_TOP_VALUES = frozenset({
    "Material", "Molecule", "Method", "Instrument", "Property", "Measurement",
    "Condition", "Organism", "Software", "Person", "Organization", "Location",
    "Concept", "BusinessFunction",
})

# Bump when the prompt template's wording changes; the report carries this
# plus a hash of the rendered template, the whitelist and the synonym map.
PROMPT_VERSION = "pilot-v1"
DEFAULT_MODEL = "claude-haiku-4-5-20251001"

# Baselines the gates are measured against (PREDICATES.md and the
# rdf-triple-matching experiment's CONCLUSION.md).
G2_BASELINE = {"distinct_predicates": 309, "triples": 434}
G1_BASELINE_SHARE = 0.002

# Pass thresholds. These are this script's defaults, not numbers from the
# backlog item: the operator confirms or overrides them on the command line,
# and the report records the values used.
# - G2 also needs the extractor, told to use only the whitelist, to have
#   emitted on-whitelist predicates for at least this share of its triples
#   (the accepted set is on the whitelist by construction, so it alone
#   proves nothing).
# - A run where more than this share of claims failed extraction is not a
#   valid run: G2 and G3 fail, whatever their other numbers.
DEFAULT_G2_MIN_ON_WHITELIST_SHARE = 0.90
DEFAULT_MAX_EXTRACTOR_FAILURE_SHARE = 0.05

# Surface variants the canonicalizer maps ONTO the whitelist (keys in the
# canonical_predicate() form). It may never add a predicate: a value that is
# not a whitelist name is a bug (the tests check every value). Inverses are
# deliberately absent ("funded" is the inverse of funded_by, "founded_by" of
# founded), since mapping them would flip the triple's direction.
PREDICATE_SYNONYMS = {
    "works_for": "employed_by",
    "works_at": "employed_by",
    "employed_at": "employed_by",
    "employee_of": "employed_by",
    "is_employed_by": "employed_by",
    "is_member_of": "member_of",
    "member_of_the": "member_of",
    "founder_of": "founded",
    "co_founded": "founded",
    "cofounded": "founded",
    "established": "founded",
    "collaborated_with": "collaborates_with",
    "collaborates": "collaborates_with",
    "works_with": "collaborates_with",
    "partnered_with": "collaborates_with",
    "partners_with": "collaborates_with",
    "advised": "advises",
    "advisor_of": "advises",
    "adviser_of": "advises",
    "supervises": "advises",
    "supervised": "advises",
    "mentors": "advises",
    "is_funded_by": "funded_by",
    "financed_by": "funded_by",
    "backed_by": "funded_by",
    "sponsored_by": "funded_by",
    "affiliated": "affiliated_with",
    "affiliate_of": "affiliated_with",
    "is_affiliated_with": "affiliated_with",
}

DROP_REASONS = ("malformed", "literal_object", "off_whitelist_predicate",
                "type_top_invalid", "type_not_allowed")


class NetworkForbidden(OSError):
    """Raised by every socket connection attempt once forbid_network() ran."""


def forbid_network() -> None:
    """Refuse every outgoing connection from this process.

    The extractor subprocess (`claude`) is a separate process and keeps its
    own network; this process has nothing to connect to.
    """
    def refuse(*_args, **_kwargs):
        raise NetworkForbidden("pilot_extract opens no network connection "
                               "(it never calls the EpiGraph API)")

    socket.socket.connect = refuse
    socket.socket.connect_ex = refuse
    socket.create_connection = refuse
    socket.getaddrinfo = refuse


# --- whitelist ----------------------------------------------------------------

@dataclass(frozen=True)
class Predicate:
    name: str
    subject_types: frozenset
    object_types: frozenset
    same_type: bool
    symmetric: bool


def _bullet(section: str, label: str) -> str:
    """The text of the `- <label>:` bullet, continuation lines included."""
    m = re.search(rf"^- {label}:(.*(?:\n  +\S.*)*)", section, re.M)
    if not m:
        raise ValueError(f"PREDICATES.md: a predicate has no '{label}:' line")
    return m.group(1)


def _types_in(text: str) -> frozenset:
    return frozenset(t for t in re.findall(r"`([A-Za-z]+)`", text) if t in TYPE_TOP_VALUES)


def load_whitelist(path: Path = PREDICATES_MD) -> dict[str, Predicate]:
    """Parse the closed whitelist out of PREDICATES.md (its one copy)."""
    text = path.read_text(encoding="utf-8")
    start = text.index("\n## Predicates")
    end = text.index("\n## Not yet on the list")
    body = text[start:end]
    out: dict[str, Predicate] = {}
    for m in re.finditer(r"^### `([a-z_]+)`\n(.*?)(?=^### |\Z)", body, re.M | re.S):
        name, section = m.group(1), m.group(2)
        subject_line, object_line = _bullet(section, "Subject"), _bullet(section, "Object")
        out[name] = Predicate(
            name=name,
            subject_types=_types_in(subject_line),
            object_types=_types_in(object_line),
            same_type="SAME type" in object_line,
            symmetric=bool(re.search(r"^- Symmetric\.", section, re.M)),
        )
        if not out[name].subject_types or not out[name].object_types:
            raise ValueError(f"PREDICATES.md: {name} lists no subject or object type")
    if not out:
        raise ValueError("PREDICATES.md: no predicate found")
    return out


def canonical_predicate(raw: str) -> str:
    s = re.sub(r"[\s\-]+", "_", raw.strip().lower())
    s = re.sub(r"[^a-z_]", "", s).strip("_")
    return PREDICATE_SYNONYMS.get(s, s)


def check_triple(triple, whitelist: dict[str, Predicate]):
    """Apply PREDICATES.md's rejection rule. Returns (accepted, reason, predicate)."""
    if not isinstance(triple, dict):
        return False, "malformed", None
    subj, pred, obj = triple.get("subject"), triple.get("predicate"), triple.get("object")
    if (not isinstance(subj, dict) or not _nonempty(subj.get("name"))
            or not _nonempty(subj.get("type_top")) or not _nonempty(pred) or obj is None):
        return False, "malformed", None
    if not isinstance(obj, dict) or "literal" in obj:
        return False, "literal_object", None
    if not _nonempty(obj.get("name")) or not _nonempty(obj.get("type_top")):
        return False, "malformed", None
    canonical = canonical_predicate(pred)
    p = whitelist.get(canonical)
    if p is None:
        return False, "off_whitelist_predicate", None
    stype, otype = subj["type_top"], obj["type_top"]
    if stype not in TYPE_TOP_VALUES or otype not in TYPE_TOP_VALUES:
        return False, "type_top_invalid", None
    if stype not in p.subject_types or otype not in p.object_types:
        return False, "type_not_allowed", None
    if p.same_type and stype != otype:
        return False, "type_not_allowed", None
    return True, None, canonical


def _nonempty(v) -> bool:
    return isinstance(v, str) and bool(v.strip())


# --- entity resolution ----------------------------------------------------------

HONORIFICS = {"dr", "prof", "professor", "mr", "mrs", "ms", "mx", "sir", "dame"}
ORG_SUFFIXES = {"inc", "incorporated", "ltd", "limited", "llc", "corp", "corporation",
                "co", "gmbh", "plc", "ag", "sa"}
ACRONYM_STOPWORDS = {"of", "the", "and", "for", "de", "a", "an"}


def normalize_name(name: str) -> str:
    """NFKC, casefold, punctuation to spaces, leading honorifics and 'the' dropped."""
    s = unicodedata.normalize("NFKC", name).casefold()
    s = re.sub(r"[^\w\s]|_", " ", s)
    tokens = s.split()
    while tokens and (tokens[0] in HONORIFICS or tokens[0] == "the"):
        tokens = tokens[1:]
    return " ".join(tokens)


def _base_key(norm: str) -> str:
    tokens = norm.split()
    while len(tokens) > 1 and tokens[-1] in ORG_SUFFIXES:
        tokens = tokens[:-1]
    return " ".join(tokens)


def _initials(norm: str) -> str:
    tokens = [t for t in norm.split() if t not in ACRONYM_STOPWORDS]
    return "".join(t[0] for t in tokens) if len(tokens) >= 2 else ""


def _is_acronym(name: str) -> bool:
    letters = re.sub(r"[^A-Za-z]", "", name)
    return 2 <= len(letters) <= 6 and letters.isupper() and " " not in name.strip()


class EntityIndex:
    """A local, embedding-free entity index.

    Rules, in order: (1) exact name after normalize_name(); (2) the same name
    with trailing corporate suffixes removed; (3) an all-capitals acronym
    joins the ONE multi-word name whose initials it spells, and stays its own
    entity when it spells none or several. The result does not depend on the
    order the names arrive in: entity ids follow the sorted cluster keys.
    """

    def resolve_all(self, mentions) -> dict[str, str]:
        names = {}
        for name, _type in mentions:
            names.setdefault(name, normalize_name(name))
        # Rules 1 and 2: cluster by base key.
        clusters: dict[str, set[str]] = defaultdict(set)
        acronyms = {}
        for name, norm in names.items():
            if _is_acronym(name):
                acronyms[name] = norm
            else:
                clusters[_base_key(norm)].add(norm)
        # Rule 3: a unique initials match.
        by_initials: dict[str, set[str]] = defaultdict(set)
        for key, norms in clusters.items():
            for norm in norms:
                if _initials(norm):
                    by_initials[_initials(norm)].add(key)
        norm_to_key = {norm: key for key, norms in clusters.items() for norm in norms}
        for name, norm in acronyms.items():
            if norm in norm_to_key:
                continue
            hits = by_initials.get(norm.replace(" ", ""), set())
            if len(hits) == 1:
                key = next(iter(hits))
            else:
                key = "acronym:" + norm
            clusters[key].add(norm)
            norm_to_key[norm] = key
        ids = {key: f"E{i:05d}" for i, key in enumerate(sorted(clusters), start=1)}
        return {name: ids[norm_to_key[norm]] for name, norm in names.items()}


def triple_key(subject_id: str, predicate: str, object_id: str, whitelist) -> tuple:
    """A symmetric predicate's triple is written once, in entity-id order."""
    p = whitelist[predicate]
    if p.symmetric and object_id < subject_id:
        subject_id, object_id = object_id, subject_id
    return (subject_id, predicate, object_id)


# --- prompt and extractor -----------------------------------------------------------

PROMPT_TEMPLATE = """You extract relations between named entities from one claim.

Use ONLY these predicates. Each line is: predicate (allowed subject types -> allowed object types).
{predicates}

Every subject and object needs a type_top, one of: {types}.
Direction is always subject -> object, and the predicate name reads in that direction.
If the claim states no relation on this list, return no triple. Never invent a predicate.
An object that is a number, date or measurement is a literal: give it as {{"literal": <value>}}.
For each triple, "span" is the exact substring of the claim that states it.

Answer with one JSON object and nothing else:
{{"triples": [{{"subject": {{"name": "...", "type_top": "..."}}, "predicate": "...",
"object": {{"name": "...", "type_top": "..."}}, "span": "..."}}]}}

CLAIM:
"""


def render_prompt_header(whitelist: dict[str, Predicate]) -> str:
    lines = []
    for p in whitelist.values():
        obj = "same type as subject" if p.same_type else " | ".join(sorted(p.object_types))
        sym = "; symmetric" if p.symmetric else ""
        lines.append(f"- {p.name} ({' | '.join(sorted(p.subject_types))} -> {obj}{sym})")
    return PROMPT_TEMPLATE.format(predicates="\n".join(lines),
                                  types=", ".join(sorted(TYPE_TOP_VALUES)))


def prompt_version(whitelist: dict[str, Predicate]) -> str:
    material = render_prompt_header(whitelist) + json.dumps(PREDICATE_SYNONYMS, sort_keys=True)
    return f"{PROMPT_VERSION}+{hashlib.sha256(material.encode()).hexdigest()[:12]}"


def make_extractor(args):
    if args.extractor_command:
        argv = shlex.split(args.extractor_command)

        def run_command(prompt: str) -> str:
            proc = subprocess.run(argv, input=prompt, capture_output=True, text=True,
                                  timeout=args.timeout)
            if proc.returncode != 0:
                raise RuntimeError(f"extractor command exited {proc.returncode}")
            return proc.stdout
        return run_command

    sys.path.insert(0, str(SCRIPTS_LIB))
    from claude_cli import NO_TOOLS_ARGS, claude_cli_call

    def run_cli(prompt: str) -> str:
        return asyncio.run(claude_cli_call(prompt, timeout_secs=args.timeout,
                                           model=args.model, extra_args=NO_TOOLS_ARGS))
    return run_cli


def parse_answer(text: str):
    """The triples list from the model's answer, or None when it is not JSON of that shape."""
    s = text.strip()
    s = re.sub(r"^```(?:json)?\s*", "", s)
    s = re.sub(r"\s*```$", "", s)
    start = s.find("{")
    if start < 0:
        return None
    try:
        value, _ = json.JSONDecoder().raw_decode(s[start:])
    except json.JSONDecodeError:
        return None
    triples = value.get("triples") if isinstance(value, dict) else None
    return triples if isinstance(triples, list) else None


# --- corpus -----------------------------------------------------------------------------

def load_corpus(path: str) -> list[dict]:
    rows, seen = [], set()
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            if not line.strip():
                continue
            row = json.loads(line)
            cid, text = row.get("id"), row.get("text")
            if not isinstance(cid, str) or not cid or not _nonempty(text):
                raise ValueError(f"corpus line {lineno}: needs a string 'id' and 'text'")
            if cid in seen:
                raise ValueError(f"corpus line {lineno}: duplicate id")
            seen.add(cid)
            restates = row.get("restates") or []
            if isinstance(restates, str):
                restates = [restates]
            rows.append({"id": cid, "text": text, "restates": list(restates)})
    for row in rows:
        for target in row["restates"]:
            if target not in seen:
                raise ValueError("corpus: a 'restates' id names no line")
            if target == row["id"]:
                raise ValueError("corpus: a line restates itself")
    return rows


def restatement_pairs(corpus, present) -> list[tuple[str, str]]:
    """The corpus's G1 pairs, each UNORDERED pair once.

    A pair listed in both directions (A restates B, B restates A) or a
    duplicated id in one `restates` list counts once; a self-pair never
    counts. Both ids must be in `present`.
    """
    pairs = set()
    for row in corpus:
        for target in row["restates"]:
            if target != row["id"] and row["id"] in present and target in present:
                pairs.add(tuple(sorted((row["id"], target))))
    return sorted(pairs)


# --- measurement --------------------------------------------------------------------------

def _share(n: int, d: int) -> float:
    return n / d if d else 0.0


def _type_census(mentions) -> dict:
    """G3 over these mentions; `pass` needs at least one surface form."""
    types_by_form: dict[str, set[str]] = defaultdict(set)
    invalid = 0
    for name, type_top in mentions:
        types_by_form[normalize_name(name)].add(type_top)
        if type_top not in TYPE_TOP_VALUES:
            invalid += 1
    one = sum(1 for ts in types_by_form.values() if len(ts) == 1)
    return {
        "mentions": len(mentions),
        "surface_forms": len(types_by_form),
        "surface_forms_with_one_type": one,
        "share_one_type": _share(one, len(types_by_form)),
        "mentions_with_invalid_type_top": invalid,
        "pass": bool(types_by_form) and invalid == 0 and one == len(types_by_form),
    }


def measure(corpus, per_claim, whitelist, entity_ids, failures=0,
            g2_min_on_whitelist_share=DEFAULT_G2_MIN_ON_WHITELIST_SHARE,
            max_extractor_failure_share=DEFAULT_MAX_EXTRACTOR_FAILURE_SHARE) -> dict:
    raw = [t for c in per_claim for t in c["raw"]]
    drops = Counter(d["reason"] for c in per_claim for d in c["dropped"])
    accepted = [a for c in per_claim for a in c["accepted"]]
    on_list = sum(
        1 for t in raw
        if isinstance(t, dict) and _nonempty(t.get("predicate"))
        and canonical_predicate(t["predicate"]) in whitelist
    )
    raw_preds = {t["predicate"].strip() for t in raw
                 if isinstance(t, dict) and _nonempty(t.get("predicate"))}
    g2 = {
        "raw_triples": len(raw),
        "distinct_raw_predicates": len(raw_preds),
        "on_whitelist_share": _share(on_list, len(raw)),
        "accepted_triples": len(accepted),
        "accepted_share": _share(len(accepted), len(raw)),
        "dropped": dict(drops),
        "distinct_accepted_predicates": len({a["predicate"] for a in accepted}),
        "accepted_predicates_off_whitelist": sum(1 for a in accepted
                                                 if a["predicate"] not in whitelist),
        "baseline": G2_BASELINE,
    }
    failure_share = _share(failures, len(corpus))
    run = {
        "extractor_failure_share": failure_share,
        "max_extractor_failure_share": max_extractor_failure_share,
        "valid": bool(corpus) and failure_share <= max_extractor_failure_share,
    }
    g2["min_on_whitelist_share"] = g2_min_on_whitelist_share
    g2["pass"] = (run["valid"] and g2["accepted_triples"] > 0
                  and g2["accepted_predicates_off_whitelist"] == 0
                  and g2["on_whitelist_share"] >= g2_min_on_whitelist_share)

    raw_mentions = []
    for c in per_claim:
        for item in c["accepted_raw"] + [d["triple"] for d in c["dropped"]
                                         if d["reason"] != "malformed"]:
            raw_mentions.append((item["subject"]["name"], item["subject"]["type_top"]))
            obj = item.get("object")
            if isinstance(obj, dict) and _nonempty(obj.get("name")) and "literal" not in obj:
                raw_mentions.append((obj["name"], obj.get("type_top", "")))
    accepted_mentions = [(t["subject"]["name"], t["subject"]["type_top"])
                         for c in per_claim for t in c["accepted_raw"]]
    accepted_mentions += [(t["object"]["name"], t["object"]["type_top"])
                          for c in per_claim for t in c["accepted_raw"]]
    g3 = _type_census(raw_mentions)
    g3["pass"] = run["valid"] and g3["pass"]
    g3["accepted"] = _type_census(accepted_mentions)

    by_id = {c["claim_id"]: c for c in per_claim}
    pairs = restatement_pairs(corpus, by_id)
    both = same_ents = same_triples = 0
    for a, b in pairs:
        ea = {e for t in by_id[a]["accepted"] for e in (t["subject"], t["object"])}
        eb = {e for t in by_id[b]["accepted"] for e in (t["subject"], t["object"])}
        if ea and eb:
            both += 1
            same_ents += ea == eb
            ta = {tuple(t["key"]) for t in by_id[a]["accepted"]}
            tb = {tuple(t["key"]) for t in by_id[b]["accepted"]}
            same_triples += ta == tb
    g1 = {
        "restatement_pairs": len(pairs),
        "pairs_with_triples_on_both_sides": both,
        "same_entity_set": same_ents,
        "same_triple_set": same_triples,
        "share_same_entities": _share(same_ents, len(pairs)),
        "share_same_entities_among_pairs_with_triples": _share(same_ents, both),
        "share_same_triples": _share(same_triples, len(pairs)),
        "baseline_share": G1_BASELINE_SHARE,
    }

    spans = [a for a in accepted if a.get("span_in_text")]
    return {
        "run": run,
        "G1": g1,
        "G2": g2,
        "G3": g3,
        "whitelist_size": len(whitelist),
        "entities": len(set(entity_ids.values())),
        "distinct_accepted_triples": len({tuple(a["key"]) for a in accepted}),
        "accepted_with_verified_span_share": _share(len(spans), len(accepted)),
    }


def aggregate_markdown(report: dict) -> str:
    g1, g2, g3 = report["G1"], report["G2"], report["G3"]
    pct = lambda x: f"{100 * x:.2f}%"  # noqa: E731
    return "\n".join([
        "| Field | Value |",
        "|---|---|",
        f"| Prompt version | `{report['prompt_version']}` |",
        f"| Extractor | {report['extractor']} (model `{report['model']}`) |",
        f"| Corpus size (claims) | {report['corpus_size']} |",
        f"| Corpus sha256 | `{report['corpus_sha256'][:16]}` |",
        f"| Claims extracted / extractor failures | {report['claims_extracted']} / "
        f"{report['extractor_failures']} |",
        f"| Run valid (failure share {pct(report['run']['extractor_failure_share'])} "
        f"<= {pct(report['run']['max_extractor_failure_share'])}) | "
        f"{'yes' if report['run']['valid'] else 'NO'} |",
        f"| G2 pass (threshold: on-whitelist share >= "
        f"{pct(g2['min_on_whitelist_share'])}) | {'yes' if g2['pass'] else 'no'} |",
        f"| G3 pass | {'yes' if g3['pass'] else 'no'} |",
        "",
        "| Gate | Measure | Result | Baseline |",
        "|---|---|---|---|",
        f"| G2 | triples extracted | {g2['raw_triples']} | {G2_BASELINE['triples']} |",
        f"| G2 | distinct predicates extracted | {g2['distinct_raw_predicates']} | "
        f"{G2_BASELINE['distinct_predicates']} |",
        f"| G2 | share of triples on the whitelist (after canonicalizing) | "
        f"{pct(g2['on_whitelist_share'])} | n/a (the baseline had no whitelist; at most "
        f"{report['whitelist_size']} of its {G2_BASELINE['distinct_predicates']} distinct "
        f"predicates could be on it) |",
        f"| G2 | triples kept / dropped per reason | {g2['accepted_triples']} / "
        f"{json.dumps(g2['dropped'], sort_keys=True)} | n/a |",
        f"| G2 | kept triples off the whitelist | {g2['accepted_predicates_off_whitelist']} | n/a |",
        f"| G3 | surface forms with one type (all extracted) | "
        f"{g3['surface_forms_with_one_type']} / {g3['surface_forms']} "
        f"({pct(g3['share_one_type'])}) | n/a |",
        f"| G3 | mentions with a type_top outside the CHECK | "
        f"{g3['mentions_with_invalid_type_top']} | n/a |",
        f"| G3 | surface forms with one type (kept triples) | "
        f"{g3['accepted']['surface_forms_with_one_type']} / {g3['accepted']['surface_forms']} | n/a |",
        f"| G1 | restatement pairs resolving to the same entities | {g1['same_entity_set']} / "
        f"{g1['restatement_pairs']} ({pct(g1['share_same_entities'])}) | "
        f"{pct(G1_BASELINE_SHARE)} |",
        f"| G1 | ... among pairs with kept triples on both sides | "
        f"{g1['same_entity_set']} / {g1['pairs_with_triples_on_both_sides']} "
        f"({pct(g1['share_same_entities_among_pairs_with_triples'])}) | n/a |",
        f"| G1 | restatement pairs with the same triples | {g1['same_triple_set']} / "
        f"{g1['restatement_pairs']} ({pct(g1['share_same_triples'])}) | n/a |",
        f"| - | entities / distinct kept triples | {report['entities']} / "
        f"{report['distinct_accepted_triples']} | n/a |",
        "",
    ])


# --- main -----------------------------------------------------------------------------------

def repo_root() -> Path | None:
    for d in [HERE, *HERE.parents]:
        if (d / ".git").exists():
            return d
    return None


def parse_args(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--corpus", required=True, help="corpus JSONL (see the module docstring)")
    ap.add_argument("--out", required=True, help="output directory, outside the repository")
    ap.add_argument("--model", default=DEFAULT_MODEL, help="model for `claude -p`")
    ap.add_argument("--extractor-command", default="",
                    help="replace `claude -p`: prompt on stdin, answer on stdout")
    ap.add_argument("--timeout", type=int, default=180, help="seconds per extractor call")
    ap.add_argument("--retries", type=int, default=1, help="extra tries per claim")
    ap.add_argument("--limit", type=int, default=0, help="only the first N claims (0: all)")
    ap.add_argument("--g2-min-on-whitelist-share", type=float,
                    default=DEFAULT_G2_MIN_ON_WHITELIST_SHARE,
                    help="G2 passes only when at least this share of extracted triples "
                         "has an on-whitelist predicate")
    ap.add_argument("--max-extractor-failure-share", type=float,
                    default=DEFAULT_MAX_EXTRACTOR_FAILURE_SHARE,
                    help="a run with more failed claims than this share is not valid "
                         "(G2 and G3 fail)")
    return ap.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    forbid_network()

    out = Path(args.out).expanduser().resolve()
    root = repo_root()
    if root is not None and (out == root or root in out.parents):
        print("pilot_extract: --out is inside the repository; raw triples and entity "
              "names must stay outside it", file=sys.stderr)
        return 2
    try:
        corpus = load_corpus(args.corpus)
    except (OSError, ValueError) as exc:
        print(f"pilot_extract: {exc}", file=sys.stderr)
        return 2
    if args.limit > 0:
        corpus = corpus[: args.limit]
        kept = {row["id"] for row in corpus}
        for row in corpus:
            row["restates"] = [r for r in row["restates"] if r in kept]

    whitelist = load_whitelist()
    header = render_prompt_header(whitelist)
    extract = make_extractor(args)

    per_claim, failures = [], 0
    for row in corpus:
        triples, error = None, None
        for _ in range(1 + max(args.retries, 0)):
            try:
                triples = parse_answer(extract(header + row["text"] + "\n"))
                error = None if triples is not None else "unparseable answer"
            except Exception as exc:  # noqa: BLE001 - counted, never fatal
                error = type(exc).__name__
            if triples is not None:
                break
        if triples is None:
            failures += 1
            triples = []
        entry = {"claim_id": row["id"], "raw": triples, "accepted_raw": [], "accepted": [],
                 "dropped": [], "error": error}
        for t in triples:
            ok, reason, canonical = check_triple(t, whitelist)
            if ok:
                entry["accepted_raw"].append(dict(t, predicate=canonical))
            else:
                entry["dropped"].append({"reason": reason, "triple": t})
        per_claim.append(entry)

    mentions = [(t[side]["name"], t[side]["type_top"])
                for c in per_claim for t in c["accepted_raw"] for side in ("subject", "object")]
    entity_ids = EntityIndex().resolve_all(mentions)
    for c, row in zip(per_claim, corpus):
        for t in c["accepted_raw"]:
            sid, oid = entity_ids[t["subject"]["name"]], entity_ids[t["object"]["name"]]
            span = t.get("span")
            c["accepted"].append({
                "subject": sid, "predicate": t["predicate"], "object": oid,
                "key": list(triple_key(sid, t["predicate"], oid, whitelist)),
                "span": span,
                "span_in_text": _nonempty(span) and span in row["text"],
            })

    report = {
        "prompt_version": prompt_version(whitelist),
        "extractor": "command" if args.extractor_command else "claude-cli",
        "model": "n/a" if args.extractor_command else args.model,
        "corpus_size": len(corpus),
        "corpus_sha256": hashlib.sha256(Path(args.corpus).read_bytes()).hexdigest(),
        "claims_extracted": len(corpus) - failures,
        "extractor_failures": failures,
        **measure(corpus, per_claim, whitelist, entity_ids, failures,
                  args.g2_min_on_whitelist_share, args.max_extractor_failure_share),
    }

    entities: dict[str, dict] = {}
    for name, type_top in mentions:
        e = entities.setdefault(entity_ids[name], {"names": [], "types": []})
        if name not in e["names"]:
            e["names"].append(name)
        if type_top not in e["types"]:
            e["types"].append(type_top)

    out.mkdir(parents=True, exist_ok=True)
    with open(out / "triples.jsonl", "w", encoding="utf-8") as f:
        for c in per_claim:
            f.write(json.dumps({k: c[k] for k in ("claim_id", "raw", "accepted", "dropped",
                                                  "error")}, ensure_ascii=False) + "\n")
    (out / "entities.json").write_text(json.dumps(entities, indent=2, ensure_ascii=False,
                                                  sort_keys=True), encoding="utf-8")
    (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True),
                                     encoding="utf-8")
    (out / "aggregate.md").write_text(aggregate_markdown(report), encoding="utf-8")
    print(f"pilot_extract: {len(corpus)} claims, {report['G2']['accepted_triples']} triples "
          f"kept; aggregate in {out / 'aggregate.md'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
