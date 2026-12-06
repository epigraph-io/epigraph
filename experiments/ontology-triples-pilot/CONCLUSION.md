# Ontology-aligned triples pilot: offline gate run (G1-G3)

Status: **pending run.** The extractor, its whitelist and its offline tests
are in this directory. No corpus run has been recorded yet, so every result
below reads "pending" and there is no recommendation. Backlog 3592c900 (split
2/2 of d2b1de93) stays open until this file carries a real run's numbers.

## What runs

`pilot_extract.py` reads a corpus of claims (JSON Lines: `id`, `text`, and
an optional `restates` naming the line a claim rewords). For each claim it asks
`claude -p` for triples under the closed whitelist in `PREDICATES.md`. The
CLI runs with no tools and no MCP server. The script then drops every triple
that breaks the whitelist's rejection rule and resolves the surviving
entities in a local index: exact name after normalisation, then trailing
corporate suffixes, then a unique-acronym rule, with no embeddings. It
measures:

- G2: the share of extracted triples whose predicate, once canonicalised, is
  on the whitelist, with the drops counted per reason.
- G3: every `type_top` is one of the 14 CHECK values, and each surface form
  gets one type.
- G1: the share of restatement pairs whose two claims resolve to the same
  entities.

The script never calls the EpiGraph API. It imports no HTTP client, and it
refuses every socket connection in its own process. Raw triples, entity
names and claim text are written only to `--out`, and the script refuses an
`--out` inside the repository. Only the aggregate numbers (`aggregate.md`,
`report.json`) are copied here.

```bash
python3 experiments/ontology-triples-pilot/pilot_extract.py \
  --corpus <corpus.jsonl outside the repository> --out <dir outside the repository>
# then copy <out>/aggregate.md into "Results" below
```

Offline tests (a 5-line synthetic corpus and a fake extractor; no CLI, no
network):

```bash
python3 -m unittest discover -s experiments/ontology-triples-pilot/tests
```

## Run record

| Field | Value |
|---|---|
| Date | pending |
| Prompt version | pending (`report.json` `prompt_version`, e.g. `pilot-v1+<hash>`) |
| Extractor and model | pending |
| Corpus size (claims) | pending |
| Restatement pairs in the corpus | pending |
| Corpus sha256 (first 16) | pending |

## Results

| Gate | Measure | Result | Baseline |
|---|---|---|---|
| G2 | distinct predicates extracted / triples extracted | pending | 309 / 434 (free-text predicates) |
| G2 | share of extracted triples on the whitelist | pending | n/a |
| G2 | triples kept; dropped per reason | pending | n/a |
| G3 | mentions with a `type_top` outside the CHECK | pending | n/a |
| G3 | surface forms with exactly one type | pending | n/a |
| G1 | restatement pairs resolving to the same entities | pending | 0.20% |
| G1 | restatement pairs with the same triples | pending | n/a |

## Recommendation for the next gates (G4-G10)

Pending the run. Record go or no-go here, with the numbers it rests on.
- Go: G2 and G3 pass, and G1 beats its baseline by a margin the corpus size
  supports.
- No-go: name the failing gate and its mechanism.

Do not quote claim text, entity names or triples in this file. The
repository is public, and the corpus stays outside it.
