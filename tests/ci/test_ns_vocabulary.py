"""The record vocabulary under ns/: its JSON-LD context, JSON Schema and SHACL
shapes agree with each other and accept and refuse the records they should.

Every sample goes through real processors: rdflib expands it with the context,
pyshacl validates the graph, jsonschema validates the document.

crates/epigraph-engine/tests/ns_vocabulary.rs holds schema.json (its fields,
bounds and `x-epigraph-relations` table) to the columns and the relation
registry. This file holds the shapes and the context to schema.json.
"""

import copy
import json
from importlib.resources import files
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from pyshacl import validate
from rdflib import RDF, SH, XSD, Graph, Literal, Namespace, URIRef
from rdflib.collection import Collection

V0 = Path(__file__).resolve().parents[2] / "ns" / "rr" / "v0"
RR = Namespace("https://w3id.org/epigraph/ns/rr#")
SHAPE = Namespace("https://w3id.org/epigraph/ns/rr/v0/shapes.ttl#")
CONTEXT = json.loads((V0 / "context.jsonld").read_text())["@context"]
SCHEMA = json.loads((V0 / "schema.json").read_text())
DEFS = SCHEMA["$defs"]
SHACL_OF_SHACL = Graph().parse(files("pyshacl") / "assets" / "shacl-shacl.ttl", format="turtle")
SHAPES = Graph().parse(V0 / "shapes.ttl", format="turtle")

BELIEF = {"truth_value", "belief", "plausibility", "pignistic_prob"}
RELATIONS = {n: e for n, e in SCHEMA["x-epigraph-relations"].items() if n != "$comment"}
KINDS = {name for name, d in DEFS.items() if "x-epigraph-table" in d}
NON_CLAIMS = sorted(KINDS - {"Claim", "Request"})
T = "2026-01-02T03:04:05Z"


def rec(kind, n):
    return f"https://example.org/r/{kind}/{n}"


CLAIM = {
    "@id": rec("claim", 1), "@type": "Claim", "content": "Water boils at 100 C at 1 atm.",
    "content_hash": "ab" * 32, "truth_value": 1, "belief": 0.4, "plausibility": 0.9,
    "pignistic_prob": 0.65, "agent_id": rec("agent", 1), "labels": [], "is_current": True,
    "supersedes": rec("claim", 2), "supports": [rec("claim", 3)], "created_at": T, "updated_at": T,
}
SAMPLES = {
    "Claim": CLAIM,
    "Request": {**CLAIM, "@type": ["Claim", "Request"], "labels": ["request"]},
    "Run": {
        "@id": rec("run", 1), "@type": "Run", "hypothesis_id": rec("claim", 1),
        "created_by": rec("agent", 1), "status": "complete", "started_at": T, "completed_at": T,
        "created_at": T, "used": [rec("artifact", 1), rec("agent", 2)],
        "tests_hypothesis": [rec("claim", 1)], "associated_with": [rec("agent", 1)],
        "generated": [rec("artifact", 2)],
    },
    "Protocol": {
        "@id": rec("protocol", 1), "@type": "Protocol", "canonical_name": "anneal",
        "generation": 2, "goal": "Anneal the sample.", "parent_id": rec("protocol", 0),
        "created_at": T, "retired_at": T,
    },
    "Artifact": {
        "@id": rec("artifact", 1), "@type": "Artifact", "name": "scan.csv",
        "artifact_type": "generic", "source_url": "scans/scan.csv", "content_hash": "00ff",
        "agent_id": rec("agent", 1), "created_at": T, "based_on": [rec("artifact", 2)],
    },
    "Source": {
        "@id": rec("source", 1), "@type": "Source", "doi": "10.1000/xyz", "title": "On boiling",
        "journal": "J. Boil.", "licence": "CC-BY-4.0", "created_at": T,
    },
    "Instrument": {
        "@id": rec("agent", 2), "@type": "Instrument", "display_name": "Microscope 1",
        "labels": ["instrument"], "created_at": T, "updated_at": T,
    },
}


def schema_ok(record):
    return Draft202012Validator(SCHEMA).is_valid(record)


def graph(*records):
    doc = {"@context": CONTEXT, "@graph": list(records)}
    return Graph().parse(data=json.dumps(doc), format="json-ld")


def shacl(*records):
    """(conforms, report text)."""
    conforms, _, text = validate(graph(*records), shacl_graph=SHAPES)
    return conforms, text


def edited(kind, drop=(), **changes):
    record = copy.deepcopy(SAMPLES[kind])
    record.update(changes)
    for key in drop:
        del record[key]
    return record


def fields(kind):
    return {p: s for p, s in DEFS[kind]["properties"].items() if not p.startswith("@")}


def shape_properties(kind):
    """{field: its property shape} of a kind's node shape."""
    return {
        str(SHAPES.value(p, SH.path)).removeprefix(str(RR)): p
        for p in SHAPES.objects(SHAPE[kind], SH.property)
    }


def limits(schema):
    """The JSON Schema keywords that limit a property, `$ref`s followed."""
    merged = {k: v for k, v in schema.items() if k not in {"$ref", "allOf", "$comment"}}
    for part in [schema] * ("$ref" in schema) + schema.get("allOf", []):
        merged |= limits(DEFS[part["$ref"].removeprefix("#/$defs/")])
    return merged


def shape_limits(schema):
    """The SHACL constraints that say what a property's JSON Schema says."""
    refs, keywords = json.dumps(schema), limits(schema)
    expected = {}
    if "#/$defs/reference" in refs:
        return expected  # IRIs: the tests of the ends below
    if "#/$defs/timestamp" in refs:
        return {SH.datatype: XSD.dateTime}  # the datatype has the form
    if "enum" in keywords:
        return {SH["in"]: keywords["enum"]}
    kind = keywords.pop("type")
    if kind == "array":
        kind = keywords.pop("items")["type"]
        if "contains" in keywords:
            expected[SH.hasValue] = keywords.pop("contains")["const"]
    types = {"string": XSD.string, "number": XSD.double, "integer": XSD.integer, "boolean": XSD.boolean}
    expected[SH.datatype] = types[kind]
    names = {"pattern": SH.pattern, "minimum": SH.minInclusive, "maximum": SH.maxInclusive}
    # A keyword with no SHACL counterpart here is a KeyError: add it to both.
    return expected | {names[k]: v for k, v in keywords.items()}


def is_list(schema):
    refs = json.dumps(schema)
    return "#/$defs/labels" in refs or "#/$defs/references" in refs


def test_the_schema_and_the_shapes_are_themselves_valid():
    Draft202012Validator.check_schema(SCHEMA)
    conforms, _, text = validate(SHAPES, shacl_graph=SHACL_OF_SHACL)
    assert conforms, text


def test_the_samples_cover_every_kind_and_every_field():
    assert set(SAMPLES) == KINDS
    relations = {"contradicts", "corroborates", "elaborates", "generalizes", "refutes", "specializes"}
    for kind in KINDS - {"Request"}:
        missing = set(fields(kind)) - set(SAMPLES[kind])
        assert missing <= relations, (kind, missing)


@pytest.mark.parametrize("kind", sorted(SAMPLES))
def test_a_well_formed_record_is_accepted(kind):
    assert schema_ok(SAMPLES[kind]), list(Draft202012Validator(SCHEMA).iter_errors(SAMPLES[kind]))
    conforms, text = shacl(SAMPLES[kind])
    assert conforms, text
    # The shapes really looked at it: its type is a target class.
    node = URIRef(SAMPLES[kind]["@id"])
    assert (node, RDF.type, RR[kind]) in graph(SAMPLES[kind])
    assert (SHAPE[kind], SH.targetClass, RR[kind]) in SHAPES


def test_the_samples_are_accepted_together():
    conforms, text = shacl(*(SAMPLES[k] for k in sorted(KINDS - {"Request"})))
    assert conforms, text


@pytest.mark.parametrize("kind", sorted(KINDS - {"Request"}))
def test_schema_shapes_and_context_describe_the_same_fields(kind):
    schema, shapes = fields(kind), shape_properties(kind)
    assert set(schema) == set(shapes)
    required = set(DEFS[kind]["required"]) - {"@id", "@type"}
    for name, prop in shapes.items():
        term = CONTEXT[name]
        assert term["@id"] == f"rr:{name}"
        assert (term.get("@container") == "@set") == is_list(schema[name]), name
        # An empty list leaves no triple, so SHACL cannot require a list.
        minimum = SHAPES.value(prop, SH.minCount)
        assert (minimum == Literal(1)) == (name in required and not is_list(schema[name])), name
        assert (SHAPES.value(prop, SH.maxCount) == Literal(1)) == (not is_list(schema[name])), name
        datatype = SHAPES.value(prop, SH.datatype)
        # An RDF plain literal is an xsd:string, so a string needs no coercion.
        if datatype == XSD.string:
            assert "@type" not in term, name
        elif datatype is not None:
            assert term["@type"] == str(datatype).replace(str(XSD), "xsd:"), name
        elif SHAPES.value(prop, SH["in"]) is not None:
            values = [str(v) for v in Collection(SHAPES, SHAPES.value(prop, SH["in"]))]
            assert values == schema[name]["enum"]
            assert "@type" not in term, name
        else:
            assert term["@type"] == "@id", name


@pytest.mark.parametrize("kind", sorted(KINDS - {"Request"}))
def test_the_shapes_have_the_schemas_bounds_and_no_others(kind):
    # Compared elsewhere: the cardinality above, the ends of references below,
    # belief <= plausibility (which JSON Schema cannot say) in its own test.
    elsewhere = {SH.path, SH.minCount, SH.maxCount, SH.node, SH.nodeKind, SH.lessThanOrEquals}
    for name, prop in shape_properties(kind).items():
        found = {}
        for constraint, value in SHAPES.predicate_objects(prop):
            if constraint in elsewhere:
                continue
            assert constraint not in found, (name, constraint)
            if constraint == SH["in"]:
                value = [v.toPython() for v in Collection(SHAPES, value)]
            found[constraint] = value.toPython() if isinstance(value, Literal) else value
        assert found == shape_limits(fields(kind)[name]), name


def test_the_context_declares_nothing_else():
    described = {f for k in KINDS for f in fields(k)}
    prefixes = {"rr", "prov", "xsd"}
    assert {t for t in CONTEXT if not t.startswith("@")} == described | KINDS | prefixes
    for kind in KINDS:
        assert CONTEXT[kind] == f"rr:{kind}"


@pytest.mark.parametrize("kind", sorted(SAMPLES))
def test_every_required_field_is_required(kind):
    required = set(DEFS["Claim" if kind == "Request" else kind]["required"])
    for name in required - {"@type"}:
        assert not schema_ok(edited(kind, drop=[name])), name
        if name != "@id" and not is_list(DEFS["Claim" if kind == "Request" else kind]["properties"][name]):
            assert not shacl(edited(kind, drop=[name]))[0], name


@pytest.mark.parametrize("kind", NON_CLAIMS)
@pytest.mark.parametrize("field", sorted(BELIEF))
def test_only_claims_carry_belief(kind, field):
    record = edited(kind, **{field: 0.5})
    assert not schema_ok(record)
    assert not shacl(record)[0]


@pytest.mark.parametrize(
    "record",
    [
        edited("Claim", truth_value=1.1),
        edited("Claim", belief=-0.1),
        edited("Claim", content="  "),
        edited("Claim", content_hash="AB" * 32),
        edited("Claim", content_hash="ab"),
        edited("Claim", created_at="yesterday"),
        edited("Claim", is_current="maybe"),
        edited("Request", labels=["backlog"]),
        edited("Run", status="paused"),
        edited("Protocol", generation=1.5),
        edited("Artifact", content_hash="xyz"),
        edited("Source", title=["a", "b"]),
        edited("Source", licence=""),
        edited("Source", licence=" CC-BY "),
        edited("Source", licence="CC-BY "),
        edited("Instrument", labels=["person"]),
        edited("Instrument", display_name=" "),
    ],
    ids=lambda r: f"{r['@type']}",
)
def test_a_bad_value_is_refused_by_both(record):
    assert not schema_ok(record)
    assert not shacl(record)[0]


@pytest.mark.parametrize(
    "record",
    [
        edited("Claim", pignistic_prob=1.5),
        edited("Claim", pignistic_prob=-0.5),
        edited("Claim", truth_value=0, belief=0, plausibility=1),
        edited("Artifact", content_hash=""),
        edited("Source", licence="X"),
        edited("Source", licence="All rights reserved"),
        edited("Source", title=""),
    ],
    ids=lambda r: f"{r['@type']}",
)
def test_a_value_the_column_can_hold_is_accepted_by_both(record):
    assert schema_ok(record)
    conforms, text = shacl(record)
    assert conforms, text


# What ns/README.md says each file misses on its own.
@pytest.mark.parametrize(
    "record",
    [
        edited("Claim", drop=["@type"]),
        edited("Claim", **{"@type": "claim"}),
        edited("Claim", supersedes=None),
        edited("Claim", drop=["labels"]),
        edited("Claim", agent_id="not-an-iri"),
        edited("Claim", truth_value="0.5"),
    ],
    ids=["untyped", "misspelt-type", "null", "no-labels", "relative-iri", "number-as-text"],
)
def test_only_the_schema_refuses(record):
    assert not schema_ok(record)
    assert shacl(record)[0]


@pytest.mark.parametrize(
    "record",
    [
        edited("Claim", tests_hypothesis=[rec("claim", 2)]),
        edited("Claim", belief=0.95, plausibility=0.9),
        edited("Run", **{"rr:truth_value": 0.5}),
        edited("Run", **{str(RR.truth_value): 0.5}),
        edited("Claim", created_at="2026-13-45T03:04:05Z"),
    ],
    ids=["wrong-subject", "belief-above-plausibility", "prefixed-belief", "full-iri-belief", "impossible-date"],
)
def test_only_the_shapes_refuse(record):
    assert schema_ok(record)
    assert not shacl(record)[0]


def test_an_unknown_kind_and_a_null_are_refused_by_the_schema():
    assert not schema_ok(edited("Claim", **{"@type": "Question"}))
    assert not schema_ok(edited("Claim", supersedes=None))
    assert not schema_ok(edited("Claim", agent_id="not an iri"))


def test_a_request_must_also_be_typed_a_claim():
    record = edited("Request", **{"@type": "Request"})
    assert not schema_ok(record)
    assert not shacl(record)[0]


def test_an_undescribed_property_is_not_an_error():
    record = edited("Claim", note="kept")
    assert schema_ok(record)
    assert shacl(record)[0]
    assert (URIRef(CLAIM["@id"]), RR.note, Literal("kept")) in graph(record)


def test_belief_does_not_exceed_plausibility():
    assert not shacl(edited("Claim", belief=0.95, plausibility=0.9))[0]


def test_an_integer_belief_is_a_double():
    value = graph(CLAIM).value(URIRef(CLAIM["@id"]), RR.truth_value)
    assert value.datatype == XSD.double and float(value) == 1.0


# (record, field, the kinds its value may be described as) of the columns that
# name a record.
RANGES = [
    ("Claim", "supersedes", {"Claim"}),
    ("Claim", "agent_id", {"Instrument"}),
    ("Run", "hypothesis_id", {"Claim"}),
    ("Run", "created_by", {"Instrument"}),
    ("Protocol", "parent_id", {"Protocol"}),
    ("Artifact", "agent_id", {"Instrument"}),
]


@pytest.mark.parametrize("kind,field,allowed", RANGES, ids=lambda v: v if isinstance(v, str) else "")
def test_a_column_names_a_record_of_the_right_kind(kind, field, allowed):
    for other in sorted(KINDS - {"Request"}):
        target = edited(other, **{"@id": rec("other", 9)})
        source = edited(kind, **{"@id": rec("source-record", 9), field: target["@id"]})
        conforms, text = shacl(source, target)
        assert conforms == (other in allowed), (other, text)


def test_every_column_that_names_a_record_has_a_row():
    named = {(k, f) for k in KINDS for f, s in fields(k).items() if s == {"$ref": "#/$defs/reference"}}
    assert named == {(kind, field) for kind, field, _ in RANGES}


def admits(types, kind):
    """Whether an end of a relation may be `kind`; null is any type."""
    return types is None or DEFS[kind]["x-epigraph-entity-type"] in types


@pytest.mark.parametrize("relation", sorted(RELATIONS))
def test_a_relation_joins_the_kinds_the_registry_lets_it(relation):
    ends = RELATIONS[relation]
    kinds = sorted(KINDS - {"Request"})
    for kind in kinds:
        source = edited(kind, **{"@id": rec("source-record", 9), relation: [rec("untyped", 9)]})
        conforms, text = shacl(source)
        assert conforms == admits(ends["from"], kind), (kind, text)
        if not conforms:
            continue
        for other in kinds:
            target = edited(other, **{"@id": rec("untyped", 9)})
            conforms, text = shacl(source, target)
            assert conforms == admits(ends["to"], other), (kind, other, text)


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_a_record_and_what_it_names_have_iris(kind):
    assert not shacl(edited(kind, **{"@id": "_:b"}))[0]
    if kind == "Request":
        return
    for field, schema in fields(kind).items():
        if "#/$defs/reference" in json.dumps(schema):
            value = ["_:b"] if is_list(schema) else "_:b"
            assert not shacl(edited(kind, **{field: value}))[0], field
