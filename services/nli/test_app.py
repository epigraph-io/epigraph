"""Unit tests for the NLI service in stub mode (no model download).

Run: NLI_STUB=1 pytest services/nli/test_app.py
These assert the HTTP contract the Rust NliClient depends on; they do NOT
claim NLI accuracy (the stub is a lexical stand-in, asserted as such).
"""
import asyncio
import json
import os

os.environ["NLI_STUB"] = "1"  # set before importing app
TOKEN = "test-token"
os.environ["NLI_SERVICE_TOKEN"] = TOKEN

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import app as nli_app  # noqa: E402

AUTH = {"Authorization": f"Bearer {TOKEN}"}
PAIR = {"premise": "the sky is blue", "hypothesis": "the sky is blue"}

client = TestClient(nli_app.app, headers=AUTH)
anonymous = TestClient(nli_app.app)


def _post(premise, hypothesis):
    r = client.post("/nli", json={"premise": premise, "hypothesis": hypothesis})
    assert r.status_code == 200, r.text
    return r.json()


def test_response_has_all_three_labels_and_stub_flag():
    body = _post("the sky is blue", "the sky is blue")
    assert set(["entailment", "neutral", "contradiction"]).issubset(body)
    assert body["stub"] is True
    assert body["model"] == "stub"


def test_probabilities_normalize_to_one():
    body = _post("cells divide by mitosis", "mitosis divides cells")
    total = body["entailment"] + body["neutral"] + body["contradiction"]
    assert abs(total - 1.0) < 1e-9


def test_stub_is_deterministic():
    a = _post("force equals mass times acceleration", "F = m a")
    b = _post("force equals mass times acceleration", "F = m a")
    assert a == b


def test_stub_flags_negation_as_contradiction_dominant():
    # Direction sensitivity: a negated near-restatement must put the most
    # mass on contradiction, NOT entailment. Guards the label wiring so a
    # future label-order regression in app.py is caught.
    body = _post("the reaction is exothermic", "the reaction is not exothermic")
    assert body["contradiction"] > body["entailment"]
    assert body["contradiction"] >= body["neutral"]


def test_unrelated_inputs_are_neutral_dominant():
    body = _post("the stock market rose today", "photosynthesis requires light")
    assert body["neutral"] > body["entailment"]
    assert body["neutral"] > body["contradiction"]


def test_missing_field_is_422():
    r = client.post("/nli", json={"premise": "only premise"})
    assert r.status_code == 422


@pytest.mark.parametrize(
    "header",
    [None, "", "Bearer", "Bearer ", "Bearer wrong", f"Bearer {TOKEN}x", TOKEN, f"Basic {TOKEN}", "Bearer t\u00e9"],
)
def test_a_request_without_the_token_is_refused(header):
    headers = {} if header is None else {"Authorization": header.encode()}
    r = anonymous.post("/nli", json=PAIR, headers=headers)
    assert r.status_code == 401, r.text
    assert r.headers["www-authenticate"] == "Bearer"
    assert "entailment" not in r.text


def test_the_token_is_checked_before_the_body():
    # An unauthenticated body is not parsed (422) or measured (413).
    assert anonymous.post("/nli", content=b"not json").status_code == 401
    big = b"x" * (nli_app.MAX_BODY_BYTES + 1)
    assert anonymous.post("/nli", content=big).status_code == 401


@pytest.mark.parametrize("unset", [None, "", "  "])
def test_a_service_without_a_configured_token_scores_nothing(monkeypatch, unset):
    if unset is None:
        monkeypatch.delenv("NLI_SERVICE_TOKEN")
    else:
        monkeypatch.setenv("NLI_SERVICE_TOKEN", unset)
    for headers in ({}, {"Authorization": "Bearer "}, AUTH):
        r = anonymous.post("/nli", json=PAIR, headers=headers)
        assert r.status_code == 503, r.text


def test_only_health_is_open():
    assert anonymous.get("/health").status_code == 200
    for path in ("/docs", "/openapi.json", "/redoc", "/health/", "/other"):
        r = anonymous.get(path, follow_redirects=False)
        assert r.status_code == 401, path


@pytest.mark.parametrize("field", ["premise", "hypothesis"])
def test_an_input_above_the_length_limit_is_refused(field):
    limit = nli_app.MAX_INPUT_CHARS
    r = client.post("/nli", json={**PAIR, field: "a" * (limit + 1)})
    assert r.status_code == 422
    assert client.post("/nli", json={**PAIR, field: "a" * limit}).status_code == 200


def test_the_largest_valid_request_fits_the_body_limit():
    # Every character outside the BMP and escaped: 12 bytes each.
    text = "\U0001f600" * nli_app.MAX_INPUT_CHARS
    body = json.dumps({"premise": text, "hypothesis": text}, ensure_ascii=True)
    assert len(body) > 24 * nli_app.MAX_INPUT_CHARS
    r = client.post("/nli", content=body, headers={"Content-Type": "application/json"})
    assert r.status_code == 200, r.text[:200]


@pytest.mark.parametrize("path", ["/nli", "/health"])
def test_a_body_above_the_limit_is_refused(path):
    # Valid JSON padded with spaces, so only its size can refuse it.
    pad = nli_app.MAX_BODY_BYTES + 1
    body = json.dumps(PAIR).encode().ljust(pad)
    r = client.post(path, content=body, headers={"Content-Type": "application/json"})
    assert r.status_code == 413, r.text[:200]


def test_a_chunked_body_is_cut_off_at_the_limit():
    # No Content-Length: the service must stop reading, not buffer it all.
    # Driven over ASGI directly, because TestClient joins the chunks first.
    chunk = 64 * 1024
    reads = 0
    sent = []

    async def receive():
        nonlocal reads
        reads += 1
        assert reads < 100, "the body is read without a limit"
        return {"type": "http.request", "body": b" " * chunk, "more_body": True}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/nli",
        "raw_path": b"/nli",
        "query_string": b"",
        "root_path": "",
        "headers": [
            (b"authorization", f"Bearer {TOKEN}".encode()),
            (b"content-type", b"application/json"),
        ],
        "client": ("127.0.0.1", 1),
        "server": ("127.0.0.1", 8000),
    }
    asyncio.run(nli_app.app(scope, receive, send))
    assert sent[0]["status"] == 413
    assert reads == nli_app.MAX_BODY_BYTES // chunk + 1
