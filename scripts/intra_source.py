"""When a claim's evidence comes from the paper that asserts the claim, in SQL.

Shared by backfill_intra_source_evidence_discount.py and backfill_locality_tag.py.

Mirrors: `document_identity_key` in crates/epigraph-db/src/repos/paper.rs, the
key the engine compares DOIs by: resolver prefixes peeled, trimmed, trailing
`/` removed, lowercased; a placeholder ("unknown", "n/a", ...) names no paper.
Limit: a document identified by a web URL matches only on the same spelling of
that URL; the engine also normalizes those.
"""

# `epigraph_db::repos::paper::DOI_KEY_PREFIXES`, any number of them, any case.
_PREFIXES = r"^(\s*(doi:|(https?://)?(dx\.|www\.)?doi\.org(/|$)))+"

# `epigraph_core::domain::evidence::DOI_PLACEHOLDERS`, and the blank.
DOI_PLACEHOLDERS = ("", "unknown", "n/a", "na", "none", "null", "nil", "-", "tbd")


def doi_key_sql(column: str) -> str:
    """SQL for the identity of the document key in `column`."""
    peeled = f"btrim(rtrim(btrim(regexp_replace({column}, '{_PREFIXES}', '', 'i')), '/'))"
    return f"CASE WHEN {peeled} LIKE '%://%' THEN {peeled} ELSE lower({peeled}) END"


def intra_exists_sql(wildcard: str = "%") -> str:
    """SQL boolean: BBA `mf`'s claim has evidence from a paper asserting it.

    The paper link must be in force: a retracted `asserts` edge names no source.
    `wildcard` is `%%` for a statement psycopg2 also binds parameters into.
    """
    key = doi_key_sql("e.properties->>'doi'")
    placeholders = ", ".join(f"'{p}'" for p in DOI_PLACEHOLDERS)
    return f"""EXISTS (
    SELECT 1
      FROM evidence e
      JOIN edges ed
        ON ed.target_id = e.claim_id
       AND ed.relationship = 'asserts'
       AND ed.source_type = 'paper'
       AND (ed.valid_to IS NULL OR ed.valid_to > now())
      JOIN papers p
        ON p.id = ed.source_id
       AND {doi_key_sql("p.doi")} = {key}
     WHERE e.claim_id = mf.claim_id
       AND {key} NOT IN ({placeholders})
)""".replace("%", wildcard)
