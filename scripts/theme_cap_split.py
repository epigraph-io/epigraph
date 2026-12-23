#!/usr/bin/env python3
"""Split every theme over the claim cap, reversibly (Atlas W1, backlog 8c4aefda).

No theme should hold more than about 2,000 claims (design 2026-11-12 §2). Each
theme over the cap is split, by UMAP over its members' embeddings and then
k-means, recursively until every part is at or under the cap
(`theme_cap_core.split_to_cap`). The existing splitters fall short of this:
`split_theme.py` cuts one theme in two, `maintain_themes.py` splits only
high-variance themes, and `theme_pipeline.py grow` caps at 8,000.

Commands:
  plan      DRY RUN. Lists every theme over the cap with its proposed part
            sizes and writes the parts (claim ids only) to a result file.
            Writes nothing to the database.
  export    Writes each over-cap theme's member ids and embeddings to a
            directory (`<theme_id>.npz` + `export.json`), for `compute`
            elsewhere. No claim text is exported.
  compute   Runs the split over an export directory. Needs no database and
            no DB driver: this is the step that may run off the box.
  apply     Writes a result file (`--from`, from `plan` or `compute`) in ONE
            transaction, and writes a manifest that `reverse` restores from.
            A result that is not itself a plan (a `compute` result, or a file
            with no `source`) must be checked against the plan the operator
            reviewed: `--reviewed-plan PLAN`, or `--expect-digest HEX` with
            the `parts_digest` that PLAN printed. Apply refuses, before
            connecting and writing nothing, a result whose parts differ, and
            refuses an unchecked one unless `--unreviewed` is passed.
            (`compute` prints the digest of its own result, which always
            matches itself: it is not a review.)
  reverse   Restores exactly what a manifest's apply changed.
  offbox    export, then the operator's off-box COMMAND, then apply, in one
            run (the nightly's hook, `atlas_nightly --theme-cap-split`):
            COMMAND is run as `COMMAND theme-cap EXPORT_DIR RESULT_FILE`
            with a cleared environment (PATH, HOME and LANG only: never a
            database URL), the export is deleted once it returns, and the
            result is applied as `apply` does with every structural check
            (`--cap` is both the export's and apply's cap; the result must
            name exactly the exported themes). A theme whose members changed
            while the command ran is skipped and reported
            (`skipped_changed`), not rolled back with the others; it stays
            over the cap for the next run. It is not checked against a
            reviewed plan (there is none: no UMAP on the box); the manifest
            records `review: "offbox-command"`, and `reverse` undoes it.
            `scripts/atlas_offbox_compute.py` is a reference COMMAND that
            computes in place.

What apply writes, per theme:
  * The largest part keeps the theme's id; every other part becomes a new
    claim_themes row and its members move to it (`claims.theme_id`).
  * `claim_count` and `centroid` are recomputed from each part's members, as
    split_theme.py does (`centroid_3072` too when the parent had one).
  * Lineage in `properties`: the parent's properties are copied, and
    `split_of`, `split_part`, `split_path`, `split_run`, `split_method`,
    `split_cap` and `split_id_chunk_cuts` are set (the last counts cuts that
    followed claim-id order because the vectors were identical; plan reports
    it too, so a dry run shows when a split did not follow the embeddings). `split_path` extends the parent's, so
    `(cluster_run_id, cluster_id, split_path)` stays a unique key when a part
    of an earlier split is split again; the earlier `split_of`/`split_part`
    are kept in `split_history`.
  * Names are NOT derived from claim text. Each part is labelled
    `<parent label> · part <path>` (a placeholder parent becomes
    "Unnamed theme"), the description is cleared, and `needs_naming: true`
    marks it for the Atlas group naming (W8). The label is kept short and
    off label_themes_llm's placeholder patterns, so that script's default run,
    which samples member text, does not rename it.
  * Current members WITHOUT an embedding (the off-box split cannot place
    them) are placed on the box, in claim-id order, by
    `theme_cap_core.unembedded_slots`: each part in turn (the kept part first)
    is filled up to the cap, and any remainder becomes extra parts of at most
    the cap. So a theme whose embedded members fit in one part, or that has
    none, is still split under the cap. A part holding only unembedded members
    has no centroid (NULL) and a `claim_count` of 0, as `claim_count` and the
    centroid count embedded members only; the Atlas builds draw such a part
    as one "not yet placed" tree until its members are embedded
    (docs/runbooks/atlas-nightly.md; plan reports `unembedded_only_parts`). A part filled to
    exactly the cap goes over it at the next nightly assignment to it. The
    placed members move with their part, so `reverse` restores them too.
  * Refused, with nothing written, when the result no longer matches the live
    membership (claims assigned or moved since the plan), when any theme the
    result names would still end over the cap (a safety net: the placement
    above keeps every part under it), or when the result's cap is over
    apply's `--cap` (default 2000).

The cap counts CURRENT members (`COALESCE(is_current, true)`), what the Atlas
draws. Retired members (superseded or duplicate-marked) keep their theme_id and
have no embedding; they stay with the kept part and do not count. Only CURRENT
unembedded members are placed as above.

Member text: nothing here reads, prints or stores claim content, so the
bug-report intake rule (`theme_lib.not_intake_owned`, which keeps intake text
out of stored labels) has nothing to filter. Intake-owned members move with
their part like any other member, as membership is outside that rule.

Database role: run as the MAINTENANCE role (MAINTENANCE_DATABASE_URL, a login
in the `epigraph_maintenance` role). `claims` has forced row-level security,
so an application-role connection sees and moves only a subset of each theme
and would report success. This script refuses a DSN whose user is the
application role, and refuses a session that row-level security on `claims`
applies to (not a superuser or BYPASSRLS role, and the database's own
`epigraph_bypass()` is false).

Run plan and apply in small `--theme-id` batches on a large corpus. Each
apply is one transaction holding row locks on every claim it moves, and any
theme whose membership changed since its plan (a supersede, a dedup, a new
assignment) refuses the whole apply, as does any theme the result names that
would stay over the cap.

Off-box compute and the reviewed plan: the split is deterministic on one host
and set of library versions, but not promised across hosts or CPU
architectures. A `plan` result is tagged `"source": "plan"` and a `compute`
result `"source": "compute"`. Applying a plan file applies what was reviewed.
Applying any other result needs `--reviewed-plan plan.json` (the on-box plan
the operator reviewed): apply compares `theme_cap_core.parts_digest` of both
and refuses on a mismatch, before connecting. The digest is recomputed from
the parts, never read from either file. `--unreviewed` applies such a result
unchecked, and the output and manifest record which of these it was
(`review`).

After an apply, and after a reverse, the derived rows of the touched themes
are stale until rebuilt (backlog 30633061): the newest clustering run still
files the moved claims under their old theme's graph neighbourhoods and has
none for the new parts, and the newest Atlas layout run has no position for
the parts (it reads `stale`). Both are built per run, so the rebuild is a new
run of each: a `ClusterGraph` job (enqueued, then drained), which writes
neighbourhoods for every theme, then a new layout run. Both commands print,
and the manifest records, `touched_theme_ids` (every parent and every new
part, to check the new run against), and print the REQUIRED follow-up steps
(`REBUILD_STEPS`; docs/runbooks/atlas-nightly.md, "After a theme-cap split").
`offbox` prints them too, and the manifest records both, so the Atlas nightly,
which runs it, reports them even when this script fails after its commit. The
nightly enqueues the `ClusterGraph` job itself only when it is given
`--enqueue-cluster-graph`.
`reverse` deletes the new parts' rows, and rows that reference them cascade.

Usage:
    MAINTENANCE_DATABASE_URL=... python3 scripts/theme_cap_split.py plan --out plan.json
    MAINTENANCE_DATABASE_URL=... python3 scripts/theme_cap_split.py apply --from plan.json \\
        --manifest manifest.json
    MAINTENANCE_DATABASE_URL=... python3 scripts/theme_cap_split.py reverse --manifest manifest.json

    # Off-box compute: export on the box, compute anywhere, apply on the box.
    MAINTENANCE_DATABASE_URL=... python3 scripts/theme_cap_split.py export --out export-dir/
    python3 scripts/theme_cap_split.py compute --from export-dir/ --out result.json
    MAINTENANCE_DATABASE_URL=... python3 scripts/theme_cap_split.py apply --from result.json \\
        --reviewed-plan plan.json --manifest manifest.json
"""
import argparse
import contextlib
import datetime
import json
import os
import pathlib
import re
import shutil
import signal
import stat
import subprocess
import sys
import urllib.parse
import uuid

import theme_cap_core as core

APPLICATION_ROLE = "epigraph_app"
MANIFEST_FORMAT = "theme-cap-manifest/1"
SPLIT_METHOD = "umap-kmeans-cap"
UNNAMED = "Unnamed theme"
# label_themes_llm.is_placeholder_label treats a label of 60+ characters as a
# placeholder and renames it from member text.
LABEL_MAX = 59
_PART_SUFFIX = re.compile(r"\s*·\s*part\s+[0-9.]+$")


# ── names ───────────────────────────────────────────────────────────────────

def part_label(parent_label, split_path):
    """`<parent label> · part <path>`, under LABEL_MAX characters.

    The parent's own part suffix is dropped (the path already carries it). A
    parent that is itself a placeholder becomes "Unnamed theme", so the result
    never matches a placeholder pattern."""
    root = _PART_SUFFIX.sub("", (parent_label or "").strip()).strip()
    if (not root or root.startswith(("auto-", "cluster-"))
            or "is defined as" in root or "defined as:" in root):
        root = UNNAMED
    suffix = " · part " + ".".join(str(p + 1) for p in split_path)
    room = LABEL_MAX - len(suffix)
    if len(root) > room:
        root = root[:max(1, room - 1)].rstrip() + "…"
    return root + suffix


# ── role guard and connection ───────────────────────────────────────────────

def _dsn_user(dsn):
    if not dsn:
        return None
    try:
        parts = urllib.parse.urlsplit(dsn)
    except ValueError:
        parts = None
    if parts is not None and parts.scheme in ("postgres", "postgresql"):
        try:
            return parts.username
        except ValueError:
            return None
    m = re.search(r"(?:^|\s)user\s*=\s*'?([^'\s]+)", dsn)
    return m.group(1) if m else None


def refuse_application_role(dsn):
    """Exit when the DSN logs in as the application role (forced RLS: a subset)."""
    if _dsn_user(dsn) == APPLICATION_ROLE:
        sys.exit(
            f"refusing: the DSN logs in as {APPLICATION_ROLE}. claims has forced row-level "
            "security, so this role sees only a subset of each theme. Run as the maintenance "
            "role: set MAINTENANCE_DATABASE_URL."
        )


def require_maintenance_session(conn):
    """Exit unless this session reads `claims` whole.

    It does when `claims` has no row-level security, when the session role is
    a superuser or BYPASSRLS, or when the database's own `epigraph_bypass()`
    (membership of `epigraph_maintenance`) holds. The rule is the database's,
    asked of the database, rather than a Python restatement of it."""
    with conn.cursor() as cur:
        cur.execute("SELECT c.relrowsecurity, r.rolsuper OR r.rolbypassrls, "
                    "       to_regprocedure('public.epigraph_bypass()') IS NOT NULL "
                    "FROM pg_class c, pg_roles r "
                    "WHERE c.oid = 'public.claims'::regclass AND r.rolname = session_user")
        rls, privileged, has_fn = cur.fetchone()
        bypass = False
        if rls and not privileged and has_fn:
            cur.execute("SELECT public.epigraph_bypass()")
            bypass = cur.fetchone()[0]
    conn.rollback()
    if rls and not privileged and not bypass:
        sys.exit("refusing: this session does not bypass row-level security on claims "
                 "(epigraph_bypass() is false), so it would read and move only a subset. "
                 "Run as the maintenance role: set MAINTENANCE_DATABASE_URL.")


def connect(database_url=None):
    import theme_lib  # lazy: compute must run without a DB driver

    dsn = database_url or theme_lib.maintenance_dsn()
    refuse_application_role(dsn)
    conn = theme_lib.connect(dsn)
    theme_lib.set_statement_timeout(conn, ms=900000)
    require_maintenance_session(conn)
    return conn


# ── reads ───────────────────────────────────────────────────────────────────

# The cap counts CURRENT members: what the Atlas draws (design 2026-11-12 §7)
# and what ClaimThemeRepository::list_summaries counts
# (COALESCE(c.is_current, true)). A superseded or duplicate-marked claim keeps
# its theme_id (the retirement paths do not clear it) but has no embedding
# (chk_deprecated_no_embedding), so it cannot be clustered and is not drawn; it
# stays with the kept part and does not count against the cap.
CURRENT = "COALESCE(is_current, true)"


def over_cap_themes(conn, cap, theme_ids=None):
    """[(theme_id, current, embedded, retired)] for every theme with more than
    `cap` CURRENT members, counted live (not from the stored claim_count)."""
    sql = (f"SELECT theme_id::text, count(*) FILTER (WHERE {CURRENT}), "
           "count(*) FILTER (WHERE embedding IS NOT NULL), "
           f"count(*) FILTER (WHERE NOT {CURRENT}) "
           "FROM claims WHERE theme_id IS NOT NULL {} "
           f"GROUP BY theme_id HAVING count(*) FILTER (WHERE {CURRENT}) > %s "
           "ORDER BY theme_id")
    with conn.cursor() as cur:
        if theme_ids:
            cur.execute(sql.format("AND theme_id = ANY(%s::uuid[])"), (list(theme_ids), cap))
        else:
            cur.execute(sql.format(""), (cap,))
        return [(t, int(n), int(e), int(r)) for t, n, e, r in cur.fetchall()]


def load_members(conn, theme_id):
    """(ids, embeddings) of a theme's embedded members, ids in id order."""
    import theme_lib

    with conn.cursor() as cur:
        cur.execute("SELECT id::text FROM claims WHERE theme_id = %s AND embedding IS NOT NULL "
                    "ORDER BY id", (theme_id,))
        ids = [r[0] for r in cur.fetchall()]
    return ids, theme_lib.load_embeddings_for_ids(conn, ids)


def theme_labels(conn, theme_ids):
    with conn.cursor() as cur:
        cur.execute("SELECT id::text, label FROM claim_themes WHERE id = ANY(%s::uuid[])",
                    (list(theme_ids),))
        return dict(cur.fetchall())


# ── plan / export / compute ─────────────────────────────────────────────────

def plan(conn, cap=core.DEFAULT_CAP, seed=core.DEFAULT_SEED, theme_ids=None):
    """Compute the split of every over-cap theme, writing nothing.

    Returns (result, report): the result document apply consumes, and one
    report row per theme with its proposed part sizes."""
    # `source` marks the file as the plan itself (see review_digest); it is not
    # part of parts_digest, so a matching compute result has the same digest.
    result = {"format": core.RESULT_FORMAT, "source": "plan", "cap": cap, "seed": seed,
              "themes": []}
    report = []
    for theme_id, members, embedded, retired in over_cap_themes(conn, cap, theme_ids):
        ids, x = load_members(conn, theme_id)
        parts, stats = core.split_to_cap_with_stats(ids, x, cap=cap, seed=seed)
        conn.rollback()  # end the read transaction between themes
        result["themes"].append({"theme_id": theme_id, "parts": parts, **stats})
        unembedded = members - embedded
        sizes = [len(p) for p in parts]
        taken, extra = core.unembedded_slots(sizes, unembedded, cap)
        final = [n + k for n, k in zip(sizes, taken)] + extra
        report.append({
            "theme_id": theme_id, "current": members, "embedded": embedded,
            "unembedded": unembedded, "retired": retired,
            "part_sizes": sizes,
            "id_chunk_cuts": stats["id_chunk_cuts"],
            # Apply places the current unembedded members on the box (see the
            # module docstring); these are the part sizes it will write.
            "part_sizes_with_unembedded": final,
            "unembedded_only_parts": len(extra),
            "reaches_cap": bool(final) and max(final) <= cap,
        })
    return result, report


def export(conn, out_dir, cap=core.DEFAULT_CAP, seed=core.DEFAULT_SEED, theme_ids=None):
    """Write each over-cap theme's ids and embeddings to `out_dir`."""
    out_dir = pathlib.Path(out_dir)
    index = {"format": core.EXPORT_FORMAT, "cap": cap, "seed": seed, "themes": []}
    # Embeddings are approximately invertible to claim content: everything the
    # export creates (the directory when it is new, each .npz, export.json) is
    # owner-only from the moment it exists, not chmod-ed after.
    old_umask = os.umask(0o077)
    try:
        out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        for theme_id, members, embedded, retired in over_cap_themes(conn, cap, theme_ids):
            ids, x = load_members(conn, theme_id)
            conn.rollback()
            core.write_theme_npz(out_dir / f"{theme_id}.npz", ids, x)
            index["themes"].append({"theme_id": theme_id, "current": members,
                                    "embedded": embedded, "retired": retired})
        (out_dir / "export.json").write_text(json.dumps(index, indent=1))
    finally:
        os.umask(old_umask)
    return index


def _write_json_new(path, doc):
    """Write `doc` to a NEW file and fsync it; never overwrite."""
    path = pathlib.Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(doc, f)
        f.flush()
        os.fsync(f.fileno())


# ── apply ───────────────────────────────────────────────────────────────────

def _commit(conn):
    """Seam for tests: the point after the manifest is durable."""
    conn.commit()


# What an apply or a reverse leaves stale, and the steps that rebuild it
# (docs/runbooks/atlas-nightly.md, "After a theme-cap split").
REBUILD_STEPS = [
    """enqueue_job --job '{"ClusterGraph":{"resolution":1.0,"retain_runs":3}}' --unique""",
    "drain_jobs",
    "python3 scripts/label_themes_llm.py --neighborhoods",
    "atlas_layout --apply",
]


def touched_theme_ids(manifest):
    """Every theme a manifest's apply changed (each parent and each new part),
    sorted: the themes whose graph neighbourhoods and Atlas layout rows must
    be rebuilt after the apply, and again after its reverse."""
    ids = set()
    for t in manifest.get("themes", []):
        ids.add(t["parent_id"])
        ids.update(p["theme_id"] for p in t["new_parts"])
    return sorted(ids)


def _parent_path(props):
    if isinstance(props.get("split_path"), list):
        return list(props["split_path"])
    if "split_part" in props:  # a part of split_theme.py, which records no path
        return [props["split_part"]]
    return []


def _part_properties(props, parent_id, part, path, run, cap, id_chunk_cuts):
    history = list(props.get("split_history") or [])
    if "split_of" in props:
        history.append({k: props[k] for k in ("split_of", "split_part", "split_run")
                        if k in props})
    # `split_id_chunk_cuts` > 0: some cut of this theme's split followed claim-id
    # order, not the embeddings (its vectors were identical). Set per split.
    return dict(props, split_of=parent_id, split_part=part, split_path=path, split_run=run,
                split_method=SPLIT_METHOD, split_cap=cap, split_history=history,
                split_id_chunk_cuts=id_chunk_cuts, needs_naming=True)


def _recompute(cur, theme_id, with_3072):
    cur.execute(
        "UPDATE claim_themes ct SET centroid = s.c, claim_count = s.n "
        "FROM (SELECT avg(embedding)::vector(1536) c, count(*) n FROM claims "
        "      WHERE theme_id = %s AND embedding IS NOT NULL) s "
        "WHERE ct.id = %s",
        (theme_id, theme_id),
    )
    if with_3072:
        cur.execute(
            "UPDATE claim_themes ct SET centroid_3072 = s.c "
            "FROM (SELECT avg(embedding_3072)::vector(3072) c FROM claims "
            "      WHERE theme_id = %s AND embedding_3072 IS NOT NULL) s "
            "WHERE ct.id = %s",
            (theme_id, theme_id),
        )


def check_reviewed(result, expect_digest):
    """Refuse `result` unless its `parts_digest` is `expect_digest` (when one
    is given). Touches no database."""
    if expect_digest is None:
        return
    got = core.parts_digest(result)
    if got != expect_digest:
        raise ValueError(
            f"the result's parts are not the reviewed plan's (parts digest {got}, reviewed "
            f"{expect_digest}): an off-box compute on another host, architecture or library "
            "version need not reproduce the on-box plan. Nothing was written; review this "
            "result (or re-run plan and apply that file)")


# How an apply's result was checked (recorded in the output and the manifest).
REVIEW_PLAN_FILE = "reviewed-plan"
REVIEW_DIGEST = "expect-digest"
REVIEW_IS_PLAN = "result-is-the-plan"
REVIEW_NONE = "unreviewed"
# The nightly's off-box hook (`offbox`): structural checks only, recorded as such.
REVIEW_OFFBOX = "offbox-command"


def review_digest(result, reviewed_plan=None, expect_digest=None, unreviewed=False):
    """(expect_digest, review) for an apply of `result`, or ValueError.

    `reviewed_plan` is the reviewed plan's document, `expect_digest` its
    `parts_digest`. Without either, only a result that is itself a plan
    (`"source": "plan"`) is accepted, unless `unreviewed` opts out: a compute
    result, or a file that does not say what wrote it, may come from another
    host whose parts nobody reviewed. Touches no database."""
    if reviewed_plan is not None:
        return core.parts_digest(reviewed_plan), REVIEW_PLAN_FILE
    if expect_digest is not None:
        return expect_digest.strip().lower(), REVIEW_DIGEST
    if result.get("source") == "plan":
        return None, REVIEW_IS_PLAN
    if unreviewed:
        return None, REVIEW_NONE
    raise ValueError(
        f"this result is not a plan (source {result.get('source')!r}) and nothing was given "
        "to check it against: pass --reviewed-plan PLAN (the plan file you reviewed) or "
        "--expect-digest HEX (the parts_digest that plan printed; compute's own digest is "
        "not a review), or --unreviewed to apply it unchecked. Nothing was written")


def apply_result(conn, result, manifest_path, max_cap=core.DEFAULT_CAP, expect_digest=None,
                 review=None, skip_changed=False):
    """Write a result document in one transaction; returns the manifest.

    With `skip_changed` (the nightly's `offbox`), a theme whose live embedded
    members are no longer exactly the claims of its parts (one arrived, left,
    or lost or gained an embedding since the export) is SKIPPED, untouched,
    and listed in the manifest's `skipped_changed`, instead of rolling back
    every other theme; it stays over the cap and the next run splits it. A
    result whose parts DO cover the members but fail another check (a claim
    twice, a part over the cap) is still refused whole: that is a broken
    compute, not churn.

    The result's own cap is enforced, and a result whose cap exceeds `max_cap`
    (apply's `--cap`) is refused: the file may come back from off the box,
    and its cap must not be what decides how large a part may be. With
    `expect_digest` (the reviewed plan's `parts_digest`), a result whose parts
    differ is refused before anything is read or written.

    The manifest is written and fsynced BEFORE the commit, so a committed
    apply always has one. A manifest whose apply did not commit reverses as a
    no-op."""
    if result.get("format") != core.RESULT_FORMAT:
        raise ValueError(f"not a {core.RESULT_FORMAT} result: {result.get('format')!r}")
    check_reviewed(result, expect_digest)
    cap = int(result["cap"])
    if cap > int(max_cap):
        raise ValueError(f"the result's cap of {cap} is over apply's cap of {max_cap}; refusing "
                         "(pass --cap to apply to raise it deliberately)")
    run = str(uuid.uuid4())
    manifest = {"format": MANIFEST_FORMAT, "split_run": run, "cap": cap,
                "seed": result.get("seed"), "parts_digest": core.parts_digest(result),
                "review": review,
                "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "themes": []}
    skipped = []
    if skip_changed:
        manifest["skipped_changed"] = skipped
    touched = []
    try:
        with conn.cursor() as cur:
            for entry in result["themes"]:
                parent, parts = str(entry["theme_id"]), entry["parts"]
                cur.execute("SELECT to_jsonb(ct) FROM claim_themes ct WHERE id = %s FOR UPDATE",
                            (parent,))
                row = cur.fetchone()
                if row is None:
                    raise ValueError(f"theme {parent} no longer exists")
                snapshot = row[0]
                cur.execute("SELECT id::text FROM claims WHERE theme_id = %s "
                            "AND embedding IS NOT NULL", (parent,))
                members = [r[0] for r in cur.fetchall()]
                if skip_changed and set(members) != {c for part in parts for c in part}:
                    skipped.append(parent)
                    continue
                try:
                    core.validate_parts(members, parts, cap)
                except ValueError as e:
                    raise ValueError(f"theme {parent}: the result no longer matches its live "
                                     f"members ({e}); re-run plan") from None
                # Current members with no embedding: placed on the box, after
                # the theme row is locked (core.unembedded_slots).
                cur.execute(f"SELECT id::text FROM claims WHERE theme_id = %s "
                            f"AND embedding IS NULL AND {CURRENT} ORDER BY id", (parent,))
                parts = core.place_unembedded(parts, [r[0] for r in cur.fetchall()], cap)
                if len(parts) < 2:
                    continue
                props = snapshot.get("properties") or {}
                base = _parent_path(props)
                with_3072 = snapshot.get("centroid_3072") is not None
                new_parts = []
                for i, part_members in enumerate(parts):
                    path = base + [i]
                    label = part_label(snapshot.get("label"), path)
                    pprops = json.dumps(_part_properties(props, parent, i, path, run, cap,
                                                         int(entry.get("id_chunk_cuts", 0))))
                    if i == 0:
                        cur.execute("UPDATE claim_themes SET label = %s, description = '', "
                                    "properties = %s::jsonb, updated_at = now() WHERE id = %s",
                                    (label, pprops, parent))
                        touched.append((parent, with_3072))
                        continue
                    cur.execute("INSERT INTO claim_themes (label, description, claim_count, "
                                "centroid, properties) VALUES (%s, '', 0, NULL, %s::jsonb) "
                                "RETURNING id::text", (label, pprops))
                    target = cur.fetchone()[0]
                    cur.execute("UPDATE claims SET theme_id = %s "
                                "WHERE id = ANY(%s::uuid[]) AND theme_id = %s",
                                (target, part_members, parent))
                    if cur.rowcount != len(part_members):
                        raise RuntimeError(f"theme {parent}: moved {cur.rowcount} of "
                                           f"{len(part_members)} members; refusing")
                    new_parts.append({"theme_id": target, "claim_ids": part_members})
                    touched.append((target, with_3072))
                cur.execute("SELECT id::text FROM claims WHERE theme_id = %s ORDER BY id",
                            (parent,))
                kept = [r[0] for r in cur.fetchall()]
                manifest["themes"].append({"parent_id": parent, "parent_row": snapshot,
                                           "kept_claim_ids": kept, "new_parts": new_parts})
            for theme_id, with_3072 in touched:
                _recompute(cur, theme_id, with_3072)
            # EVERY theme the result names, not only the ones written: a
            # safety net behind the placement above, so no theme the result
            # names can stay over the cap behind a successful apply.
            # A theme skipped as changed is untouched and stays over the cap
            # (the next run splits it): it is not this apply's to check.
            checked = sorted({t for t, _ in touched}
                             | ({str(e["theme_id"]) for e in result["themes"]} - set(skipped)))
            cur.execute(f"SELECT theme_id::text, count(*) FROM claims "
                        f"WHERE theme_id = ANY(%s::uuid[]) AND {CURRENT} "
                        "GROUP BY theme_id HAVING count(*) > %s ORDER BY 1",
                        (checked, cap))
            over = cur.fetchall()
            if over:
                raise ValueError(f"themes would end over the cap of {cap}; drop them with "
                                 f"--theme-id and re-plan: {over}")
        if not manifest["themes"]:
            conn.rollback()
            return manifest
        manifest["touched_theme_ids"] = touched_theme_ids(manifest)
        manifest["rebuild_next"] = REBUILD_STEPS
        _write_json_new(manifest_path, manifest)
        _commit(conn)
    except BaseException:
        conn.rollback()
        raise
    return manifest


# ── offbox (the nightly's hook) ─────────────────────────────────────────────

OFFBOX_KIND = "theme-cap"
# The only variables the off-box command inherits.
OFFBOX_KEPT_ENV = ("PATH", "HOME", "LANG")


def offbox_env():
    """The off-box command's whole environment: OFFBOX_KEPT_ENV from ours, so
    no database URL or other credential of this process reaches it."""
    return {k: os.environ[k] for k in OFFBOX_KEPT_ENV if k in os.environ}


def check_private_dir(path):
    """Refuse a work directory that is missing, a symlink, not a directory,
    or open to group or other: the export holds embeddings."""
    path = pathlib.Path(path)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{path} is not a directory (a symlink is refused too)")
    if st.st_mode & 0o077:
        raise ValueError(f"{path} has mode {st.st_mode & 0o777:o}: it holds embeddings, so it "
                         "must be owner-only (chmod 700)")


def run_offbox_command(command, export_dir, result_path, timeout):
    """`command theme-cap export_dir result_path`, cleared environment, no
    stdin, stdout discarded (ours is the JSON report). It runs in its own
    session, and at `timeout` (or if we are interrupted) its WHOLE process
    group is killed, so a wrapper's background copy or ssh cannot outlive it.
    Raises subprocess.TimeoutExpired or CalledProcessError."""
    argv = [str(command), OFFBOX_KIND, str(export_dir), str(result_path)]
    proc = subprocess.Popen(argv, env=offbox_env(), stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, start_new_session=True)
    try:
        code = proc.wait(timeout=timeout)
    except BaseException:
        # The leader is not reaped yet, so its pid is still the group's id.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        raise
    if code != 0:
        raise subprocess.CalledProcessError(code, argv)


def offbox_split(conn, command, work_dir, manifest_path, cap=core.DEFAULT_CAP,
                 seed=core.DEFAULT_SEED, theme_ids=None, timeout=3600):
    """Export the over-cap themes into `work_dir`, run the off-box `command`
    on the export, delete the export, and apply the result. Returns
    (manifest, exported theme ids); the manifest has no themes when nothing
    was over the cap or nothing needed splitting."""
    check_private_dir(work_dir)
    work_dir = pathlib.Path(work_dir)
    export_dir = work_dir / "export"
    result_path = work_dir / "result.json"
    for p in (export_dir, result_path):
        if os.path.lexists(p):
            raise ValueError(f"{p} already exists: give offbox a fresh work directory")
    try:
        index = export(conn, export_dir, cap, seed, theme_ids)
        exported = sorted(t["theme_id"] for t in index["themes"])
        if not exported:
            return {"format": MANIFEST_FORMAT, "themes": [], "split_run": None,
                    "parts_digest": None, "review": REVIEW_OFFBOX}, []
        run_offbox_command(command, export_dir, result_path, timeout)
    finally:
        # The embeddings never outlive the call, whatever it returned.
        shutil.rmtree(export_dir, ignore_errors=True)
    result = json.loads(result_path.read_text())
    if not isinstance(result, dict) or result.get("format") != core.RESULT_FORMAT:
        raise ValueError(f"the off-box result is not a {core.RESULT_FORMAT} result; nothing "
                         "was written")
    named = sorted(str(t.get("theme_id")) for t in result.get("themes") or [])
    if named != exported:
        raise ValueError(f"the off-box result names themes {named}, not the exported "
                         f"{exported}; nothing was written")
    # Skip (and report) a theme whose members changed during the call rather
    # than roll back every other theme's split with it.
    manifest = apply_result(conn, result, manifest_path, max_cap=cap, review=REVIEW_OFFBOX,
                            skip_changed=True)
    return manifest, exported


# ── reverse ─────────────────────────────────────────────────────────────────

def _restorable_columns(cur):
    cur.execute("SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = 'claim_themes' "
                "AND column_name <> 'id' AND is_generated = 'NEVER' ORDER BY ordinal_position")
    return [r[0] for r in cur.fetchall()]


def _members(cur, theme_id):
    cur.execute("SELECT id::text FROM claims WHERE theme_id = %s", (theme_id,))
    return {r[0] for r in cur.fetchall()}


def reverse_manifest(conn, manifest, allow_drift=False):
    """Undo an apply in one transaction. Returns one status row per theme.

    Refuses when membership changed since the apply (a claim assigned to,
    moved out of, or reassigned between the parts), unless `allow_drift`, in
    which case every current member of a new part goes back to the parent and
    the parent's count and centroid are recomputed instead of restored."""
    from psycopg2 import sql

    if manifest.get("format") != MANIFEST_FORMAT:
        raise ValueError(f"not a {MANIFEST_FORMAT} manifest: {manifest.get('format')!r}")
    status = []
    try:
        with conn.cursor() as cur:
            live_cols = _restorable_columns(cur)
            for t in reversed(manifest["themes"]):
                parent = t["parent_id"]
                snapshot = json.dumps(t["parent_row"])
                # Only the columns the snapshot holds: one added to claim_themes
                # after the apply keeps its current value (not NULL), and one
                # dropped since is skipped.
                cols = [c for c in live_cols if c in t["parent_row"]]
                restore = sql.SQL(
                    "UPDATE claim_themes t SET ({cols}) = (SELECT {rcols} FROM "
                    "jsonb_populate_record(NULL::claim_themes, %s::jsonb) r) WHERE t.id = %s"
                ).format(cols=sql.SQL(", ").join(map(sql.Identifier, cols)),
                         rcols=sql.SQL(", ").join(sql.SQL("r.") + sql.Identifier(c)
                                                  for c in cols))
                new_ids = [p["theme_id"] for p in t["new_parts"]]
                cur.execute("SELECT id::text FROM claim_themes WHERE id = ANY(%s::uuid[])",
                            (new_ids,))
                present = {r[0] for r in cur.fetchall()}
                if not present:
                    cur.execute("SELECT (SELECT jsonb_object_agg(e.key, e.value) "
                                "        FROM jsonb_each(to_jsonb(ct)) e "
                                "        WHERE %s::jsonb ? e.key) = %s::jsonb "
                                "FROM claim_themes ct WHERE id = %s",
                                (snapshot, snapshot, parent))
                    same = cur.fetchone()
                    if same and same[0]:
                        status.append({"parent_id": parent, "status": "nothing to reverse"})
                        continue
                    raise ValueError(f"theme {parent}: its new parts are gone but it differs "
                                     "from its snapshot; refusing")
                if present != set(new_ids):
                    raise ValueError(f"theme {parent}: only {len(present)} of {len(new_ids)} "
                                     "new parts exist; refusing")
                drift = _members(cur, parent) != set(t["kept_claim_ids"]) or any(
                    _members(cur, p["theme_id"]) != set(p["claim_ids"]) for p in t["new_parts"])
                if drift and not allow_drift:
                    raise ValueError(f"theme {parent}: membership changed since the apply; "
                                     "refusing (--allow-drift moves every current member of "
                                     "the new parts back)")
                for p in t["new_parts"]:
                    cur.execute("UPDATE claims SET theme_id = %s WHERE theme_id = %s",
                                (parent, p["theme_id"]))
                cur.execute("DELETE FROM claim_themes WHERE id = ANY(%s::uuid[])", (new_ids,))
                cur.execute(restore, (snapshot, parent))
                if drift:
                    _recompute(cur, parent, t["parent_row"].get("centroid_3072") is not None)
                status.append({"parent_id": parent,
                               "status": "reversed with drift" if drift else "reversed"})
        _commit(conn)
    except BaseException:
        conn.rollback()
        raise
    return status


# ── CLI ─────────────────────────────────────────────────────────────────────

def _stamp():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Split every theme over the claim cap (Atlas W1). Run as the maintenance "
                    "role (MAINTENANCE_DATABASE_URL); see the module docstring.")
    sub = p.add_subparsers(dest="command", required=True)

    def db_args(sp):
        sp.add_argument("--database-url", default=None,
                        help="default: MAINTENANCE_DATABASE_URL, then DATABASE_URL")

    def select_args(sp):
        sp.add_argument("--cap", type=int, default=core.DEFAULT_CAP)
        sp.add_argument("--seed", type=int, default=core.DEFAULT_SEED)
        sp.add_argument("--theme-id", action="append", default=None,
                        help="limit to this theme (repeatable)")

    sp = sub.add_parser("plan", help="dry run: list over-cap themes and proposed parts")
    db_args(sp)
    select_args(sp)
    sp.add_argument("--out", default=None, help="result file (default theme-cap-plan-<UTC>.json)")

    sp = sub.add_parser("export", help="write ids + embeddings of over-cap themes")
    db_args(sp)
    select_args(sp)
    sp.add_argument("--out", required=True, help="export directory")

    sp = sub.add_parser("compute", help="split an export directory (no database)")
    sp.add_argument("--from", dest="src", required=True, help="export directory")
    sp.add_argument("--out", required=True, help="result file")
    sp.add_argument("--cap", type=int, default=None, help="default: the export's cap")
    sp.add_argument("--seed", type=int, default=None, help="default: the export's seed")

    sp = sub.add_parser("apply", help="write a result file; writes a manifest")
    db_args(sp)
    sp.add_argument("--from", dest="src", required=True, help="result file from plan or compute")
    sp.add_argument("--cap", type=int, default=core.DEFAULT_CAP,
                    help="refuse a result whose cap is larger (default %(default)s)")
    sp.add_argument("--manifest", default=None,
                    help="manifest to create (default theme-cap-manifest-<UTC>.json)")
    reviewed = sp.add_mutually_exclusive_group()
    reviewed.add_argument("--reviewed-plan", default=None,
                          help="the plan file the operator reviewed: refuse a result whose "
                               "parts differ from it (an off-box compute)")
    reviewed.add_argument("--expect-digest", default=None,
                          help="the parts_digest the reviewed plan printed (not compute's): "
                               "refuse a result whose parts differ")
    reviewed.add_argument("--unreviewed", action="store_true",
                          help="apply a result that is not a plan without checking it against "
                               "a reviewed plan")

    sp = sub.add_parser("offbox", help="export, run the off-box command, apply (the nightly "
                                       "hook); writes a manifest")
    db_args(sp)
    select_args(sp)
    sp.add_argument("--command", dest="command_path", required=True,
                    help="run as COMMAND theme-cap EXPORT_DIR RESULT_FILE, cleared environment")
    sp.add_argument("--work-dir", required=True,
                    help="an owner-only directory for the export (deleted after) and result")
    sp.add_argument("--manifest", default=None,
                    help="manifest to create (default <work-dir>/manifest.json)")
    sp.add_argument("--timeout", type=int, default=3600,
                    help="seconds the command may take (default %(default)s)")

    sp = sub.add_parser("reverse", help="restore what an apply changed")
    db_args(sp)
    sp.add_argument("--manifest", required=True)
    sp.add_argument("--allow-drift", action="store_true")

    args = p.parse_args(argv)

    if args.command == "compute":
        result = core.compute_export_dir(args.src, cap=args.cap, seed=args.seed)
        _write_json_new(args.out, result)
        print(json.dumps({"status": "computed", "result_file": args.out, "cap": result["cap"],
                          "parts_digest": core.parts_digest(result),
                          "themes": [{"theme_id": t["theme_id"],
                                      "part_sizes": [len(x) for x in t["parts"]],
                                      "id_chunk_cuts": t.get("id_chunk_cuts", 0)}
                                     for t in result["themes"]]}))
        return 0

    expect_digest = review = None
    if args.command == "apply":
        result = json.loads(pathlib.Path(args.src).read_text())
        reviewed_plan = (None if args.reviewed_plan is None
                         else json.loads(pathlib.Path(args.reviewed_plan).read_text()))
        # Before connecting: a result nobody reviewed never reaches the database.
        expect_digest, review = review_digest(result, reviewed_plan, args.expect_digest,
                                              args.unreviewed)
        check_reviewed(result, expect_digest)

    conn = connect(args.database_url)
    try:
        if args.command == "plan":
            result, report = plan(conn, args.cap, args.seed, args.theme_id)
            out = args.out or f"theme-cap-plan-{_stamp()}.json"
            _write_json_new(out, result)
            labels = theme_labels(conn, [r["theme_id"] for r in report])
            for r in report:
                flag = "" if r["reaches_cap"] else "  NOT UNDER CAP"
                if r["unembedded"]:
                    flag += (f"  UNEMBEDDED: {r['unembedded']} placed on apply -> "
                             f"{r['part_sizes_with_unembedded']}")
                if r["id_chunk_cuts"]:
                    flag += f"  ID-ORDER CUTS: {r['id_chunk_cuts']} (identical vectors)"
                print(f"  {r['theme_id']}  {r['current']:>6} -> {r['part_sizes']}"
                      f"  ({labels.get(r['theme_id'], '?')}){flag}", file=sys.stderr)
            print(json.dumps({"status": "dry-run", "cap": args.cap, "result_file": out,
                              "parts_digest": core.parts_digest(result), "themes": report}))
        elif args.command == "export":
            index = export(conn, args.out, args.cap, args.seed, args.theme_id)
            size = sum(f.stat().st_size for f in pathlib.Path(args.out).iterdir())
            print(json.dumps({"status": "exported", "dir": args.out, "bytes": size,
                              "themes": index["themes"]}))
        elif args.command == "apply":
            mpath = args.manifest or f"theme-cap-manifest-{_stamp()}.json"
            manifest = apply_result(conn, result, mpath, max_cap=args.cap,
                                    expect_digest=expect_digest, review=review)
            print(json.dumps({"status": "applied" if manifest["themes"] else "nothing to split",
                              "manifest": mpath if manifest["themes"] else None,
                              "split_run": manifest["split_run"],
                              "parts_digest": manifest["parts_digest"],
                              "checked_against_review": expect_digest is not None,
                              "review": review,
                              "touched_theme_ids": manifest.get("touched_theme_ids", []),
                              "rebuild_next": REBUILD_STEPS if manifest["themes"] else [],
                              "themes": [{"parent_id": t["parent_id"],
                                          "kept": len(t["kept_claim_ids"]),
                                          "new_parts": [{"theme_id": n["theme_id"],
                                                         "claims": len(n["claim_ids"])}
                                                        for n in t["new_parts"]]}
                                         for t in manifest["themes"]]}))
        elif args.command == "offbox":
            mpath = args.manifest or str(pathlib.Path(args.work_dir) / "manifest.json")
            manifest, exported = offbox_split(conn, args.command_path, args.work_dir, mpath,
                                              args.cap, args.seed, args.theme_id, args.timeout)
            print(json.dumps({"status": "applied" if manifest["themes"] else "nothing to split",
                              "exported": exported,
                              "skipped_changed": manifest.get("skipped_changed", []),
                              "manifest": mpath if manifest["themes"] else None,
                              "split_run": manifest["split_run"],
                              "parts_digest": manifest["parts_digest"],
                              "review": REVIEW_OFFBOX,
                              "touched_theme_ids": manifest.get("touched_theme_ids", []),
                              "rebuild_next": REBUILD_STEPS if manifest["themes"] else [],
                              "themes": [{"parent_id": t["parent_id"],
                                          "kept": len(t["kept_claim_ids"]),
                                          "new_parts": [{"theme_id": n["theme_id"],
                                                         "claims": len(n["claim_ids"])}
                                                        for n in t["new_parts"]]}
                                         for t in manifest["themes"]]}))
        elif args.command == "reverse":
            manifest = json.loads(pathlib.Path(args.manifest).read_text())
            statuses = reverse_manifest(conn, manifest, args.allow_drift)
            # Only a reverse that changed something leaves derived rows stale:
            # "nothing to reverse" (an apply that never committed, or a second
            # reverse) asks for no whole-graph re-cluster.
            changed = any(s["status"] in ("reversed", "reversed with drift") for s in statuses)
            print(json.dumps({"status": "reversed",
                              "themes": statuses,
                              "touched_theme_ids": touched_theme_ids(manifest),
                              "rebuild_next": REBUILD_STEPS if changed else []}))
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
