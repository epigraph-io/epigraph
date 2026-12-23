#!/usr/bin/env python3
"""Orchestrate the theme-clustering grow-loop + discrete steps.

Subcommands:
  grow      base -> (discover -> split high-variance clusters)* -> project -> label
  discover  report split candidates for the latest run (no writes)
  project   run project_to_themes for the latest/--run-id run
  label     run label_themes_llm

grow and project replace every theme (new ids; the graph neighbourhoods, Atlas
layout and Atlas map levels built on the old ones are deleted by cascade), so
over existing themes they refuse unless given --i-understand-full-rebuild. grow
checks that before it clusters, not after (project_to_themes.py).

All grow writes happen in Model B under one consolidated run_id; project
materialises Model A; label names it.

--dry-run writes nothing. `grow --dry-run --from-run-id <run>` reports the
split candidates the loop would act on for that existing run; a plain
`grow --dry-run` has no run to inspect (base clustering is a write: it commits
a new run and overwrites the fitted reducer), so it only reports that a fresh
grow would start with base clustering. `discover` previews the latest run.
"""
import argparse
import json
import os
import subprocess
import sys

import theme_lib
from maintenance_dsn import require_maintenance_session, warn_unless_maintenance_session
import cluster_claims
import refine_clusters
import project_to_themes


def cluster_stats(conn, run_id):
    """Per-cluster size + p95 distance + mean boundary_ratio for the run."""
    with conn.cursor() as cur:
        cur.execute("""
            SELECT cluster_id, count(*),
                   percentile_cont(0.95) WITHIN GROUP (ORDER BY centroid_distance),
                   avg(boundary_ratio)
            FROM claim_clusters WHERE cluster_run_id = %s GROUP BY cluster_id
        """, (run_id,))
        return [
            {"cluster_id": c, "size": n, "p95_dist": float(p or 0), "mean_boundary": float(b or 0)}
            for c, n, p, b in cur.fetchall()
        ]


# A cluster at or above this size is split regardless of how tight it looks.
#
# The variance thresholds below cannot be relied on to catch large clusters,
# because `centroid_distance` and `boundary_ratio` are measured in UMAP-32
# NORMALIZED space, not raw embedding space. UMAP(min_dist=0.0) deliberately
# collapses each cluster, so a perfectly coherent 50k-member cluster reports a
# p95 distance around 0.03 — two orders of magnitude under `p95_threshold=0.5`,
# which is therefore unreachable for exactly the clusters most in need of
# splitting. Meanwhile small clusters wedged between neighbours report high
# boundary ratios (0.77, 0.83), so the variance tests preferentially split the
# crumbs. That inversion produced the 2026-08-17 run: six themes holding 81.7%
# of the corpus, alongside 67 themes under 2000 claims.
#
# The fix is an absolute ceiling rather than a retuned threshold. A retuned
# threshold silently rots the moment the UMAP parameters change, because its
# correct value is implied by a distance scale nothing states; a claim count is
# scale-free and means the same thing in any embedding space. A theme this
# large is a navigation failure on its own terms — `recall(diverse=true)` picks
# `max_themes` themes and samples within them, so a theme spanning an entire
# subject returns the same undifferentiated pool the flat search would.
DEFAULT_MAX_SIZE = 8000


def select_clusters_to_split(stats, min_size=2000, p95_threshold=0.5,
                             boundary_threshold=0.5, max_size=DEFAULT_MAX_SIZE):
    """Clusters worth splitting: oversized ones, plus high-variance ones.

    Two independent triggers, deliberately OR-ed:

    - size >= max_size — too big to be a useful theme, whatever its variance.
    - size >= min_size AND (p95 or boundary above threshold) — the original
      variance test, kept because it catches genuinely incoherent clusters
      that are not yet oversized.

    `min_size` still floors both: splitting a 300-claim cluster produces
    fragments too small to navigate by.
    """
    return sorted(
        s["cluster_id"] for s in stats
        if s["size"] >= min_size
        and (
            s["size"] >= max_size
            or s["p95_dist"] >= p95_threshold
            or s["mean_boundary"] >= boundary_threshold
        )
    )


def count_oversized(stats, max_size=DEFAULT_MAX_SIZE):
    """How many clusters are over the absolute size ceiling."""
    return sum(1 for s in stats if s["size"] >= max_size)


def stop_reason(current_k, target_k, iterations, max_iter, n_selected, n_oversized=0):
    """Return a stop string, or None to continue.

    `max_iter` is checked first so an oversized cluster that refuses to shrink
    — a genuinely indivisible blob — terminates the loop instead of spinning.

    `target_k` is a granularity FLOOR, not a licence to stop while a theme
    still holds a large fraction of the corpus. In the 2026-08-17 run k reached
    76 against target_k=72 purely by splitting small clusters, so the loop
    reported success with six untouched giants. Holding the loop open while
    `n_oversized > 0` is what makes the size trigger above actually reachable:
    without this, the trigger fires on candidates the loop has already decided
    it will never process.
    """
    if iterations >= max_iter:
        return "max_iter reached"
    if n_selected == 0:
        return "no split candidates"
    if current_k >= target_k and n_oversized == 0:
        return "target_k reached"
    return None


def current_k(conn, run_id):
    with conn.cursor() as cur:
        cur.execute("SELECT count(DISTINCT cluster_id) FROM claim_clusters WHERE cluster_run_id=%s",
                    (run_id,))
        return cur.fetchone()[0]


# Resolved against this file, not the working directory: the pipeline is run
# from cron and from other checkouts, and a cwd-relative path made the label
# step fail to start there.
LABEL_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "label_themes_llm.py")


def label_command():
    """argv for the label step. It carries NO database URL: argv is readable
    by every local user (`ps`, /proc/<pid>/cmdline), so a URL with a password
    goes to the child through its environment instead (label_env)."""
    return [sys.executable, LABEL_SCRIPT, "--relabel-all"]


def label_env(database_url):
    """The label step's environment: this process's, with the database pinned
    to the SAME one the pipeline wrote to.

    label_themes_llm.py resolves its DSN with maintenance_dsn
    (MAINTENANCE_DATABASE_URL, then DATABASE_URL, else a hard-coded default),
    so left to itself a `grow --database-url <scratch>` run clustered and
    projected the scratch database and then relabelled every theme of another.
    Both variables are set: with only the first, a DATABASE_URL naming another
    database makes maintenance_dsn refuse to start. An environment is readable
    only by the same user and root, unlike argv; that does not cover the
    Claude CLI the label step spawns as the same user, so label_themes_llm
    gives it only the Write tool and strips these variables from its
    environment (claude_cli_env).
    """
    if not database_url:
        raise ValueError("label step needs the pipeline's database URL")
    env = dict(os.environ)
    env["MAINTENANCE_DATABASE_URL"] = database_url
    env["DATABASE_URL"] = database_url
    return env


def run_label_step(database_url):
    """Run the label step; return its exit code (non-zero = it did not finish,
    or left a theme unlabelled: label_themes_llm's exit status)."""
    env = label_env(database_url)
    try:
        return subprocess.run(label_command(), check=False, env=env).returncode
    except OSError as e:
        print(f"  label step could not start: {e}", file=sys.stderr)
        return 127


def grow_result(run_id, k, label_returncode):
    """The grow summary. A failed label step is reported, not folded into
    "grown": clustering and projection are committed by then, but the themes
    still carry their `auto-NN` / `cluster-NN` placeholder labels."""
    if label_returncode != 0:
        return {"status": "label_failed", "run_id": run_id, "k": k,
                "label_returncode": label_returncode}
    return {"status": "grown", "run_id": run_id, "k": k}


def grow(conn, args):
    if not args.dry_run:
        # The projection at the end replaces every theme. Refuse an unconfirmed
        # one now, before the clustering is paid for, not after it.
        project_to_themes.check_full_rebuild(conn, args.confirm_full_rebuild)
        # End the check's read transaction: left open, it would hold its
        # catalog and table locks through the whole clustering run.
        conn.rollback()

    # --from-run-id resumes the split/project/label phases on an existing base
    # run (skips the ~40-min base assign); otherwise start a fresh consolidated run.
    if getattr(args, "from_run_id", None):
        run_id = args.from_run_id
        print(f"== resuming run {run_id} (skipping base clustering) ==", file=sys.stderr)
    elif args.dry_run:
        # Base clustering is not a preview: seed_phase writes the reducer file
        # and commits a new run's centroids and labels, and assign_batch commits
        # its claim_clusters. That run would then be the NEWEST run, the one a
        # later `project` / `discover` without --run-id picks (latest_run_id),
        # so a "dry run" here could end up rebuilding the live claim_themes
        # from an unsplit, unlabelled run. Stop before any of it.
        print("  [dry-run] a fresh grow would start with base clustering (a write); "
              "nothing done. Preview splits with `discover` or "
              "`grow --dry-run --from-run-id <run>`.", file=sys.stderr)
        return {"status": "dry-run", "run_id": None, "k": None,
                "plan": "base clustering, then the split loop, projection and labelling"}
    else:
        run_id = theme_lib.new_run_id()
        print(f"== base clustering (run {run_id}) ==", file=sys.stderr)
        reducer, centroids, k = cluster_claims.seed_phase(
            conn, args.sample_size, args.k, run_id, all_claims=args.all_claims)
        cluster_claims.assign_batch(conn, reducer, centroids, run_id, batch_size=args.batch_size)

    iterations = 0
    while True:
        stats = cluster_stats(conn, run_id)
        selected = select_clusters_to_split(stats, min_size=args.min_size,
                                            max_size=args.max_size)
        oversized = count_oversized(stats, max_size=args.max_size)
        reason = stop_reason(current_k(conn, run_id), args.target_k, iterations,
                             args.max_iter, len(selected), oversized)
        biggest = max((s["size"] for s in stats), default=0)
        print(f"  iter {iterations}: k={current_k(conn, run_id)} candidates={len(selected)} "
              f"oversized={oversized} biggest={biggest} stop={reason}", file=sys.stderr)
        if reason:
            print(f"  grow stopped: {reason}", file=sys.stderr)
            break
        if args.dry_run:
            print(f"  [dry-run] would split clusters {selected}", file=sys.stderr)
            break
        for cid in selected:
            refine_clusters.auto_refine(conn, cid, run_id, min_sub_size=args.min_size // 4)
        iterations += 1

    if args.dry_run:
        return {"status": "dry-run", "run_id": run_id, "k": current_k(conn, run_id)}

    project_to_themes.project_run(conn, run_id, confirm_full_rebuild=args.confirm_full_rebuild)
    label_returncode = run_label_step(args.database_url)
    return grow_result(run_id, current_k(conn, run_id), label_returncode)


def main():
    p = argparse.ArgumentParser(description="Theme-clustering orchestrator")
    p.add_argument("command", choices=["grow", "discover", "project", "label"])
    p.add_argument("--database-url", default=None)
    p.add_argument("--sample-size", type=int, default=5000)
    p.add_argument("--batch-size", type=int, default=20000)
    p.add_argument("--k", type=int, default=None)
    p.add_argument("--all-claims", action="store_true")
    p.add_argument("--target-k", type=int, default=72)
    p.add_argument("--min-size", type=int, default=2000)
    p.add_argument("--max-size", type=int, default=DEFAULT_MAX_SIZE,
                   help="absolute claim-count ceiling; a cluster at or above this is "
                        "split regardless of variance, and the grow loop will not stop "
                        "on target_k while any cluster exceeds it "
                        f"(default {DEFAULT_MAX_SIZE})")
    p.add_argument("--max-iter", type=int, default=8)
    p.add_argument("--run-id", default=None)
    p.add_argument("--from-run-id", default=None,
                   help="grow: resume split/project/label on an existing base run (skip base)")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument(project_to_themes.FULL_REBUILD_FLAG, dest="confirm_full_rebuild",
                   action="store_true",
                   help="grow/project: replace existing themes; their graph neighbourhoods, "
                        "Atlas layout and Atlas map levels are deleted with them")
    args = p.parse_args()
    if args.command == "label" and args.dry_run:
        # The label step relabels every theme and has no preview of its own here.
        p.error("label has no dry run: it relabels every theme. Preview labels with "
                "`label_themes_llm.py --relabel-all --dry-run`.")

    # Resolved once, so the label subprocess is handed (through its
    # environment, label_env) the URL this connection uses instead of
    # resolving its own.
    args.database_url = args.database_url or theme_lib.maintenance_dsn()
    conn = theme_lib.connect(args.database_url)
    # `project` writes whatever --dry-run says; `discover` never does; `label`
    # checks its own connection, in its subprocess. The others warn.
    if args.command == "project" or (args.command == "grow" and not args.dry_run):
        require_maintenance_session(conn)
    elif args.command != "label":
        warn_unless_maintenance_session(conn)
    theme_lib.set_statement_timeout(conn, ms=900000)

    try:
        exit_code = run_command(conn, args)
    except project_to_themes.FullRebuildRefused as e:
        conn.rollback()
        print(f"ERROR: {e}", file=sys.stderr)
        exit_code = 1
    conn.close()
    sys.exit(exit_code)


def run_command(conn, args):
    exit_code = 0
    if args.command == "grow":
        result = grow(conn, args)
        if result["status"] != "dry-run":
            result["rebuild_next"] = project_to_themes.REBUILD_STEPS
        print(json.dumps(result))
        if result["status"] == "label_failed":
            exit_code = 1
    elif args.command == "discover":
        run_id = args.run_id or project_to_themes.latest_run_id(conn)
        stats = cluster_stats(conn, run_id)
        print(json.dumps({
            "run_id": run_id,
            "candidates": select_clusters_to_split(stats, min_size=args.min_size,
                                                   max_size=args.max_size),
            "oversized": count_oversized(stats, max_size=args.max_size),
            "biggest": max((s["size"] for s in stats), default=0),
        }))
    elif args.command == "project":
        run_id = args.run_id or project_to_themes.latest_run_id(conn)
        themes = project_to_themes.project_run(
            conn, run_id, confirm_full_rebuild=args.confirm_full_rebuild)
        print(json.dumps({"status": "projected", "run_id": run_id, "themes": themes,
                          "rebuild_next": project_to_themes.REBUILD_STEPS}))
    elif args.command == "label":
        exit_code = run_label_step(args.database_url)
        if exit_code != 0:
            print(f"label step failed (exit {exit_code})", file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    main()
