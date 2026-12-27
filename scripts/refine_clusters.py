#!/usr/bin/env python3
"""Interactive cluster refinement via human-labeled boundary claims.

Ported from EpigraphV2/scripts/refine_clusters.py — interactive,
human-in-the-loop, NOT batchable. An operator runs it, reads sample
claims, and types sub-labels in real time. Output writes to
`claim_clusters` + `cluster_labels` under a new run_id.

Workflow:
1. Pick a cluster (--cluster-id)
2. Show boundary + core claims; operator proposes sub-label names
3. Operator labels ~30 boundary claims by index
4. Train logistic regression on embeddings of labeled claims
5. Re-assign every claim in the cluster using the trained classifier

Direct DB INSERT — `epigraph_admin` role required (no API endpoint
for bulk claim_clusters writes), same as evidential_clustering.py.

Usage:
    DATABASE_URL=postgres://epigraph_admin:epigraph_admin@localhost:5432/epigraph \\
        python3 scripts/refine_clusters.py --cluster-id 2
"""


import argparse
import json
import sys
import uuid

import numpy as np
import psycopg2
import psycopg2.extras
from sklearn.cluster import MiniBatchKMeans
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import silhouette_score
from sklearn.preprocessing import normalize
import umap

from lib.claude_cli import claude_cli_text
from maintenance_dsn import maintenance_dsn, require_maintenance_session
import project_to_themes
import theme_lib

psycopg2.extras.register_uuid()


def get_connection(database_url: str):
    return psycopg2.connect(database_url)


def load_cluster_embeddings(conn, cluster_id: int, run_id: str):
    """Load claim IDs, content, embeddings, boundary ratios, silhouettes and
    a withheld-text flag per member for a given cluster.

    Every member is returned (a group-private claim or an intake bug report
    clusters and is reassigned like any claim); `withheld[i]` says whether
    member i's text may NOT be shown to the operator who names the sub-labels
    (theme_lib.public_label_source).
    """
    with conn.cursor() as cur:
        cur.execute(f"""
            SELECT c.id::text, c.content, c.embedding::text, cc.boundary_ratio, cc.silhouette_score,
                   NOT ({theme_lib.public_label_source("c")}) AS withheld
            FROM claim_clusters cc
            JOIN claims c ON c.id = cc.claim_id
            WHERE cc.cluster_id = %s AND cc.cluster_run_id = %s
              AND c.embedding IS NOT NULL
            ORDER BY cc.boundary_ratio DESC
        """, (cluster_id, run_id))
        rows = cur.fetchall()

    if not rows:
        return [], [], np.array([]), [], [], []

    ids = [r[0] for r in rows]
    contents = [r[1] for r in rows]
    embeddings = np.array([json.loads(r[2]) for r in rows], dtype=np.float32)
    boundary_ratios = [r[3] for r in rows]
    silhouettes = [r[4] for r in rows]
    withheld = [bool(r[5]) for r in rows]
    return ids, contents, embeddings, boundary_ratios, silhouettes, withheld


def propose_sublabels(contents: list[str], n_samples: int = 10) -> list[str]:
    """Propose sub-labels by showing diverse samples from the cluster."""
    # Show first N (highest boundary ratio = most ambiguous) and last N (most central)
    border = contents[:n_samples]
    core = contents[-n_samples:] if len(contents) > n_samples else []

    print("\n=== CORE claims (most central to cluster) ===", file=sys.stderr)
    for i, c in enumerate(core):
        print(f"  [{i}] {c[:120]}", file=sys.stderr)

    print("\n=== BORDER claims (most ambiguous) ===", file=sys.stderr)
    for i, c in enumerate(border):
        print(f"  [{i}] {c[:120]}", file=sys.stderr)

    return border, core


def interactive_label(conn, cluster_id: int, run_id: str):
    """Interactive labeling session. Returns (labeled_ids, labels, sublabel_names).

    The operator reads member text and types the sub-label names that
    train_and_apply stores in cluster_labels, so only public members' text is
    shown (theme_lib.public_label_source): the operator proposes and labels
    from those members only. Withheld members are still reassigned by the
    trained classifier.
    """
    ids, contents, embeddings, br, sil, withheld = load_cluster_embeddings(conn, cluster_id, run_id)
    if not ids:
        print("No claims in cluster", file=sys.stderr)
        return [], [], []
    # Indices of the members whose text may be shown, in boundary order.
    shown = [i for i in range(len(ids)) if not withheld[i]]

    print(f"\nCluster {cluster_id}: {len(ids)} claims", file=sys.stderr)
    print(f"Boundary ratio: min={min(br):.3f}, max={max(br):.3f}, mean={np.mean(br):.3f}", file=sys.stderr)
    print(f"Silhouette: min={min(sil):.3f}, max={max(sil):.3f}, mean={np.mean(sil):.3f}", file=sys.stderr)

    # Show samples for human to propose sub-labels
    propose_sublabels([contents[i] for i in shown])

    print("\n--- Propose sub-label names (comma-separated, e.g. 'mechanosynthesis,DNA nanotech') ---", file=sys.stderr)
    sublabel_input = input("Sub-labels: ").strip()
    sublabels = [s.strip() for s in sublabel_input.split(",")]

    if len(sublabels) < 2:
        print("Need at least 2 sub-labels to split a cluster", file=sys.stderr)
        return [], [], []

    print(f"\nSub-labels: {sublabels}", file=sys.stderr)
    print(f"Now label some claims. For each, enter the sub-label number (0-{len(sublabels)-1}) or 's' to skip.", file=sys.stderr)

    # Show boundary claims for labeling (most ambiguous first)
    n_to_label = min(30, len(shown))
    labeled_ids = []
    labels = []

    for n, i in enumerate(shown[:n_to_label]):
        print(f"\n[{n+1}/{n_to_label}] {contents[i][:150]}", file=sys.stderr)
        for j, sl in enumerate(sublabels):
            print(f"  {j}: {sl}", file=sys.stderr)

        choice = input("Label: ").strip()
        if choice == 's':
            continue
        try:
            label_idx = int(choice)
            if 0 <= label_idx < len(sublabels):
                labeled_ids.append(ids[i])
                labels.append(label_idx)
        except ValueError:
            continue

    return labeled_ids, labels, sublabels


def train_and_apply(conn, cluster_id: int, run_id: str,
                    labeled_ids: list[str], labels: list[int],
                    sublabel_names: list[str]):
    """Train logistic regression on labeled claims, re-assign entire cluster."""
    ids, contents, embeddings, br, sil, _withheld = load_cluster_embeddings(conn, cluster_id, run_id)

    # Build training set from labeled claims
    id_to_idx = {cid: i for i, cid in enumerate(ids)}
    X_train = []
    y_train = []
    for lid, label in zip(labeled_ids, labels):
        if lid in id_to_idx:
            X_train.append(embeddings[id_to_idx[lid]])
            y_train.append(label)

    X_train = np.array(X_train)
    y_train = np.array(y_train)

    print(f"\nTraining on {len(X_train)} labeled claims across {len(sublabel_names)} sub-labels", file=sys.stderr)

    # Check we have at least 2 classes represented
    unique_labels = set(y_train)
    if len(unique_labels) < 2:
        print("ERROR: Need labels from at least 2 sub-labels to train", file=sys.stderr)
        return

    clf = LogisticRegression(max_iter=1000, C=1.0)
    clf.fit(X_train, y_train)

    # Score on training data
    train_acc = clf.score(X_train, y_train)
    print(f"Training accuracy: {train_acc:.2%}", file=sys.stderr)

    # Predict all claims in the cluster
    predictions = clf.predict(embeddings)
    probas = clf.predict_proba(embeddings)

    # Show distribution
    for i, name in enumerate(sublabel_names):
        count = int((predictions == i).sum())
        print(f"  Sub-label '{name}': {count} claims", file=sys.stderr)

    # Confidence distribution
    max_probs = probas.max(axis=1)
    print(f"  Prediction confidence: min={max_probs.min():.3f}, mean={max_probs.mean():.3f}, max={max_probs.max():.3f}", file=sys.stderr)

    confirm = input("\nApply these assignments? (y/n): ").strip().lower()
    if confirm != 'y':
        print("Aborted", file=sys.stderr)
        return

    # Write new cluster assignments
    # New sub-cluster IDs: original_cluster_id * 100 + sub_label_index
    new_run_id = str(uuid.uuid4())

    with conn.cursor() as cur:
        for i, cid in enumerate(ids):
            sub_cluster = cluster_id * 100 + int(predictions[i])
            new_boundary = 1.0 - float(max_probs[i])  # low confidence = high boundary
            cur.execute("""
                INSERT INTO claim_clusters
                    (claim_id, cluster_id, centroid_distance, second_centroid_dist,
                     boundary_ratio, silhouette_score, cluster_run_id)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (claim_id) DO UPDATE SET
                    cluster_id = EXCLUDED.cluster_id,
                    centroid_distance = EXCLUDED.centroid_distance,
                    second_centroid_dist = EXCLUDED.second_centroid_dist,
                    boundary_ratio = EXCLUDED.boundary_ratio,
                    silhouette_score = EXCLUDED.silhouette_score,
                    cluster_run_id = EXCLUDED.cluster_run_id,
                    computed_at = NOW()
            """, (cid, sub_cluster, float(max_probs[i]),
                  float(sorted(probas[i])[-2]) if len(sublabel_names) > 1 else 0.0,
                  new_boundary, float(sil[i]), new_run_id))

        # Write sub-cluster labels
        for j, name in enumerate(sublabel_names):
            sub_id = cluster_id * 100 + j
            count = int((predictions == j).sum())
            cur.execute("""
                INSERT INTO cluster_labels (cluster_run_id, cluster_id, label, sample_count)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (cluster_run_id, cluster_id) DO UPDATE SET
                    label = EXCLUDED.label, sample_count = EXCLUDED.sample_count
            """, (new_run_id, sub_id, f"Refined: {name}", count))

    conn.commit()

    result = {
        "status": "refined",
        "cluster_id": cluster_id,
        "run_id": new_run_id,
        "sublabels": sublabel_names,
        "counts": {name: int((predictions == i).sum()) for i, name in enumerate(sublabel_names)},
        "training_accuracy": round(train_acc, 4),
        "claims_reassigned": len(ids),
    }
    print(json.dumps(result))


def build_subcluster_label_prompt(samples):
    """Prompt asking the LLM for a concise theme name from sample claims."""
    body = "\n".join(f"- {s[:200]}" for s in samples[:10])
    return (
        "You are naming a sub-theme in a scientific knowledge graph.\n"
        "Representative claims:\n" + body +
        "\n\nReply with ONLY the theme name: 4-8 words, Title Case, no quotes, "
        "no punctuation, no explanation.\nTheme name:"
    )


def parse_subcluster_label(raw):
    """First non-empty line, stripped of quotes and trailing punctuation."""
    line = next((l.strip() for l in raw.splitlines() if l.strip()), "")
    return line.strip('"\'').rstrip(".,;:").strip()


def llm_label_subcluster(samples):
    """Label one subcluster via the Claude CLI, or '' when it gives no answer,
    so a CLI outage cannot block a split.

    `samples` is text any public-claim author writes, so the model gets no
    tool and no credential (lib.claude_cli.claude_cli_text)."""
    try:
        return parse_subcluster_label(claude_cli_text(
            build_subcluster_label_prompt(samples), model="claude-haiku-5-5"))
    except (RuntimeError, ValueError, OSError) as e:
        print(f"  sub-cluster label failed: {e}", file=sys.stderr)
        return ""


def auto_refine(conn, cluster_id, run_id, min_sub_size=50, min_silhouette=0.15,
                fit_sample=10000):
    """Embedding-subcluster one cluster and write the split into the same run.

    Sub-cluster labels: each kept sub-cluster's label is generated by the LLM
    from up to 10 of its PUBLIC members' texts (theme_lib.public_label_source):
    project_to_themes copies cluster_labels onto claim_themes.label, which
    every viewer of one member reads. The filter is on the SAMPLES only;
    withheld members still enter the UMAP/KMeans fit and are reassigned, so a
    split does not depend on visibility. A sub-cluster with no public member
    keeps the placeholder `cluster-<id>` and makes no LLM call.

    Memory-bounded for production cluster sizes (tens of thousands of members):
    ids+content are fetched first (small), embeddings are loaded in id-chunks via
    theme_lib (no multi-GB parse transient), and UMAP is FIT on a capped random
    sample then used to TRANSFORM all members — so peak memory does not grow with
    cluster size. (A full fit on ~57K members OOM'd a 1.9GB cgroup cap.)
    """
    import numpy as np

    # ids + content only (small); embeddings loaded separately, memory-safe.
    # Every member is fetched; `withheld` only keeps a non-public member's text
    # out of the label samples below.
    with conn.cursor() as cur:
        cur.execute(f"""
            SELECT c.id::text, c.content, NOT ({theme_lib.public_label_source("c")})
            FROM claim_clusters cc JOIN claims c ON c.id = cc.claim_id
            WHERE cc.cluster_run_id = %s AND cc.cluster_id = %s AND c.embedding IS NOT NULL
        """, (run_id, cluster_id))
        rows = cur.fetchall()
    if len(rows) < 2 * min_sub_size:
        return {"split": False, "reason": "too few claims", "n_subclusters": 0}

    ids = [r[0] for r in rows]
    contents = [r[1] for r in rows]
    withheld = [bool(r[2]) for r in rows]
    embs = theme_lib.load_embeddings_for_ids(conn, ids)

    # Fit UMAP on a capped sample, then transform every member into that frame —
    # bounds the fit cost regardless of cluster size.
    reducer = umap.UMAP(n_components=16, metric="cosine", n_neighbors=15,
                        min_dist=0.0, random_state=42)
    if len(ids) > fit_sample:
        fit_idx = np.random.RandomState(42).choice(len(ids), fit_sample, replace=False)
        reducer.fit(embs[fit_idx])
        reduced = reducer.transform(embs).astype(np.float32)
    else:
        reduced = reducer.fit_transform(embs).astype(np.float32)
    reduced = normalize(reduced, norm="l2")

    best_k, best_score, best_labels = 1, -1.0, None
    for k in range(2, min(8, len(rows) // min_sub_size) + 1):
        km = MiniBatchKMeans(n_clusters=k, n_init=5, random_state=42,
                             batch_size=min(512, len(reduced)))
        labels = km.fit_predict(reduced)
        score = silhouette_score(reduced, labels, sample_size=min(1000, len(reduced)))
        if score > best_score:
            best_k, best_score, best_labels = k, score, labels

    if best_k < 2 or best_score < min_silhouette:
        return {"split": False, "reason": f"no structure (sil={best_score:.3f})", "n_subclusters": 0}

    # Allocate new cluster ids monotonically above the run's current max so a
    # split can NEVER collide with a sibling cluster in the same consolidated
    # run (the V2 `cluster_id*100+sub` scheme only worked because V2 wrote each
    # refine to its own run_id; here all splits share one run). Claims of subs
    # too small to keep simply retain the parent id.
    with conn.cursor() as cur:
        cur.execute(
            "SELECT COALESCE(max(cluster_id), -1) + 1 FROM claim_clusters WHERE cluster_run_id = %s",
            (run_id,),
        )
        next_id = cur.fetchone()[0]

    written = 0
    with conn.cursor() as cur:
        for sub in range(best_k):
            members = [ids[i] for i in range(len(ids)) if best_labels[i] == sub]
            if len(members) < min_sub_size:
                continue
            new_cid = next_id + written
            # Public members' text only (theme_lib.public_label_source).
            samples = [contents[i] for i in range(len(ids))
                       if best_labels[i] == sub and not withheld[i]][:10]
            label = (llm_label_subcluster(samples) if samples else "") or f"cluster-{new_cid}"
            cur.execute("""
                UPDATE claim_clusters SET cluster_id = %s, computed_at = NOW()
                WHERE cluster_run_id = %s AND claim_id = ANY(%s::uuid[])
            """, (new_cid, run_id, members))
            cur.execute("""
                INSERT INTO cluster_labels (cluster_run_id, cluster_id, label, sample_count)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (cluster_run_id, cluster_id)
                DO UPDATE SET label = EXCLUDED.label, sample_count = EXCLUDED.sample_count
            """, (run_id, new_cid, label, len(members)))
            written += 1
    # Only persist when at least 2 subclusters were written: a single-subcluster
    # result means one group passed min_sub_size and the rest didn't — the cluster
    # was not actually split.  Roll back and report split=False so an orchestrator
    # can distinguish "fully resolved" from "partially split / structural noise".
    if written < 2:
        conn.rollback()
        return {"split": False, "reason": f"only {written} subcluster(s) met min_sub_size",
                "n_subclusters": written}
    conn.commit()
    return {"split": True, "n_subclusters": written, "silhouette": float(best_score)}


def runs_holding(conn, cluster_id):
    """The runs with a member of `cluster_id` a refine can use, newest first."""
    with conn.cursor() as cur:
        cur.execute("""
            SELECT cc.cluster_run_id::text
            FROM claim_clusters cc JOIN claims c ON c.id = cc.claim_id
            WHERE cc.cluster_id = %s AND c.embedding IS NOT NULL
            GROUP BY cc.cluster_run_id
            ORDER BY max(cc.computed_at) DESC
        """, (cluster_id,))
        return [r[0] for r in cur.fetchall()]


def main():
    parser = argparse.ArgumentParser(description="Interactive cluster refinement")
    parser.add_argument(
        "--database-url",
        default=None,
        help="Postgres URL (default: $MAINTENANCE_DATABASE_URL, then $DATABASE_URL; no built-in default)",
    )
    parser.add_argument("--cluster-id", type=int, required=False)
    parser.add_argument("--run-id", default=None,
                        help="Cluster run ID (default: the newest seeded run; the sub-clusters an "
                             "interactive refine writes are in a run of their own, printed as "
                             "run_id, which must be named here)")
    parser.add_argument("--auto", action="store_true",
                        help="Non-interactive: embedding-subcluster + LLM label")
    args = parser.parse_args()
    # No built-in default (backlog 62bdae04): with no flag and no
    # environment, maintenance_dsn() refuses instead of reaching a live database.
    args.database_url = args.database_url or maintenance_dsn()

    conn = get_connection(args.database_url)
    require_maintenance_session(conn)  # every mode writes

    if not args.run_id:
        # Not claim_clusters: it keeps one row per claim, so a claim no later
        # run assigned still names an older run.
        args.run_id = project_to_themes.latest_run_id(conn)
        print(f"Using run {args.run_id} (the newest seeded run; --run-id picks another)",
              file=sys.stderr)

    if not args.auto and args.cluster_id is None:
        parser.error("--cluster-id is required without --auto")

    if args.auto:
        if args.cluster_id is None:
            print("ERROR: --auto requires --cluster-id", file=sys.stderr); sys.exit(1)

    holders = runs_holding(conn, args.cluster_id)
    if args.run_id.lower() not in holders:
        where = (f"It has some in run(s) {', '.join(holders)}: name one with --run-id."
                 if holders else "No run has it.")
        print(f"ERROR: cluster {args.cluster_id} has no claims in run {args.run_id}. {where}",
              file=sys.stderr)
        sys.exit(1)

    if args.auto:
        import json as _json
        print(_json.dumps(auto_refine(conn, args.cluster_id, args.run_id)))
        conn.close(); return

    labeled_ids, labels, sublabel_names = interactive_label(conn, args.cluster_id, args.run_id)

    if not labeled_ids:
        print("No labels collected, exiting", file=sys.stderr)
        sys.exit(0)

    train_and_apply(conn, args.cluster_id, args.run_id, labeled_ids, labels, sublabel_names)
    conn.close()


if __name__ == "__main__":
    main()
