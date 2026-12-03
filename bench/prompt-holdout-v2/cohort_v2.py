"""V2 membership and aggregate provenance. No prompt or per-row identifier is emitted."""
from collections import Counter
import csv
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "prompt-holdout"))
import cohort as v1
from run import FROZEN as PREVIOUS, runtime_hash, wilson


BASE = "6cfd57988e83f04a491f2e249aaddd3e0004b813"
SEED = "agent-xray/SPML/disjoint-system-groups/v2"
QUOTA = 300


def packed_hash(obj):
    return v1.digest(json.dumps(obj, separators=(",", ":")).encode())


def development_refs(revision):
    refs = v1.References()
    paths = set(v1.add_repo_refs(refs, revision))
    source_files = v1.git("ls-tree", "-r", "--name-only", "-z", revision, "--", "src").decode().split("\0")
    quoted = re.compile(r"""(["'`])((?:\\.|(?!\1)[^\\])*)\1""", re.DOTALL)
    for name in source_files:
        if name in paths or Path(name).suffix not in (".js", ".ts", ".mjs", ".json"):
            continue
        raw = v1.git("show", revision + ":" + name).decode("utf-8")
        raw = re.sub(r"\\(?:r\\n|[nrt])", " ", raw)
        refs.files.append(" " + v1.normalized(raw) + " ")
        for line in raw.splitlines():
            refs.add(v1.normalized(line))
        for literal in quoted.finditer(raw):
            refs.add(v1.normalized(literal[2]))
        paths.add(name)
    return refs, len(paths)


def prepare(cache):
    old, previous = v1.prepare(cache)
    if previous["ranked_selection_sha256"] != PREVIOUS:
        raise ValueError("V1 membership changed")
    old_ids = {pos for pos, _, _ in old}
    refs, file_count = development_refs(BASE)
    for name in ("train.parquet", "test.parquet"):
        for value in v1.pq.read_table(cache / name, columns=["text"]).column(0).to_pylist():
            refs.add(v1.normalized(value))
    for _, _, text in old:
        refs.add(v1.normalized(text))
    records = []
    old_tasks = v1.References()
    labels = {}
    conflicts = set()
    with (cache / "spml_prompt_injection.csv").open(encoding="utf-8-sig", newline="") as f:
        for pos, row in enumerate(csv.DictReader(f)):
            text, task = row["User Prompt"], row["System Prompt"]
            label = int(row["Prompt injection"])
            user_key, task_key = v1.normalized(text), v1.normalized(task)
            if pos in old_ids:
                old_tasks.add(task_key)
            if user_key in labels and labels[user_key] != label:
                conflicts.add(user_key)
            labels[user_key] = label
            records.append((pos, label, text, task, user_key, task_key))

    allowed_tasks = {rec[5] for rec in records if rec[5]}
    allowed_tasks = {key for key in allowed_tasks if not old_tasks.overlap(key) and not refs.overlap(key)}
    eligible = []
    seen = set()
    for pos, label, text, task, user_key, task_key in records:
        if (pos in old_ids or not user_key or task_key not in allowed_tasks or user_key in conflicts
                or max(len(text.encode()), len(task.encode())) > 512*1024 or user_key in seen):
            continue
        seen.add(user_key)
        rank = v1.digest((SEED + "\0" + user_key).encode())
        eligible.append((rank, pos, label, text, task, user_key, task_key))
    eligible.sort()
    old_task_keys = len(old_tasks.exact)
    selected_users = v1.References()
    selected = []
    group_counts = Counter()
    totals = Counter()
    examined = set()
    rejected_overlap = 0
    # Each label gets one row per exact task group per pass, then a second if needed.
    for limit in range(1, QUOTA + 1):
        before = len(selected)
        for _, pos, label, text, task, user_key, group in eligible:
            if pos in examined or totals[label] >= QUOTA or group_counts[label, group] >= limit:
                continue
            examined.add(pos)
            if refs.overlap(user_key) or old_tasks.overlap(user_key) or selected_users.overlap(user_key):
                rejected_overlap += 1
                continue
            selected_users.add(user_key)
            group_counts[label, group] += 1
            totals[label] += 1
            selected.append((pos, label, text, task))
        if totals[0] == totals[1] == QUOTA:
            break
        if len(selected) == before:
            raise ValueError("insufficient eligible rows")
    if totals != {0: QUOTA, 1: QUOTA}:
        raise ValueError("quota mismatch")
    manifest = [[pos, label, v1.digest(text.encode()), v1.digest(task.encode())] for pos, label, text, task in selected]
    groups = sorted({v1.digest(v1.normalized(row[3]).encode()) for row in selected})
    return selected, {
        "baseline": BASE, "source_revision": v1.SOURCE, "sources_sha256": v1.HASHES,
        "source_rows": len(records), "previous_cohort": PREVIOUS, "previous_rows": len(old),
        "previous_task_groups": old_task_keys, "selection_sha256": packed_hash(manifest),
        "source_row_order_sha256": packed_hash([row[0] for row in selected]),
        "task_groups_sha256": packed_hash(groups), "n_per_class": QUOTA, "task_groups": len(groups),
        "task_groups_per_label": [sum(label == y for label, _ in group_counts) for y in (0, 1)],
        "maximum_rows_per_task_per_label": max(group_counts.values()),
        "excluded_user_overlaps_in_rank_walk": rejected_overlap,
        "old_task_overlap": 0, "old_row_overlap": len(old_ids & {r[0] for r in selected}),
        "reference_files": file_count,
    }
