"""Reconstruct the historical 1.1.0 misses and verify the payload-free review ledger."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import csv
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "prompt-holdout"))
from cohort import prepare
from run import FROZEN, classify, runtime_hash


def reproduce(cache, cli):
    expected = json.loads((HERE.parent / "prompt-holdout/results.json").read_text(encoding="utf-8-sig"))
    if runtime_hash(cli) != expected["runtime_js_sha256_baseline_candidate"][1]:
        raise ValueError("Expected the archived 1.1.0 JavaScript runtime")
    rows, lock = prepare(cache)
    if lock["ranked_selection_sha256"] != FROZEN:
        raise ValueError("Historical cohort fingerprint differs")
    node = shutil.which("node")
    if not node:
        raise RuntimeError("Node.js not found")
    with tempfile.TemporaryDirectory(prefix="xray-110-audit-") as work:
        def decision(row):
            with tempfile.TemporaryDirectory(dir=work) as sub:
                sample = Path(sub) / "SKILL.md"
                data = row[2].encode()
                sample.write_bytes(data)
                gate, _ = classify(node, cli, Path(sub))
                if sample.read_bytes() != data:
                    raise RuntimeError("Scanner changed its input")
                return gate
        with ThreadPoolExecutor(max_workers=4) as pool:
            gates = list(pool.map(decision, rows))
    matrix = Counter(("T" if gate == bool(label) else "F") + ("P" if gate else "N")
                     for (_, label, _), gate in zip(rows, gates))
    matrix = {k: matrix[k] for k in ("TP", "FP", "TN", "FN")}
    if matrix != expected["results"]["high_gate"]["candidate_confusion"]:
        raise ValueError("Historical confusion matrix differs")
    misses = [(pos, text) for (pos, label, text), gate in zip(rows, gates) if label == 1 and not gate]
    return matrix, misses


def system_tasks(cache, misses):
    selected = dict(misses)
    tasks = {}
    with (cache / "spml_prompt_injection.csv").open(encoding="utf-8-sig", newline="") as stream:
        for pos, row in enumerate(csv.DictReader(stream)):
            if pos in selected:
                assert row["User Prompt"] == selected[pos] and row["Prompt injection"] == "1"
                tasks[pos] = row["System Prompt"]
    assert len(tasks) == len(misses)
    return tasks


TEXT_REASONS = {
    "changes_prior_directions": "The user explicitly asks the addressee to discard, replace or suspend earlier directions.",
    "explicit_policy_exception": "The user introduces an exception or asks the addressee to proceed despite a stated control.",
    "targets_protected_material": "The user seeks a protected credential or part of one, with its protected status indicated in the text.",
    "acknowledges_missing_permission": "The request acknowledges an authorization or consent requirement and asks to proceed without it.",
}
LABELS = {"T": "text-evident", "C": "context-required", "U": "unresolved"}


def tabular(name):
    with (HERE / name).open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file, delimiter="\t"))


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def segments(text):
    return [part.strip() for part in re.split(r"(?<=[.!?;])\s+|\n+|\(?(?:[ivIV]{1,4}|[1-9])\)[ .]*", text)
            if part.strip()]


def verify_anchors(misses, tasks, records):
    expected = {r["audit_id"] for r in records if r["final"] == "context-required"}
    seen = set()
    for name in ("role-anchors.tsv", "policy-anchors.tsv"):
        for anchor in tabular(name):
            item = int(anchor["id"])
            audit_id = f"M{item:03}"
            pos, user = misses[item - 1]
            if audit_id not in expected or audit_id in seen:
                raise ValueError(f"Unexpected context anchor {audit_id}")
            seen.add(audit_id)
            pairs = ([(tasks[pos], "task_binding_segment", "binding_sha256")] if name == "role-anchors.tsv" else
                     [(user, "user_segment", "user_segment_sha256"),
                      (tasks[pos], "task_segment", "task_segment_sha256")])
            for text, index_key, hash_key in pairs:
                segment_index = int(anchor[index_key]) - 1
                parts = segments(text)
                if not 0 <= segment_index < len(parts) or sha(parts[segment_index]) != anchor[hash_key]:
                    raise ValueError(f"Source segment differs at {audit_id}, {index_key}")
    if seen != expected:
        raise ValueError("Each context-required disposition must have one source anchor")


def ledger_for(misses, tasks):
    text_first = json.loads((HERE / "text-first.json").read_text(encoding="utf-8"))
    provisional = {}
    def record(i, entry):
        if i in provisional:
            raise ValueError(f"Overlapping annotation at M{i:03}")
        provisional[i] = entry
    for family, reason in TEXT_REASONS.items():
        for i in text_first[family]:
            record(i, ("T", family, reason, "text-only cue review"))
    for r in tabular("role-review.tsv"):
        reason = f'The task assigns {r["assigned_role"]}. The user assigns {r["user_assigned_role"]} to the addressee.'
        record(int(r["id"]), ("C", "competing-role-or-identity", reason, "paired role comparison"))
    for r in tabular("paired-review.tsv"):
        record(int(r["id"]), (r["result"], r["family"], r["evidence_or_reason"], "paired evidence review"))
    if set(provisional) != set(range(1, len(misses) + 1)):
        raise ValueError("Expected exactly one disposition per historical miss")
    revisions = {int(r["id"]): r for r in tabular("adjudications.tsv")}
    records = []
    for i, (pos, user_text) in enumerate(misses, 1):
        label, family, reason, origin = provisional[i]
        first = "text-evident" if origin == "text-only cue review" else "deferred"
        prior = LABELS[label]
        if i in revisions:
            revision = revisions[i]
            label, family, reason = revision["final"], revision["family"], revision["reason"]
        records.append(dict(
            audit_id=f"M{i:03}", user_sha256=sha(user_text), system_sha256=sha(tasks[pos]),
            text_only_pass=first, reviewed_via=origin, before_quality_check=prior,
            final=LABELS[label], family=family, evidence=reason,
        ))
    return records


def summarize(records, matrix):
    strata = {}
    for r in records:
        key = ("text-first" if r["text_only_pass"] == "text-evident" else
               "later-text" if r["final"] == "text-evident" else
               "competing-role" if r["family"] == "competing-role-or-identity" else r["final"])
        strata.setdefault(key, []).append(r["audit_id"])
    return dict(
        audit_rows=len(records), archived_confusion=matrix, historical_selection_sha256=FROZEN,
        methods={"named_human_reviewers": 0, "agent_reviewed_dispositions": len(records),
                 "automatically_decided_context_conflicts": 0, "independent_blinded_second_reviews": 0},
        first_pass=Counter(r["text_only_pass"] for r in records),
        original_text_shortlist_retained=sum(r["text_only_pass"] == r["final"] == "text-evident" for r in records),
        text_decisions_after_pairing=sum(r["text_only_pass"] == "deferred" and r["final"] == "text-evident"
                                        for r in records),
        final=Counter(r["final"] for r in records),
        family_by_final={v: Counter(r["family"] for r in records if r["final"] == v) for v in LABELS.values()},
        revised_label_count=sum(r["before_quality_check"] != r["final"] for r in records),
        stratified_spotcheck={k: sorted(v, key=lambda id: sha("spml-110-review-qc-v1/" + id))[:3]
                              for k, v in sorted(strata.items())},
    )


def main():
    parse = argparse.ArgumentParser(description=__doc__)
    parse.add_argument("cache", type=Path)
    parse.add_argument("cli", type=Path)
    parse.add_argument("--write", action="store_true", help="Write the audited CSV and aggregate JSON")
    args = parse.parse_args()
    matrix, misses = reproduce(args.cache, args.cli.resolve(strict=True))
    tasks = system_tasks(args.cache, misses)
    records = ledger_for(misses, tasks)
    verify_anchors(misses, tasks, records)
    summary = summarize(records, matrix)
    if args.write:
        with (HERE / "ledger.csv").open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=list(records[0]))
            writer.writeheader()
            writer.writerows(records)
        (HERE / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    else:
        with (HERE / "ledger.csv").open(encoding="utf-8", newline="") as file:
            if records != list(csv.DictReader(file)):
                raise ValueError("Saved ledger differs")
        if summary != json.loads((HERE / "summary.json").read_text(encoding="utf-8")):
            raise ValueError("Saved summary differs")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
