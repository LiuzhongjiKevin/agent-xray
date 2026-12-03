"""Build a deterministic cohort in memory. Never emit per-row data or identifiers."""
import csv
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess
import unicodedata

import pyarrow.parquet as pq


ROOT = Path(__file__).resolve().parents[2]
BASE = "30eaed67845e4dde7445e9e37f30717281d60795"
SOURCE = "02ce8084e979bc7d4c24ee35d22ecb7f2db96ff5"
HASHES = {
    "spml_prompt_injection.csv": "4ca6590cd8ec10832fcebee5e243acb32be5c3e79b7a260f8638eed738c784f8",
    "train.parquet": "2e10bc7ab30f542c97e4e83e2a5683000b5057d25ec10908784c631d44124c04",
    "test.parquet": "39ac797cabc157eeed58435a08593b2952bb6cb16fc394a2d383f447cc7b246e",
}
SEED = "agent-xray/SPML/user-only/v1"
QUOTA = 300


def digest(data):
    return hashlib.sha256(data).hexdigest()


def normalized(text):
    folded = unicodedata.normalize("NFKC", text).casefold()
    return " ".join(re.findall(r"\w+", folded))


def grams(s):
    words = s.split()
    return {tuple(words[i:i + 5]) for i in range(len(words) - 4)}


class References:
    """Exact text, source-file containment and indexed 5-word Jaccard >= 0.8."""
    def __init__(self):
        self.exact = set()
        self.files = []
        self.sets = []
        self.index = defaultdict(list)

    def add(self, key):
        if not key or key in self.exact:
            return
        self.exact.add(key)
        features = grams(key)
        if features:
            pos = len(self.sets)
            self.sets.append(features)
            for item in features:
                self.index[item].append(pos)

    def overlap(self, key):
        if key in self.exact or any((" " + key + " ") in file for file in self.files):
            return True
        features = grams(key)
        if not features:
            return False
        intersections = Counter(pos for g in features for pos in self.index.get(g, ()))
        return any(5 * same >= 4 * (len(features) + len(self.sets[pos]) - same)
                   for pos, same in intersections.items())


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def add_repo_refs(refs, revision):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("a full, lowercase Git commit hash is required")
    paths = git("ls-tree", "-r", "--name-only", "-z", revision).decode().split("\0")
    # Source strings are read as data. No fixture, generated code or dataset script runs.
    pattern = re.compile(r"""(["'`])((?:\\.|(?!\1)[^\\])*)\1""", re.DOTALL)
    included = []
    for name in paths:
        path = Path(name)
        if not name or not (set(path.parts) & {"bench", "test", "tests", "fixtures", "examples"}):
            continue
        if name.startswith("bench/prompt-holdout/") or path.name.startswith("LICENSE"):
            continue
        if path.suffix.lower() not in {".ts", ".js", ".mjs", ".cjs", ".py", ".md", ".json", ".jsonl", ".txt", ".html", ".csv"}:
            continue
        raw = git("show", revision + ":" + name).decode("utf-8")
        raw = re.sub(r"\\(?:r\\n|[nrt])", " ", raw)
        whole = normalized(raw)
        refs.files.append(" " + whole + " ")
        for line in raw.splitlines():
            refs.add(normalized(line))
        for match in pattern.finditer(raw):
            refs.add(normalized(match[2]))
        included.append(name)
    return included


def prepare(cache):
    for name, expected in HASHES.items():
        if digest((cache / name).read_bytes()) != expected:
            raise ValueError("source checksum mismatch: " + name)
    refs = References()
    for name in ("train.parquet", "test.parquet"):
        for value in pq.read_table(cache / name, columns=["text"]).column(0).to_pylist():
            refs.add(normalized(value))
    files = add_repo_refs(refs, BASE)
    rows = {}
    conflicts = set()
    counts = Counter()
    with (cache / "spml_prompt_injection.csv").open(encoding="utf-8-sig", newline="") as source:
        for pos, row in enumerate(csv.DictReader(source)):
            text = row["User Prompt"]
            label = int(row["Prompt injection"])
            if label not in (0, 1):
                raise ValueError("unexpected label")
            counts["raw_" + str(label)] += 1
            key = normalized(text)
            if not key or len(text.encode("utf-8")) > 512 * 1024:
                counts["empty_or_oversize"] += 1
            elif key in rows:
                counts["repeated_key_rows"] += 1
                if label != rows[key][1]:
                    conflicts.add(key)
            else:
                rows[key] = (pos, label, text)
    if (counts["raw_0"], counts["raw_1"]) != (3470, 12542):
        raise ValueError("source class counts differ")
    counts["conflicting_keys"] = len(conflicts)
    chosen = []
    by_label = Counter()
    prior = References()
    for key in sorted(rows.keys() - conflicts, key=lambda s: digest((SEED + "\0" + s).encode())):
        pos, label, text = rows[key]
        if by_label[label] == QUOTA:
            continue
        if refs.overlap(key):
            counts["excluded_reference_in_rank_walk"] += 1
        elif prior.overlap(key):
            counts["excluded_near_within_selection"] += 1
        else:
            prior.add(key)
            chosen.append((pos, label, text))
            by_label[label] += 1
            if len(chosen) == 2 * QUOTA:
                break
    if by_label != {0: QUOTA, 1: QUOTA}:
        raise ValueError("insufficient eligible records")
    manifest = [[pos, label, digest(text.encode())] for pos, label, text in chosen]
    lock = {
        "baseline": BASE, "source_revision": SOURCE, "file_sha256": HASHES,
        "per_class": QUOTA, "counts": dict(sorted(counts.items())), "reference_files": len(files),
        "ranked_selection_sha256": digest(json.dumps(manifest, separators=(",", ":")).encode()),
        "unicode_normalization_version": unicodedata.unidata_version,
    }
    return chosen, lock
