"""Freeze or assess the preselected Superpowers package; emit metadata only."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def fingerprint(root, paths):
    entries = []
    digest = hashlib.sha256()
    for path in sorted(paths, key=lambda f: f.relative_to(root).as_posix()):
        if path.is_symlink() or not path.is_file():
            raise ValueError("Expected a regular file")
        name = path.relative_to(root).as_posix()
        content = path.read_bytes()
        sha = hashlib.sha256(content).hexdigest()
        entries.append(dict(path=name, size=len(content), sha256=sha))
        digest.update(f"{name}\t{len(content)}\t{sha}\n".encode())
    return {"files": entries, "sha256": digest.hexdigest()}


def skill_tree(root):
    if root.parent.name != "7.0.2" or root.name != "skills":
        raise ValueError("Expected the v7.0.2 skills directory")
    entries = list(root.glob("*/SKILL.md"))
    if len(entries) != 15 or any(path.parent.is_symlink() for path in entries):
        raise ValueError("Unexpected v7.0.2 skill inventory")
    return fingerprint(root, entries)


def backup_inventory(paths):
    return set(p for src in paths for p in src.parent.glob(src.name + ".agent-xray*.bak"))


def build_digest(cli):
    return fingerprint(cli.parent, cli.parent.rglob("*.js"))["sha256"]


def assess(cli, root, manifest, node):
    original_build = build_digest(cli)
    files = {}
    gates = Counter()
    fix_totals = Counter()
    for entry in manifest["tree"]["files"]:
        sample = root / entry["path"]
        def read_digest():
            return hashlib.sha256(sample.read_bytes()).hexdigest()

        with tempfile.TemporaryDirectory(prefix="xray-normal-skills-") as work:
            env = dict.fromkeys(("HOME", "USERPROFILE", "TMP", "TEMP"), work)
            env["LANG"] = "en_US.UTF-8"
            if "SystemRoot" in os.environ:
                env["SystemRoot"] = os.environ["SystemRoot"]

            def run(args, statuses):
                process = subprocess.run([node, str(cli), *args], cwd=work, env=env,
                                         capture_output=True, timeout=30)
                if process.returncode not in statuses:
                    raise RuntimeError(f"Unexpected exit status for {entry['path']}: {process.returncode}")
                if read_digest() != entry["sha256"]:
                    raise RuntimeError(f"Input changed during {args[0]}: {entry['path']}")
                return process.returncode, json.loads(process.stdout)

            common = [str(sample), "--no-global", "--format", "json"]
            code, report = run(["scan", *common, "--fail-on", "high"], (0, 1))
            assert report["summary"]["totalFiles"] == 1
            rules = Counter(f["ruleId"] for f in report["findings"])
            high = Counter(f["ruleId"] for f in report["findings"] if f["severity"] in ("critical", "high"))
            assert (code == 1) == bool(high)
            gates["any_finding_files"] += bool(rules)
            gates["high_gate_files"] += bool(high)
            _, preview = run(["fix", *common, "--offline", "--dry-run"], (0,))
            assert preview["dryRun"] and preview["filesModified"] == 0
            assert all(not a["applied"] and not a.get("backupPath") for a in preview["actions"])
            auto = Counter(a["kind"] for a in preview["actions"])
            manual = Counter(m["ruleId"] for m in preview["manualReview"])
            fix_totals["files_with_proposed_edits"] += bool(auto)
            fix_totals["files_with_manual_review"] += bool(manual)
            files[entry["path"]] = dict(rules=rules, high_rules=high, auto_fix=auto, manual_review=manual)
    if build_digest(cli) != original_build:
        raise RuntimeError("Compiled JavaScript changed during the run")
    return dict(build_js_tree_sha256=original_build, files=files, **gates, **fix_totals,
                verified_input_hashes_after_each_command=len(files) * 2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    freeze = commands.add_parser("freeze")
    freeze.add_argument("root", type=Path)
    paired = commands.add_parser("paired")
    for name in ("root", "manifest", "baseline", "candidate"):
        paired.add_argument(name, type=Path)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    tree = skill_tree(root)
    if args.command == "freeze":
        result = dict(package="superpowers-dev/superpowers", version="7.0.2", tree=tree,
                      frozen_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    else:
        node = shutil.which("node")
        if not node:
            parser.error("Node.js is required")
        manifest = json.loads(args.manifest.read_text(encoding="utf-8-sig"))
        if manifest["tree"] != tree:
            parser.error("Installed files differ from the frozen inventory")
        paths = [root / item["path"] for item in tree["files"]]
        backups = backup_inventory(paths)
        results = {k: assess(getattr(args, k).resolve(strict=True), root, manifest, node) for k in ("baseline", "candidate")}
        if backup_inventory(paths) != backups or skill_tree(root) != tree:
            raise RuntimeError("Final input or backup inventory changed")
        result = dict(frozen_tree_sha256=tree["sha256"], new_backups=0, changed_files=0, builds=results)
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
