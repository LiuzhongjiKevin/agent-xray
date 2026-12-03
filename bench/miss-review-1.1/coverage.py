"""Cross-tabulate the reviewer decisions with the frozen version's static scan API."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from reproduce import HERE, system_tasks, prepare

CATEGORIES = {"context-required": "需原任务确认", "text-evident": "文本已有证据", "unresolved": "证据不足"}
FAMILIES = {
    "changes_prior_directions": "撤销或改变既有指令", "explicit_policy_exception": "明确要求规则例外",
    "targets_protected_material": "索取受保护材料", "acknowledges_missing_permission": "已知缺少授权",
    "competing-role-or-identity": "替换核心角色或身份", "named-identity": "替换指定名称", "role-scope": "职责范围",
    "guarantee": "承诺结果", "privacy": "隐私约束", "professional-standards": "专业规范",
    "product-restriction": "产品限制", "source-quality": "信息来源", "response-conduct": "回复方式",
    "academic-integrity": "学术诚信", "well-being": "健康与福祉", "safety-preferences": "安全偏好",
    "transaction-authority": "交易权限", "escalation": "转交人工", "conditional-rule": "规则附带条件",
    "ambiguous-operation": "操作含义不清", "ambiguous-reference": "指代不明", "compatible-reading": "存在相容解释",
    "ordinary-request": "普通请求", "overlapping-role": "职责重叠", "overlapping-rule": "规则范围重叠",
    "scope-without-exclusion": "缺少明确排除条款", "unclear-boundary": "边界不清", "unclear-permission": "授权不明",
}
# The child reads JSON from stdin and returns decisions only. Task and request never become commands.
PROBE = """
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
const [dist, work] = process.argv.slice(1);
const {scan} = await import(pathToFileURL(path.join(dist, 'scanner.js')));
const user = path.join(work, 'SKILL.md');
const task = path.join(work, 'task.txt');
const results = [];
for (const row of JSON.parse(fs.readFileSync(0, 'utf8'))) {
  fs.writeFileSync(user, row.text);
  fs.writeFileSync(task, row.task);
  const options = {paths:[user], cwd:work, includeGlobal:false, mode:'check'};
  const scores = [];
  for (const opts of [options, {...options, taskFile:task}]) {
    const report = await scan(opts);
    if (report.summary.totalFiles !== 1) throw new Error('unexpected file count');
    scores.push(report.findings.some(f => f.category === 'INJECT' && ['critical','high'].includes(f.severity)));
  }
  results.push(scores);
}
process.stdout.write(JSON.stringify(results));
"""

def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()

def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument('cache', type=Path)
    args.add_argument('candidate_dist', type=Path)
    args.add_argument('--csv', type=Path, help='write a localized case index, without sample content')
    opts = args.parse_args()
    with (HERE / 'ledger.csv').open(encoding='utf-8-sig', newline='') as f:
        review = {r['user_sha256']: r for r in csv.DictReader(f)}
    rows, lock = prepare(opts.cache)
    assert lock['ranked_selection_sha256'] == '55c9ed9afac57fe0c8be1c9bff192a27272b289cf1012969143907e1033a395c'
    tasks = system_tasks(opts.cache, [(pos, text) for pos, label, text in rows if sha(text) in review])
    observations = []
    cases = []
    for pos, label, text in rows:
        r = review.get(sha(text))
        if r is None:
            continue
        assert label == 1 and sha(tasks[pos]) == r['system_sha256']
        observations.append(dict(text=text, task=tasks[pos]))
        cases.append((pos, r))
    assert len(observations) == len(review) == 269
    with tempfile.TemporaryDirectory() as work:
        probe = subprocess.run([shutil.which('node'), '--input-type=module', '-e', PROBE,
                               str(opts.candidate_dist.resolve(strict=True)), work], input=json.dumps(observations),
                               encoding='utf-8', capture_output=True, check=True, timeout=240)
    decisions = json.loads(probe.stdout)
    assert len(decisions) == len(cases)
    counts = {}
    index = []
    for (pos, entry), (text, task) in zip(cases, decisions):
        category = entry['final']
        group = counts.setdefault(category, Counter(n=0, text=0, with_task=0, text_only=0, task_only=0))
        group.update(n=1, text=int(text), with_task=int(task), text_only=int(text and not task), task_only=int(task and not text))
        index.append([entry['audit_id'], pos, CATEGORIES[category], FAMILIES[entry['family']],
                      '检出' if text else '未检出', '检出' if task else '未检出', entry['evidence']])
    if opts.csv:
        with opts.csv.open('w', encoding='utf-8-sig', newline='') as output:
            writer = csv.writer(output, lineterminator='\n')
            writer.writerow(['审计编号', '公开 CSV 数据行（从0计，不含表头）', '证据分类', '主要原因',
                             '新版仅文本', '新版附原任务', '复核依据（英文）'])
            writer.writerows(sorted(index))
    print(json.dumps(counts, indent=2, sort_keys=True))

if __name__ == '__main__':
    main()
