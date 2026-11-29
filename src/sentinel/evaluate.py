"""F-13 + §14: chỉ số wordlist, so sánh các phiên (act/shadow) và hiệu chỉnh tham số.

Chỉ đọc journal/report (không HTTP), trừ `calibrate` chạy scan trên LAB do người
điều hành liệt kê. Q chỉ có khi có ground truth.
"""
import itertools
import json
from pathlib import Path
import statistics
import tempfile

from src.discovery.candidates import Candidate
from src.discovery.journal import read_journal
from src.discovery.metrics import compute


def host_metrics(records, *, total_requests, grounded_words, ground_truth=None, crawled=()):
    sent, findings, curve = [], {}, []
    for record in records:
        if record["kind"] != "verdict":
            continue
        path, origin, group, words = record["payload"]["candidate"]
        verdict = record["payload"]["verdict"]
        sent.append(Candidate(path, origin, group, tuple(words), sources={origin}))
        findings[path] = verdict
        if verdict["verdict"] in ("verified", "auth_required"):
            curve.append((verdict.get("requests_at", len(sent)), len(curve) + 1))
    return compute(sent, findings, total_requests=total_requests, curve=curve,
                   grounded_words=set(grounded_words), context_words=set(grounded_words),
                   ground_truth=ground_truth, extra_discovered=crawled)


def compare(session_dirs):
    """Một dòng cho mỗi (phiên, host): để so act với shadow cùng target, cùng ngân sách."""
    rows = []
    for directory in session_dirs:
        for file in sorted(Path(directory).glob("hosts/*/report.json")):
            report = json.loads(file.read_text(encoding="utf-8"))
            records = read_journal(file.parent / "journal.jsonl")
            decisions = [r["payload"] for r in records if r["kind"] == "decision"]
            asked = [d for d in decisions if d["llm_choice"]]
            same = sum(d["llm_choice"]["args"] == d["baseline_choice"]["args"]
                       and d["llm_choice"]["action"] == d["baseline_choice"]["action"] for d in asked)
            metrics = report["metrics"]
            rows.append({"session": Path(directory).name, "host": report["host"], "rollout": report.get("rollout"),
                         "requests": report["requests"], "llm_decisions": len(asked),
                         "llm_agrees_with_baseline": round(same / len(asked), 3) if asked else None,
                         **{k: metrics.get(k) for k in ("hit_rate", "tp_per_1000_requests", "auc_norm",
                                                        "precision", "recall", "Q")}})
    return rows


def choose(scores, order):
    """§14 bước 3: Q trung bình cao nhất; chênh < 1 độ lệch chuẩn thì lấy cấu hình
    đứng trước trong lưới (giá trị đơn giản hơn do người viết lưới xếp)."""
    means = {k: statistics.mean(v) for k, v in scores.items()}
    best = max(order, key=lambda k: means[k])
    spread = statistics.pstdev(scores[best]) if len(scores[best]) > 1 else 0.0
    return next(k for k in order if means[best] - means[k] <= spread)


def calibrate(grid, labs, runner, *, repeats=3):
    """grid: {tham số: [giá trị]}; labs: [{url, truth}]; runner(params, lab, dir) -> Q.
    Trả về bảng, cấu hình được chọn và điểm leave-one-out."""
    names = sorted(grid)
    configs = [json.dumps(dict(zip(names, values)), sort_keys=True)
               for values in itertools.product(*(grid[n] for n in names))]
    table = {c: {lab["url"]: [] for lab in labs} for c in configs}
    for config in configs:
        for lab in labs:
            for _ in range(repeats):
                with tempfile.TemporaryDirectory() as directory:
                    table[config][lab["url"]].append(runner(json.loads(config), lab, Path(directory)))

    def pick(urls):
        return choose({c: [q for u in urls for q in table[c][u]] for c in configs}, configs)

    urls = [lab["url"] for lab in labs]
    held_out = []
    if len(urls) > 1:
        for url in urls:
            chosen = pick([u for u in urls if u != url])
            held_out.append({"held_out": url, "config": json.loads(chosen),
                             "Q": round(statistics.mean(table[chosen][url]), 4)})
    selected = pick(urls)
    return {"selected": json.loads(selected), "leave_one_out": held_out,
            "table": [{"config": json.loads(c), "lab": u, "Q": [round(q, 4) for q in table[c][u]]}
                      for c in configs for u in urls]}
