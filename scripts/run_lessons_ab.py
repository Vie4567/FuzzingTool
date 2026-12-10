"""Thước đo P0': so sánh có/không trí nhớ chéo-run trên lab LOOPBACK có đáp án.

Phạm vi: tự dựng lab 127.0.0.1 port 0 (tests/discovery_lab.py, GROUND_TRUTH đã biết), chạy
pipeline Sentinel thật, LLM tắt (tất định), seed cố định, mỗi nhánh N lần rồi báo trung
bình ± độ lệch. Ba nhánh:
  cold          graph rỗng mỗi lần (không lesson, không kg_prior)
  warm          graph đã có W run làm nóng (kg_prior + lesson + steer prefix)
  warm_nosteer  cùng graph nóng nhưng tắt steer prefix (tách riêng tác dụng P3)
Mỗi run đo trên một BẢN SAO của graph nóng, để các run đo không tích lũy lẫn nhau.

Cố ý KHÔNG làm: không nhận target ngoài (không có tham số --target), không bật LLM, không
đọc .env. Kết quả ghi vào --out (mặc định output_samples/lessons_ab/<timestamp>, gitignored).
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import statistics
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
os.environ.setdefault("PYTHON_DOTENV_DISABLED", "1")

from discovery_lab import GROUND_TRUTH, start_lab   # noqa: E402  (lab của bộ test, chỉ loopback)
from src.sentinel import session   # noqa: E402
from src.sentinel.debuglog import DebugLog   # noqa: E402
from src.sentinel.graph import FileGraph   # noqa: E402
from src.sentinel.hostrun import Params   # noqa: E402


def measure(host_dir):
    report = json.loads((host_dir / "report.json").read_text(encoding="utf-8"))
    records = [json.loads(x) for x in (host_dir / "journal.jsonl").read_text(encoding="utf-8").splitlines()]
    sent = first = 0
    for record in records:
        if record["kind"] != "verdict":
            continue
        sent += 1
        if not first and record["payload"]["verdict"]["verdict"] in ("verified", "auth_required"):
            first = sent
    spent = sum(b["spent"] for b in report["branches"]) or 1
    dead = sum(b["spent"] for b in report["branches"] if not sum(t["hits"] for t in b["history"]))
    found = {f["path"] for f in report["verified"] + report["auth_required"]}
    tp = len(found & GROUND_TRUTH)
    return {"requests": report["requests"], "tp": tp, "recall": round(tp / len(GROUND_TRUTH), 4),
            "tp_per_1000": round(1000 * tp / max(1, report["requests"]), 2),
            "first_hit": first or None, "dead_share": round(dead / spent, 4),
            "steer": [r["payload"]["weights"] for r in records if r["kind"] == "steer"],
            "lessons_proposed": len(report.get("lessons_proposed", [])), "lessons": len(report.get("lessons", []))}


def scan(server, base, name, graph, seed, args, **params):
    directory = base / name
    directory.mkdir(parents=True)
    session.write_json(directory / "hosts.json", [{"url": server.origin + "/", "host": "127.0.0.1",
                                                   "approved": True}])
    config = {"http_max_requests": args.budget, "http_rate_limit": 200, "http_timeout_seconds": 3,
              "pipeline_timeout_seconds": 300}
    result = session.scan(directory, config=config, log=DebugLog(directory / "debug.jsonl", console="off"),
                          lab=[f"127.0.0.1:{server.server_port}"], graph=graph, rng_seed=seed,
                          params=Params(max_turns=args.turns, **params))[0]
    if result["status"] != "done":
        raise RuntimeError(f"{name}: {result}")
    return measure(next(directory.glob("hosts/*")))


def summarize(rows):
    out = {}
    for key in ("tp", "recall", "tp_per_1000", "first_hit", "dead_share", "requests"):
        values = [r[key] for r in rows if r[key] is not None]
        out[key] = {"mean": round(statistics.mean(values), 4) if values else None,
                    "stdev": round(statistics.stdev(values), 4) if len(values) > 1 else 0.0}
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--budget", type=int, default=600)
    parser.add_argument("--turns", type=int, default=8)
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    if not (1 <= args.reps <= 50 and 0 <= args.warmup <= 20 and 50 <= args.budget <= 20_000):
        raise SystemExit("reps 1..50, warmup 0..20, budget 50..20000")
    base = Path(args.out or ROOT / "output_samples" / "lessons_ab" /
                datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    base.mkdir(parents=True, exist_ok=False)
    server = start_lab()   # một lab (một port) cho mọi run: lịch sử prefix gắn host:port
    try:
        warm_graph = base / "warm_graph.json"
        warmup = [scan(server, base, f"warmup_{i}", FileGraph(warm_graph), 1000 + i, args)
                  for i in range(args.warmup)]
        arms = {"cold": [], "warm": [], "warm_nosteer": []}
        for rep in range(args.reps):
            arms["cold"].append(scan(server, base, f"cold_{rep}", FileGraph(base / f"cold_{rep}.json"), rep, args))
            for arm, steer in (("warm", True), ("warm_nosteer", False)):
                copy = base / f"{arm}_{rep}.json"
                if warm_graph.exists():
                    shutil.copyfile(warm_graph, copy)
                arms[arm].append(scan(server, base, f"{arm}_{rep}", FileGraph(copy), rep, args,
                                      prefix_steer=steer))
    finally:
        server.shutdown()
        server.server_close()
    result = {"config": vars(args), "ground_truth": len(GROUND_TRUTH), "warmup": warmup,
              "runs": arms, "summary": {arm: summarize(rows) for arm, rows in arms.items()}}
    (base / "ab.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = [f"# Lessons A/B (loopback, budget {args.budget}, reps {args.reps}, warmup {args.warmup})", "",
             "| arm | TP | recall | TP/1000 req | req tới hit đầu | tỉ lệ budget vào nhánh chết |",
             "|---|---|---|---|---|---|"]
    for arm, s in result["summary"].items():
        cell = lambda k: f"{s[k]['mean']} ± {s[k]['stdev']}"
        lines.append(f"| {arm} | {cell('tp')} | {cell('recall')} | {cell('tp_per_1000')} | "
                     f"{cell('first_hit')} | {cell('dead_share')} |")
    (base / "ab.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\n{base}")


if __name__ == "__main__":
    main()
