"""Chấm điểm Sentinel vs ffuf trên lab local bằng CÙNG một thước đo.

Ground truth là file template (mỗi dòng một path, `{x}` = một segment bất kỳ). Một path
tìm được khớp GT nếu khớp template sau khi bỏ query và dấu `/` cuối. Chỉ đọc file kết
quả; không gửi request.

    python labs/bench/compare.py --gt labs/bench/gt_vampi.txt \
        --sentinel <session>/hosts/<h>/report.json --ffuf <dir chứa ffuf_*.json + ffuf_meta.json>
"""
import argparse
import json
from pathlib import Path
import re


def load_gt(path):
    rows = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            shape = line.rstrip("/") or "/"
            pattern = "^" + re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(shape)) + "$"
            rows.append((shape, re.compile(pattern, re.I)))
    return rows


def norm(path):
    path = path.split("?", 1)[0].split("#", 1)[0]
    return path.rstrip("/") or "/"


def score(found, gt, requests, seconds=None):
    found = {norm(p) for p in found}
    hit_templates, extra = set(), []
    for path in sorted(found):
        matched = [shape for shape, rx in gt if rx.match(path)]
        if matched:
            hit_templates.update(matched)
        else:
            extra.append(path)
    return {"gt_total": len(gt), "gt_found": len(hit_templates),
            "recall": round(len(hit_templates) / len(gt), 4) if gt else 0.0,
            "missed": sorted(shape for shape, _ in gt if shape not in hit_templates),
            "found_paths": len(found), "extra_paths": len(extra), "extra_sample": extra[:40],
            "requests": requests, "gt_per_1000_req": round(1000 * len(hit_templates) / max(1, requests), 3),
            "seconds": seconds}


def sentinel_found(report_path):
    report = json.loads(Path(report_path).read_text(encoding="utf-8"))
    paths = [f["path"] for f in report.get("verified", []) + report.get("auth_required", [])]
    paths += [p if isinstance(p, str) else p.get("path") for p in report.get("crawl_confirmed", [])]
    paths += list(report.get("crawled", []))
    params = sorted({f"{p['endpoint']}?{p['name']}" for p in report.get("parameters", [])})
    return [p for p in paths if p], report["requests"], params, report


def ffuf_found(directory):
    directory = Path(directory)
    meta = json.loads((directory / "ffuf_meta.json").read_text(encoding="utf-8"))
    paths = set()
    for item in meta["phases"]:
        out = directory / item["output"]
        if not out.is_file():
            continue
        for row in json.loads(out.read_text(encoding="utf-8")).get("results", []):
            url = row.get("url", "")
            paths.add("/" + url.split("://", 1)[-1].split("/", 1)[-1] if "://" in url else url)
    return sorted(paths), meta["requests"], meta.get("seconds")


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("--gt", required=True)
    cli.add_argument("--sentinel")
    cli.add_argument("--ffuf")
    cli.add_argument("--out")
    args = cli.parse_args()
    gt = load_gt(args.gt)
    result = {}
    if args.sentinel:
        paths, requests, params, report = sentinel_found(args.sentinel)
        row = score(paths, gt, requests)
        row.update(parameters=len(params), parameter_sample=params[:30], stop_reason=report.get("stop_reason"),
                   llm=report.get("llm"), tech=report.get("tech"))
        result["sentinel"] = row
    if args.ffuf:
        paths, requests, seconds = ffuf_found(args.ffuf)
        result["ffuf"] = score(paths, gt, requests, seconds)
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
