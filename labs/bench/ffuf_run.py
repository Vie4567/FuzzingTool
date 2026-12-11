"""Chạy ffuf "thủ công có context" theo các phase định sẵn cho MỘT lab loopback.

Phạm vi: chỉ target 127.0.0.1/localhost (từ chối host khác). Mỗi phase = một wordlist
trên một URL mẫu (FUZZ), có thể đệ quy vào các thư mục phase trước tìm được. Đếm request
= số dòng wordlist × (1 + số extension) cho mỗi lần chạy (ffuf gửi đúng chừng đó, không
tính các request tự hiệu chỉnh -ac). Token auth lấy từ biến môi trường BENCH_TOKEN và
KHÔNG ghi vào meta/log (header được che).

    python labs/bench/ffuf_run.py --plan labs/bench/ffuf_plan_vampi.json --out <dir>
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time
from urllib.parse import urlsplit

FFUF = os.environ.get("FFUF_PATH", r"C:\Users\khoaz\tools\ffuf\ffuf.exe")


def count_lines(path):
    with open(path, encoding="utf-8", errors="ignore") as handle:
        return sum(1 for line in handle if line.strip() and not line.startswith("#"))


def run_phase(base, phase, url, wordlist, out, args, headers):
    cmd = [FFUF, "-u", url, "-w", wordlist, "-rate", str(args.rate), "-t", str(args.threads),
           "-timeout", "10", "-ac", "-mc", phase.get("mc", "all"), "-fc", phase.get("fc", "404"),
           "-o", str(out), "-of", "json", "-s", "-noninteractive"]
    if phase.get("extensions"):
        cmd += ["-e", ",".join(phase["extensions"])]
    for header in headers:
        cmd += ["-H", header]
    if phase.get("method"):
        cmd += ["-X", phase["method"]]
    started = time.monotonic()
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=7200, check=False)
    lines = count_lines(wordlist)
    requests = lines * (1 + len(phase.get("extensions", [])))
    shown = [c if not c.lower().startswith("authorization:") else "Authorization: ***" for c in cmd]
    return {"url": url.replace(base, ""), "wordlist": Path(wordlist).name, "requests": requests,
            "seconds": round(time.monotonic() - started, 1), "output": out.name, "cmd": shown}


def found_dirs(out_files, base):
    dirs = set()
    for path in out_files:
        if not path.is_file():
            continue
        for row in json.loads(path.read_text(encoding="utf-8")).get("results", []):
            p = "/" + row["url"].split("://", 1)[-1].split("/", 1)[-1]
            last = p.rstrip("/").rsplit("/", 1)[-1]
            if row["status"] in (200, 204, 301, 302, 307, 308, 401, 403, 405) and "." not in last and p != "/":
                dirs.add(p.rstrip("/"))
    return sorted(dirs)


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("--plan", required=True)
    cli.add_argument("--out", required=True)
    cli.add_argument("--rate", type=int, default=50)
    cli.add_argument("--threads", type=int, default=20)
    args = cli.parse_args()
    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    base = plan["base"].rstrip("/")
    if urlsplit(base).hostname not in ("127.0.0.1", "localhost"):
        raise SystemExit("ffuf_run chỉ chạy trên lab loopback")
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    headers = list(plan.get("headers", []))
    if plan.get("auth") and os.environ.get("BENCH_TOKEN"):
        headers.append(f"Authorization: {plan['auth'].replace('{token}', os.environ['BENCH_TOKEN'])}")
    phases, outputs, started = [], [], time.monotonic()
    for index, phase in enumerate(plan["phases"]):
        wordlist = phase["wordlist"]
        if phase.get("under_found"):
            targets = [d for d in found_dirs(outputs, base) if not phase.get("only") or
                       any(d.startswith(x) for x in phase["only"])][:phase.get("max_dirs", 10)]
            urls = [f"{base}{d}/FUZZ" for d in targets]
        else:
            urls = [base + phase["path"]]
        for j, url in enumerate(urls):
            out = out_dir / f"ffuf_{index:02d}_{j:02d}.json"
            row = run_phase(base, phase, url, wordlist, out, args, headers)
            row["name"] = phase.get("name", f"phase{index}")
            phases.append(row)
            outputs.append(out)
            print(f"[{row['name']}] {row['url']} {row['wordlist']} req={row['requests']} t={row['seconds']}s",
                  flush=True)
    meta = {"base": base, "rate": args.rate, "threads": args.threads, "phases": phases,
            "requests": sum(p["requests"] for p in phases), "seconds": round(time.monotonic() - started, 1)}
    (out_dir / "ffuf_meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"requests": meta["requests"], "seconds": meta["seconds"]}))


if __name__ == "__main__":
    main()
