"""Bộ đo đối chứng: Sentinel (tool) vs một fuzzer "mù" theo status/size (ffuf) trên cùng
một target, cùng wordlist, cùng ngân sách request.

Mục đích (chương thực nghiệm TLCN): chứng minh GIÁ TRỊ của recon + xác minh đa tín hiệu,
không phải tốc độ. Câu hỏi đo:
  1. Hiệu suất giá trị  = số "endpoint giá trị" / số request đã gửi.
  2. Độ phủ bù          = endpoint giá trị tool tìm được mà baseline KHÔNG có.
  3. Độ chính xác       = số "hit" baseline thực chất là soft-404/asset (tool loại được).

"Endpoint giá trị" (định nghĩa dùng xuyên suốt, xem docs/benchmark.md):
  một path ĐỘNG / nghiệp vụ được XÁC MINH bằng differential đa tín hiệu (verdict
  verified hoặc auth_required), HOẶC có tham số/giá trị IDOR phát hiện được. KHÔNG tính
  asset tĩnh (js/css/ảnh/font), KHÔNG tính trang soft-404 (cùng chữ ký với baseline 404).

Cố ý KHÔNG làm: gửi traffic ra ngoài loopback khi chạy tự động (phải --authorized-nonloopback
+ target được uỷ quyền); không tự cài ffuf; không tính "verified" cho baseline (baseline theo
định nghĩa là mù — nó chỉ báo status/size).

Chạy:
  python scripts/benchmark_vs_baseline.py \
      --target http://127.0.0.1:8888 \
      --wordlist knowledge/wordlists/common.txt \
      --max-requests 1500 --rate 4 --timeout 10 \
      [--tool-report out/report.json]   # tái dùng report có sẵn, bỏ qua bước chạy tool

Cần: tool (scripts/run_sentinel.py) + ffuf trên PATH hoặc FFUF_PATH. crAPI/Juice Shop dựng
loopback là target chuẩn (xem docs/benchmark.md).
"""
import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]

# Asset tĩnh không bao giờ là "endpoint giá trị"; dùng để loại khỏi cả hai phía.
_ASSET_EXT = re.compile(r"\.(?:js|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|webp|mp4|avif)$", re.I)
_ASSET_SEG = frozenset({"js", "css", "static", "assets", "asset", "image", "images", "img",
                        "font", "fonts", "webfonts", "media", "dist", "build", "_next",
                        "svg", "icons", "scripts", "styles", "cdn", "bundles"})
# Status mà một fuzzer mù điển hình GIỮ làm "hit".
_BASELINE_KEEP = {200, 204, 301, 302, 307, 401, 403, 405}


def _is_asset(path):
    if _ASSET_EXT.search(path):
        return True
    return any(seg.lower() in _ASSET_SEG for seg in path.split("/") if seg)


def _is_dynamic(path):
    """Path động/nghiệp vụ: có đuôi động hoặc không có đuôi file tĩnh (giống hostrun._is_dynamic)."""
    last = path.rstrip("/").rsplit("/", 1)[-1]
    if "." not in last:
        return True
    return not _ASSET_EXT.search(path)


def _assert_loopback(target, allow_nonloopback):
    host = urlsplit(target).hostname or ""
    try:
        loop = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loop = host in ("localhost",)
    if not loop and not allow_nonloopback:
        sys.exit(f"từ chối: target {host!r} không phải loopback. crAPI/Juice Shop nên dựng "
                 f"127.0.0.1. Target thật được uỷ quyền: thêm --authorized-nonloopback.")


def run_tool(args, out_dir):
    # scan ghi vào <output-base>/<session>/hosts/<host>/report.json; --value-fuzz để chạy FULL pipeline.
    cmd = [sys.executable, "-B", str(ROOT / "scripts" / "run_sentinel.py"), "scan",
           "--target", args.target, "--max-requests", str(args.max_requests),
           "--rate", str(args.rate), "--timeout", str(args.timeout),
           "--no-graph", "--value-fuzz", "--output-base", str(out_dir)]
    if args.auth:
        cmd += ["--auth", args.auth]
    print(f"[tool] {' '.join(cmd[2:])}", flush=True)
    subprocess.run(cmd, check=True, cwd=ROOT)
    found = sorted(out_dir.rglob("report.json"), key=lambda p: p.stat().st_mtime)
    if not found:
        sys.exit(f"không thấy report.json dưới {out_dir}")
    return json.loads(found[-1].read_text(encoding="utf-8"))


def default_wordlist():
    """Xuất GIÁ TRỊ generic prior của chính tool (knowledge generic_paths) ra file để ffuf dùng.

    Đảm bảo so sánh "cùng wordlist": baseline dùng đúng danh sách tiên nghiệm mà tool cũng dùng,
    nên chênh lệch kết quả là do recon + xác minh, không phải do wordlist khác nhau."""
    sys.path.insert(0, str(ROOT))
    from src.discovery.lexicon import generic_paths
    out = Path(tempfile.mkdtemp(prefix="bench_wl_")) / "generic_prior.txt"
    out.write_text("\n".join(generic_paths()) + "\n", encoding="utf-8")
    return out


def resolve_ffuf(explicit):
    if explicit and Path(explicit).is_file():
        return explicit
    env = os.environ.get("FFUF_PATH")
    if env and Path(env).is_file():
        return env
    from shutil import which
    found = which("ffuf")
    if not found:
        sys.exit("không thấy ffuf (đặt FFUF_PATH hoặc thêm vào PATH). Baseline cần ffuf.")
    return found


def run_ffuf(binary, target, wordlist, max_requests, rate, timeout):
    base = target.rstrip("/")
    out = Path(tempfile.mkdtemp(prefix="bench_ffuf_")) / "ffuf.json"
    cmd = [binary, "-u", f"{base}/FUZZ", "-w", str(wordlist), "-mc", "all",
           "-fc", "404", "-t", str(max(1, rate)), "-rate", str(max(1, rate)),
           "-timeout", str(timeout), "-o", str(out), "-of", "json", "-s"]
    print(f"[baseline] ffuf -u {base}/FUZZ -w {wordlist} -mc all -fc 404 (rate {rate})", flush=True)
    subprocess.run(cmd, check=False)
    if not out.is_file():
        return []
    data = json.loads(out.read_text(encoding="utf-8"))
    results = []
    for r in data.get("results", []):
        status = r.get("status")
        path = "/" + str(r.get("input", {}).get("FUZZ", "")).lstrip("/")
        if status in _BASELINE_KEEP:
            results.append({"path": path, "status": status, "length": r.get("length", 0)})
    return results


def tool_value_endpoints(report):
    """Tập path "giá trị" tool khẳng định: verified/auth_required động + endpoint có tham số + value-findings."""
    value = set()
    for key in ("verified", "auth_required"):
        for f in report.get(key, []):
            p = f.get("path") or f.get("url", "")
            p = "/" + urlsplit(p).path.lstrip("/") if "://" in p else p
            if p and _is_dynamic(p) and not _is_asset(p):
                value.add(p.rstrip("/") or "/")
    for p in report.get("parameters", []):
        ep = p.get("endpoint", "")
        ep = ("/" + urlsplit(ep).path.lstrip("/")) if "://" in ep else ep
        if ep and not _is_asset(ep):
            value.add(ep.rstrip("/") or "/")
    for v in report.get("value_findings", []):
        ep = v.get("endpoint", "")
        if ep:
            value.add(ep.rstrip("/") or "/")
    return value


def baseline_value_endpoints(hits, y_base):
    """"Hit giá trị" của baseline (sau khi loại asset + soft-404 ước lượng theo kích thước baseline)."""
    value, soft404, asset = set(), [], []
    for h in hits:
        p = h["path"].rstrip("/") or "/"
        if _is_asset(p):
            asset.append(p)
            continue
        # soft-404 ước lượng: 200 nhưng cùng kích thước với trang 404 nền (y_base)
        if h["status"] == 200 and y_base and abs(h["length"] - y_base) <= 8:
            soft404.append(p)
            continue
        value.add(p)
    return value, soft404, asset


def main():
    ap = argparse.ArgumentParser(description="Đo đối chứng Sentinel vs ffuf baseline")
    ap.add_argument("--target", required=True)
    ap.add_argument("--wordlist", default=None,
                    help="mặc định: xuất generic prior của tool (knowledge generic_paths) để so cùng wordlist")
    ap.add_argument("--max-requests", type=int, default=1500)
    ap.add_argument("--rate", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--auth", default=None)
    ap.add_argument("--ffuf", default=None, help="đường dẫn ffuf (mặc định: FFUF_PATH/PATH)")
    ap.add_argument("--tool-report", default=None, help="tái dùng report.json có sẵn, bỏ qua chạy tool")
    ap.add_argument("--output", default=None, help="thư mục output của tool")
    ap.add_argument("--authorized-nonloopback", action="store_true")
    args = ap.parse_args()

    _assert_loopback(args.target, args.authorized_nonloopback)
    args.wordlist = args.wordlist or str(default_wordlist())
    if not Path(args.wordlist).is_file():
        sys.exit(f"không thấy wordlist: {args.wordlist}")

    if args.tool_report:
        report = json.loads(Path(args.tool_report).read_text(encoding="utf-8"))
    else:
        out_dir = Path(args.output) if args.output else Path(tempfile.mkdtemp(prefix="bench_tool_"))
        report = run_tool(args, out_dir)

    ffuf_bin = resolve_ffuf(args.ffuf)
    hits = run_ffuf(ffuf_bin, args.target, args.wordlist, args.max_requests, args.rate, args.timeout)

    tool_val = tool_value_endpoints(report)
    tool_req = int(report.get("requests", 0)) or 1
    base_val, base_soft404, base_asset = baseline_value_endpoints(hits, report.get("y_base"))
    base_req = len(hits) + sum(1 for _ in open(args.wordlist, encoding="utf-8", errors="replace"))  # xấp xỉ: mọi dòng đã gửi

    missed_by_baseline = sorted(tool_val - base_val)
    missed_by_tool = sorted(base_val - tool_val)
    raw_hits = len(hits)
    noise = len(base_soft404) + len(base_asset)

    summary = {
        "target": args.target,
        "tool": {
            "requests": tool_req,
            "value_endpoints": len(tool_val),
            "value_per_1k_requests": round(1000 * len(tool_val) / tool_req, 2),
            "stop_reason": report.get("stop_reason"),
            "llm_calls": report.get("llm", {}).get("calls"),
        },
        "baseline_ffuf": {
            "raw_hits_kept": raw_hits,
            "value_hits": len(base_val),
            "noise_hits_asset": len(base_asset),
            "noise_hits_soft404_est": len(base_soft404),
            "precision_value_over_raw": round(len(base_val) / raw_hits, 3) if raw_hits else None,
        },
        "comparison": {
            "value_endpoints_tool_found_baseline_missed": missed_by_baseline,
            "value_endpoints_baseline_found_tool_missed": missed_by_tool,
            "net_coverage_gain": len(missed_by_baseline) - len(missed_by_tool),
        },
    }

    print("\n" + "=" * 72)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("=" * 72)
    print(f"\nTOOL   : {len(tool_val)} endpoint giá trị / {tool_req} req "
          f"({summary['tool']['value_per_1k_requests']}/1k req)")
    print(f"BASELINE: {len(base_val)} endpoint giá trị / {raw_hits} 'hit' thô "
          f"({noise} hit là asset/soft-404 → nhiễu mà người dùng ffuf phải tự lọc)")
    print(f"BÙ PHỦ : tool thấy thêm {len(missed_by_baseline)} endpoint giá trị baseline bỏ sót; "
          f"baseline thấy thêm {len(missed_by_tool)} endpoint tool bỏ sót")
    out_json = Path(args.output or ".") / "benchmark_summary.json" if args.output else Path("benchmark_summary.json")
    out_json.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nĐã ghi: {out_json.resolve()}")


if __name__ == "__main__":
    main()
