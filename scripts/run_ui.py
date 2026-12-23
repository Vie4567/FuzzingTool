"""Mở giao diện web cục bộ của Sentinel (chỉ 127.0.0.1).

  python scripts/run_ui.py [--port 8765] [--no-browser] [--output-base DIR]

Mỗi lượt quét trong giao diện chạy `run_sentinel.py scan --target ...` (cùng guard/budget/rate);
nút "Tiếp tục" ở mục Phiên chưa xong chạy `scan --session <thư mục>` để quét tiếp phiên đã dừng.
Chỉ quét target bạn được phép kiểm thử.
"""
import argparse
from pathlib import Path
import sys
import webbrowser

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--port", type=int, default=8765)
    cli.add_argument("--no-browser", action="store_true")
    cli.add_argument("--output-base", help="Thư mục chứa các phiên (mặc định output_samples/sentinel)")
    args = cli.parse_args(argv)
    if not 0 <= args.port <= 65535:
        print("Input error: --port out of range", file=sys.stderr)
        return 2
    from src.sentinel.webui import ScanManager, make_server
    server = make_server(args.port, manager=ScanManager(output_base=args.output_base))
    url = f"http://127.0.0.1:{server.server_port}/"
    print(f"Sentinel UI: {url}  (Ctrl+C để thoát)", file=sys.stderr)
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.closing = True
        server.manager.stop()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
