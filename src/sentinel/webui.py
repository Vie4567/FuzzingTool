"""Giao diện web cục bộ cho `run_sentinel.py scan`: nhập target, theo dõi pha/hoạt động, kết quả, lỗi.

Phạm vi:
- Server stdlib (ThreadingHTTPServer) CHỈ bind loopback; mỗi lần khởi động sinh một token
  ngẫu nhiên. API ghi (POST) đòi header X-Sentinel-Token + JSON; mọi request đòi Host là
  loopback:port (chống DNS rebinding). Không trả header CORS.
- Mỗi lượt quét chạy `scripts/run_sentinel.py scan --target ...` thành tiến trình con: toàn bộ
  guard, budget, rate, scope, stop-on-401/403/429 của CLI giữ nguyên, UI không gửi HTTP tới target.
- Tiến độ đọc từ `debug.jsonl` (đã sanitize) và `journal.jsonl` (requests_total) của phiên; kết
  quả cuối đọc từ stdout JSON + `report.json`. Đẩy về trình duyệt bằng Server-Sent Events.
- Tiếp tục phiên dở dang: liệt kê phiên một-target chưa xong trong thư mục đầu ra, chạy
  `scan --session <thư mục>`. Target lấy từ hosts.json, ngân sách lấy từ journal (CLI từ chối
  resume nếu đổi một trong hai); các tùy chọn khác theo form hiện tại.
- Xoá phiên dở dang (theo TÊN): từ chối phiên đang chạy, phiên đã xong và phiên mà tiến trình khác
  đang giữ khoá (session.lock).

KHÔNG làm: chạy nhiều lượt quét song song, recon/approve nhiều host, nhận secret (chỉ nhận ĐƯỜNG DẪN
file auth profile — profile vốn không chứa secret), phục vụ file tùy ý từ đĩa, resume thư mục nằm
ngoài thư mục đầu ra (chỉ nhận TÊN phiên).
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit

from src.coordinator.validation import InputValidationError
from src.engine.target import parse_target_url

ROOT = Path(__file__).resolve().parents[2]
STATIC = Path(__file__).resolve().parent / "webui_static"
RUNNER = ROOT / "scripts" / "run_sentinel.py"
DEFAULT_OUTPUT = ROOT / "output_samples" / "sentinel"   # = src.sentinel.session.DEFAULT_OUTPUT (tránh import nặng)
SESSION_NAME = re.compile(r"^\d{8}T\d{6}Z_[0-9a-f]{8}$")   # tên do session.new_session_dir đặt
MAX_SESSIONS = 30
TAIL_BYTES = 256 * 1024
_REQUESTS_TOTAL = re.compile(rb'"requests_total":(\d+)')
MAX_EVENTS = 50_000
MAX_TEXT = 1500
MAX_LIST = 1000
_LIMITS = {   # tên field -> (cờ CLI, kiểu, min, max, mặc định) — khớp _config/cmd_scan của run_sentinel
    "max_requests": ("--max-requests", int, 1, 1_000_000, 1000),
    "rate": ("--rate", float, 0.1, 50, 5),
    "timeout": ("--timeout", float, 1, 120, 10),
    "duration": ("--duration", float, 10, 86_400, 1800),
    "max_turns": ("--max-turns", int, 1, 500, 40),
}


def _trim(value, depth=0):
    if isinstance(value, str):
        return value if len(value) <= MAX_TEXT else value[:MAX_TEXT] + "…"
    if isinstance(value, dict):
        return {k: _trim(v, depth + 1) for k, v in value.items()} if depth < 8 else "…"
    if isinstance(value, list):
        return [_trim(v, depth + 1) for v in value[:MAX_LIST]] if depth < 8 else "…"
    return value


def build_command(form, *, python=sys.executable, output_base=None):
    """Kiểm form (fail closed) và dựng argv cho run_sentinel. Trả (argv, target)."""
    if not isinstance(form, dict):
        raise InputValidationError("Form must be a JSON object")
    target = parse_target_url(form.get("target"))
    argv = [python, "-B", str(RUNNER), "scan", "--target", target.url, "--log-level", "off"]
    argv += _options(form, target)
    if output_base:
        argv += ["--output-base", str(output_base)]
    return argv, target


def build_resume_command(form, *, python=sys.executable, output_base=None):
    """argv tiếp tục một phiên dở dang (chỉ nhận TÊN phiên trong thư mục đầu ra).

    Target và ngân sách lấy từ phiên, không từ form. Trả (argv, target, info)."""
    if not isinstance(form, dict):
        raise InputValidationError("Form must be a JSON object")
    directory = _session_dir(form.get("session"), output_base)
    info = session_info(directory)
    if info is None:
        raise InputValidationError("Phiên này đã quét xong hoặc không tiếp tục được")
    target = parse_target_url(info["target"])
    argv = [python, "-B", str(RUNNER), "scan", "--session", str(directory), "--log-level", "off"]
    argv += _options(form, target, budget=info["budget"])
    return argv, target, info


def _session_dir(name, output_base=None):
    """Thư mục của phiên `name` — chỉ TÊN, chỉ con trực tiếp của thư mục đầu ra, không là liên kết."""
    if not isinstance(name, str) or not SESSION_NAME.match(name):
        raise InputValidationError("Tên phiên không hợp lệ")
    base = Path(output_base or DEFAULT_OUTPUT).resolve()
    raw = base / name
    if raw.is_symlink() or getattr(raw, "is_junction", lambda: False)():
        raise InputValidationError("Phiên không hợp lệ")
    directory = raw.resolve()
    if directory.parent != base or not directory.is_dir():
        raise InputValidationError("Không tìm thấy phiên")
    return directory


def delete_session(form, *, output_base=None, running=None):
    """Xoá vĩnh viễn thư mục một phiên CHƯA xong. Từ chối phiên đang chạy hoặc đang bị khoá."""
    if not isinstance(form, dict):
        raise InputValidationError("Form must be a JSON object")
    directory = _session_dir(form.get("session"), output_base)
    if directory.name == running:
        raise InputValidationError("Không xoá được phiên đang chạy; dừng nó trước")
    if session_info(directory) is None:
        raise InputValidationError("Chỉ xoá được phiên chưa xong")
    from src.discovery.journal import JournalCorrupt, SessionLock
    for host in (directory / "hosts").glob("*"):
        if not host.is_dir():
            continue
        try:
            with SessionLock(host):   # tiến trình khác (vd. CLI) đang giữ phiên -> không xoá
                pass
        except JournalCorrupt:
            raise InputValidationError("Phiên đang được một tiến trình khác sử dụng") from None
    try:
        shutil.rmtree(directory)
    except OSError as exc:
        raise InputValidationError(f"Không xoá được phiên: {exc.strerror or exc}") from None
    return {"deleted": directory.name}


def _read_tail(path, size=TAIL_BYTES):
    with Path(path).open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        handle.seek(max(0, handle.tell() - size))
        return handle.read()


def session_info(directory):
    """Phiên một target CHƯA xong (chưa có summary.json, journal chưa có session_end); None nếu không.

    Đọc dòng đầu journal (session_start: ngân sách gốc) và phần đuôi (requests_total gần nhất)."""
    directory = Path(directory)
    if (directory / "summary.json").exists():
        return None
    try:
        rows = json.loads((directory / "hosts.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    approved = [r for r in rows if isinstance(r, dict) and r.get("approved") is True
                and isinstance(r.get("url"), str)] if isinstance(rows, list) else []
    if len(approved) != 1:   # UI chỉ tạo phiên một target; phiên nhiều host tiếp tục bằng CLI
        return None
    info = {"session": directory.name, "target": approved[0]["url"], "budget": None, "spent": 0,
            "llm": None, "max_turns": None, "modified": None}
    journals = sorted((directory / "hosts").glob("*/journal.jsonl"))
    try:
        info["modified"] = max([directory.stat().st_mtime] + [j.stat().st_mtime for j in journals])
        if journals:
            with journals[0].open("rb") as handle:
                first = json.loads(handle.readline().decode("utf-8"))
            if first.get("kind") != "session_start":
                return None
            payload = first.get("payload") or {}
            budget = payload.get("budget")
            info["budget"] = budget if isinstance(budget, int) and not isinstance(budget, bool) else None
            info["llm"] = bool(payload.get("llm"))
            info["max_turns"] = (payload.get("params") or {}).get("max_turns")
            tail = _read_tail(journals[0])
            if b'"kind":"session_end"' in tail:
                return None
            totals = _REQUESTS_TOTAL.findall(tail)
            info["spent"] = int(totals[-1]) if totals else 0
    except (OSError, ValueError, AttributeError):
        return None
    return info


def list_sessions(output_base=None, *, exclude=None, limit=MAX_SESSIONS):
    """Các phiên dở dang mới nhất trước (tên phiên bắt đầu bằng thời điểm tạo)."""
    base = Path(output_base or DEFAULT_OUTPUT)
    try:
        names = sorted((p.name for p in base.iterdir() if p.is_dir() and SESSION_NAME.match(p.name)),
                       reverse=True)
    except OSError:
        return []
    out = []
    for name in names:
        if name == exclude:
            continue
        info = session_info(base / name)
        if info is not None:
            out.append(info)
            if len(out) >= limit:
                break
    return out


def _options(form, target, budget=None):
    """Cờ CLI chung cho quét mới và tiếp tục phiên; `budget` (từ journal) thay cho max_requests."""
    argv = []
    for name, (flag, kind, low, high, default) in _LIMITS.items():
        raw = budget if name == "max_requests" and budget is not None else form.get(name, default)
        try:
            value = kind(raw)
        except (TypeError, ValueError):
            raise InputValidationError(f"{name} không hợp lệ") from None
        if isinstance(raw, bool) or not low <= value <= high:
            raise InputValidationError(f"{name} phải trong khoảng {low}..{high}")
        argv += [flag, str(value)]
    if form.get("lab"):
        argv += ["--lab", f"{target.host}:{target.port}"]
    if form.get("llm"):
        argv.append("--llm")
    if not form.get("graph"):
        argv.append("--no-graph")
    for name, flag in (("auth_file", "--auth"), ("har_file", "--har")):
        value = (form.get(name) or "").strip()
        if value:
            if not Path(value).is_file():
                raise InputValidationError(f"{flag}: không tìm thấy file")
            argv += [flag, value]
    return argv


class _Tail:
    """Đọc phần mới của một file JSONL; giữ lại dòng ghi dở."""

    def __init__(self, path):
        self.path, self.offset, self.rest = Path(path), 0, b""

    def rows(self):
        try:
            with self.path.open("rb") as handle:
                handle.seek(self.offset)
                chunk = handle.read()
        except OSError:
            return []
        self.offset += len(chunk)
        lines = (self.rest + chunk).split(b"\n")
        self.rest = lines.pop()
        out = []
        for line in lines:
            try:
                out.append(json.loads(line.decode("utf-8", errors="replace")))
            except ValueError:
                continue
        return out


class ScanManager:
    """Một lượt quét tại một thời điểm; sự kiện đánh số tăng dần cho SSE (replay khi tải lại trang)."""

    def __init__(self, *, output_base=None, python=sys.executable, env=None, poll=0.25):
        self.output_base, self.python, self.env, self.poll = output_base, python, env, poll
        self.events, self.seq = [], 0
        self.cond = threading.Condition()
        self.proc = self.session = None
        self.state = "idle"
        self.stopping = False

    # ---------------------------------------------------------------- events ----------
    def emit(self, kind, **data):
        with self.cond:
            self.seq += 1
            self.events.append({"id": self.seq, "kind": kind, "t": time.time(), **data})
            if len(self.events) > MAX_EVENTS:
                del self.events[: len(self.events) - MAX_EVENTS]
            self.cond.notify_all()

    def since(self, last, timeout=15.0):
        with self.cond:
            if not self.events or self.events[-1]["id"] <= last:
                self.cond.wait(timeout)
            return [e for e in self.events if e["id"] > last]

    def snapshot(self):
        with self.cond:
            return {"state": self.state, "session": str(self.session) if self.session else None}

    # ---------------------------------------------------------------- lifecycle -------
    def start(self, form):
        argv, target = build_command(form, python=self.python, output_base=self.output_base)
        return self._launch(argv, target, form)

    def resume(self, form):
        """Tiếp tục phiên dở dang `form["session"]`; target + ngân sách lấy từ phiên."""
        argv, target, info = build_resume_command(form, python=self.python, output_base=self.output_base)
        options = dict(form, target=target.url, resume=info["session"], resumed_from=info["spent"])
        if info["budget"] is not None:
            options["max_requests"] = info["budget"]
        return self._launch(argv, target, options)

    def _running_session(self):
        with self.cond:
            return self.session.name if self.session and self.state in ("starting", "running") else None

    def sessions(self):
        return list_sessions(self.output_base, exclude=self._running_session())

    def delete(self, form):
        result = delete_session(form, output_base=self.output_base, running=self._running_session())
        return dict(result, sessions=self.sessions())

    def _launch(self, argv, target, options):
        with self.cond:
            if self.state in ("starting", "running"):
                raise InputValidationError("Đang có một lượt quét chạy; dừng nó trước")
            self.events, self.session, self.stopping = [], None, False
            self.state = "starting"
        self.emit("scan_started", target=target.url, options={k: v for k, v in options.items()
                                                                if k not in ("auth_file", "har_file")})
        env = dict(os.environ if self.env is None else self.env, PYTHONIOENCODING="utf-8")
        try:
            self.proc = subprocess.Popen(argv, cwd=str(ROOT), env=env, stdin=subprocess.DEVNULL,
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                         encoding="utf-8", errors="replace")
        except OSError as exc:
            self._set_state("failed")
            self.emit("error", source="ui", message=f"Không khởi động được tiến trình quét: {exc}")
            raise InputValidationError("Không khởi động được tiến trình quét") from None
        self._set_state("running")
        threading.Thread(target=self._watch, args=(self.proc,), daemon=True).start()
        return self.snapshot()

    def stop(self):
        with self.cond:
            proc = self.proc if self.state in ("starting", "running") else None
            self.stopping = proc is not None
        if proc is not None:
            proc.terminate()
        return self.snapshot()

    def _set_state(self, state):
        with self.cond:
            self.state = state
        self.emit("state", state=state)

    # ---------------------------------------------------------------- watcher ---------
    def _watch(self, proc):
        stdout = []
        found = threading.Event()
        session = {}

        def read_stderr():
            for line in proc.stderr:
                line = line.rstrip("\r\n")
                if line.startswith("Session: ") and not found.is_set():
                    session["dir"] = Path(line[len("Session: "):].strip())
                    found.set()
                    with self.cond:
                        self.session = session["dir"]
                    self.emit("session", path=str(session["dir"]))
                elif line.strip():
                    self.emit("stderr", line=_trim(line))

        def read_stdout():
            stdout.append(proc.stdout.read())

        readers = [threading.Thread(target=read_stderr, daemon=True),
                   threading.Thread(target=read_stdout, daemon=True)]
        for reader in readers:
            reader.start()
        log_tail, journals, pending, spent = None, {}, {}, [-1]

        def drain():
            nonlocal log_tail
            if not found.is_set():
                return
            if log_tail is None:
                log_tail = _Tail(session["dir"] / "debug.jsonl")
            for row in log_tail.rows():
                self.emit("log", row=_trim(row))
            for path in (session["dir"] / "hosts").glob("*/journal.jsonl"):
                tail = journals.setdefault(path, _Tail(path))
                for record in tail.rows():
                    self._journal(record, pending, spent)

        while proc.poll() is None:
            drain()
            time.sleep(self.poll)
        for reader in readers:
            reader.join(timeout=5)
        for stream in (proc.stdout, proc.stderr):
            stream.close()
        drain()   # phần ghi cuối cùng sau khi tiến trình thoát
        self._finish(proc.returncode, "".join(stdout), session.get("dir"))

    def _journal(self, record, pending, spent):
        """reserved + measured -> một sự kiện `request` (path, status) cho luồng request trực tiếp."""
        kind, payload = record.get("kind"), record.get("payload") or {}
        if kind == "reserved" and payload.get("id") is not None:
            pending[payload["id"]] = (payload.get("kind"), payload.get("path"))
            if len(pending) > 10_000:
                pending.pop(next(iter(pending)))
        elif kind in ("measured", "released"):
            what, path = pending.pop(payload.get("id"), (None, None))
            total = payload.get("requests_total")
            if kind == "measured" and path is not None:
                self.emit("request", what=what, path=_trim(path), status=payload.get("status"),
                          outcome=payload.get("outcome"), attempted=payload.get("attempted"))
            if isinstance(total, int) and total > spent[0]:
                spent[0] = total
                self.emit("progress", requests=total)

    def _finish(self, code, stdout, directory):
        hosts = []
        try:
            hosts = json.loads(stdout).get("hosts", []) if stdout.strip() else []
        except ValueError:
            self.emit("error", source="ui", message="Không đọc được kết quả JSON của tiến trình quét")
        reports = []
        for row in hosts:
            if row.get("status") != "done" or not row.get("report"):
                self.emit("error", source="host", message=f"{row.get('host')}: {row.get('status')} — "
                                                          f"{row.get('reason') or 'không rõ lý do'}")
                continue
            try:
                report = json.loads(Path(row["report"]).with_suffix(".json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self.emit("error", source="ui", message=f"Không đọc được report.json của {row.get('host')}")
                continue
            reports.append(_trim(dict(report, report_md=row["report"])))
        self.emit("result", code=code, hosts=_trim(hosts), reports=reports,
                  session=str(directory) if directory else None)
        if self.stopping:
            state = "stopped"
        elif code == 0:
            state = "finished"
        elif code == 3 and reports:
            state = "partial"
        else:
            state = "failed"
            if code not in (0, 3):
                self.emit("error", source="process", message=f"Tiến trình quét thoát với mã {code}")
        self._set_state(state)


def _loopback_host(value, port):
    return value in (f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}")


class Handler(BaseHTTPRequestHandler):
    server_version = "SentinelUI"

    def log_message(self, *args):
        pass

    # ---------------------------------------------------------------- helpers ---------
    def _guard(self):
        if not _loopback_host(self.headers.get("Host", ""), self.server.server_port):
            self._json(421, {"error": "Host header must be loopback"})
            return False
        return True

    def _token_ok(self, value):
        return isinstance(value, str) and secrets.compare_digest(value, self.server.token)

    def _json(self, status, value):
        data = json.dumps(value, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    # ---------------------------------------------------------------- routes ----------
    def do_GET(self):
        if not self._guard():
            return
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        if parts.path == "/":
            html = (STATIC / "index.html").read_text(encoding="utf-8").replace("__SENTINEL_TOKEN__",
                                                                                self.server.token)
            data = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                             "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(data)
        elif parts.path == "/api/state":
            if not self._token_ok(query.get("token", [""])[0]):
                return self._json(403, {"error": "bad token"})
            self._json(200, self.server.manager.snapshot())
        elif parts.path == "/api/sessions":
            if not self._token_ok(query.get("token", [""])[0]):
                return self._json(403, {"error": "bad token"})
            self._json(200, {"sessions": self.server.manager.sessions()})
        elif parts.path == "/api/events":
            if not self._token_ok(query.get("token", [""])[0]):
                return self._json(403, {"error": "bad token"})
            self._events(query)
        else:
            self._json(404, {"error": "not found"})

    def _events(self, query):
        try:
            last = int(self.headers.get("Last-Event-ID") or query.get("since", ["0"])[0])
        except ValueError:
            last = 0
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        manager = self.server.manager
        try:
            while not self.server.closing:
                batch = manager.since(last)
                if not batch:
                    self.wfile.write(b": ping\n\n")
                for event in batch:
                    payload = json.dumps(event, ensure_ascii=False, default=str)
                    self.wfile.write(f"id: {event['id']}\ndata: {payload}\n\n".encode("utf-8"))
                    last = event["id"]
                self.wfile.flush()
        except (ConnectionError, OSError):
            pass

    def do_POST(self):
        if not self._guard():
            return
        if not self._token_ok(self.headers.get("X-Sentinel-Token")):
            return self._json(403, {"error": "bad token"})
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            return self._json(415, {"error": "JSON only"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(min(length, 65_536)) or b"{}")
        except ValueError:
            return self._json(400, {"error": "Body không phải JSON"})
        manager = self.server.manager
        try:
            if self.path == "/api/scan":
                return self._json(200, manager.start(body))
            if self.path == "/api/resume":
                return self._json(200, manager.resume(body))
            if self.path == "/api/delete-session":
                return self._json(200, manager.delete(body))
            if self.path == "/api/stop":
                return self._json(200, manager.stop())
        except InputValidationError as exc:
            return self._json(400, {"error": str(exc)})
        self._json(404, {"error": "not found"})


def make_server(port=0, *, manager=None, token=None):
    """Server chỉ trên 127.0.0.1. `port=0` chọn cổng trống (test)."""
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    server.token = token or secrets.token_urlsafe(24)
    server.manager = manager or ScanManager()
    server.closing = False
    return server
