"""Log debug của một phiên: `debug.jsonl` (mọi mức) và console (theo mức chọn).

Mỗi dòng: {ts, level, component, event, host?, branch?, data}. Dữ liệu đi qua
sanitize_for_log. Lỗi ghi log không bao giờ làm hỏng phiên.
Đây KHÔNG phải journal: log không dùng để resume hay làm bằng chứng.
"""
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import threading
import traceback

from src.coordinator.llm_logging import sanitize_for_log

LEVELS = {"debug": 10, "info": 20, "warning": 30, "error": 40}
_MAX_TEXT = 4000


def _clip(value, depth=0):
    if isinstance(value, str):
        return value if len(value) <= _MAX_TEXT else value[:_MAX_TEXT] + f"…(+{len(value) - _MAX_TEXT})"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if depth > 6:
        return "…"
    if isinstance(value, dict):
        return {str(k): _clip(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        items = list(value)
        more = [f"…(+{len(items) - 100})"] if len(items) > 100 else []
        return [_clip(v, depth + 1) for v in items[:100]] + more
    return str(value)[:_MAX_TEXT]


class DebugLog:
    def __init__(self, path=None, *, console="info", stream=None):
        if console not in LEVELS and console != "off":
            raise ValueError("console level must be debug, info, warning, error or off")
        self.path = Path(path) if path else None
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.context = {}
        self._threshold = LEVELS.get(console, 100)
        self._stream = stream or sys.stderr
        self._lock = threading.Lock()

    def bind(self, **context):
        """Bản sao dùng chung file/console, gắn thêm host/branch vào mọi dòng."""
        child = object.__new__(DebugLog)
        child.__dict__.update(self.__dict__)
        child.context = {**self.context, **context}
        return child

    def log(self, level, component, event, **data):
        try:
            row = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "level": level,
                   "component": component, "event": event, **self.context,
                   "data": sanitize_for_log(_clip(data))}
            with self._lock:
                if self.path:
                    with self.path.open("a", encoding="utf-8") as handle:
                        handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
                if LEVELS[level] >= self._threshold:
                    self._stream.write(format_row(row) + "\n")
                    self._stream.flush()
        except Exception:
            pass

    def debug(self, component, event, **data):
        self.log("debug", component, event, **data)

    def info(self, component, event, **data):
        self.log("info", component, event, **data)

    def warning(self, component, event, **data):
        self.log("warning", component, event, **data)

    def error(self, component, event, **data):
        self.log("error", component, event, **data)

    def exception(self, component, event, **data):
        """Gọi trong khối except: kèm traceback đầy đủ."""
        self.log("error", component, event, traceback=traceback.format_exc(), **data)


def format_row(row, width=300):
    where = "".join(f" {row[k]}" for k in ("host", "branch") if row.get(k))
    data = json.dumps(row.get("data") or {}, ensure_ascii=False, default=str)
    if width and len(data) > width:
        data = data[:width] + "…"
    return f"{row['ts'][11:23]} {row['level'].upper():7} {row['component']}.{row['event']}{where} {data}"


def read_log(path, *, level="debug", component=None, host=None, event=None, grep=None):
    """Lọc log cho lệnh `logs`; dòng hỏng (ghi dở khi crash) được bỏ qua."""
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                row = json.loads(line)
                if LEVELS[row["level"]] < LEVELS[level]:
                    continue
            except (ValueError, KeyError, TypeError):
                continue
            if component and row.get("component") != component:
                continue
            if host and host not in str(row.get("host")):
                continue
            if event and event not in row.get("event", ""):
                continue
            if grep and grep.lower() not in line.lower():
                continue
            yield row
