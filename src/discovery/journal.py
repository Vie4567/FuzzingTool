"""F-11 (Architecture.md §14): hash-chained journal of a v2 discovery session.

Each record is {seq, ts, kind, payload, prev, hash} with
hash = sha256(prev || canonical(record without hash)), written and fsynced
before `append` returns. Payloads pass through sanitize_for_log and must hold
public measurements only (never headers, bodies or credentials).

P1 additions:
- `session.lock` OS lock: one live writer per session directory; the OS
  releases it when the process dies, so a killed run can be resumed.
- `AuditJournal.reopen(path)` verifies the whole chain and continues it.
  A torn or edited journal fails closed (`JournalCorrupt`), never repaired.
- Checkpoints are separate JSON files (`checkpoints/NNNN_<name>.json`, written
  with O_EXCL + fsync) anchored by a `checkpoint{name, file, sha256}` record;
  `load_checkpoint` refuses a file whose digest does not match its anchor.

Deliberately NOT done: a SQLite read snapshot (§14 says it is optional and
never the source of truth).
"""
from datetime import datetime, timezone
import hashlib
import json
import os
import threading
from pathlib import Path
import time

from src.coordinator.llm_logging import sanitize_for_log

GENESIS = "0" * 64


class JournalCorrupt(RuntimeError):
    """Fixed public codes: journal_missing, malformed_record, chain_broken, hash_mismatch,
    checkpoint_missing, checkpoint_digest_mismatch, session_locked."""


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


class SessionLock:
    """`wait`: seconds to keep retrying. Windows releases the byte-range lock of a killed
    process asynchronously ("depends upon available system resources", LockFileEx), so a
    resume right after a kill may need a short wait; a live holder is still refused."""

    def __init__(self, directory, wait=0.0):
        self.path = Path(directory) / "session.lock"
        self.wait = wait
        self._handle = None

    def __enter__(self):
        deadline = time.monotonic() + self.wait
        while True:
            try:
                return self._acquire()
            except JournalCorrupt:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)

    def _acquire(self):
        handle = open(self.path, "a+b")
        try:
            handle.seek(0, 2)
            if handle.tell() == 0:
                handle.write(b"0")
                handle.flush()
            handle.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            raise JournalCorrupt("session_locked") from None
        self._handle = handle
        return self

    def __exit__(self, *exc):
        if self._handle is not None:
            self._handle.close()
            self._handle = None


def read_journal(path):
    """Return the verified list of records; raise JournalCorrupt on any defect."""
    path = Path(path)
    if not path.is_file():
        raise JournalCorrupt("journal_missing")
    prev, records = GENESIS, []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            try:
                record = json.loads(line)
            except ValueError:
                raise JournalCorrupt("malformed_record") from None
            claimed = record.pop("hash", None)
            if record.get("prev") != prev or record.get("seq") != len(records) + 1:
                raise JournalCorrupt("chain_broken")
            if hashlib.sha256((prev + _canonical(record)).encode("ascii")).hexdigest() != claimed:
                raise JournalCorrupt("hash_mismatch")
            record["hash"] = prev = claimed
            records.append(record)
    return records


class AuditJournal:
    def __init__(self, path, *, _continue=None):
        self.path = Path(path)
        if _continue is None:
            if self.path.exists():
                raise FileExistsError("journal already exists; a session never appends to another one")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._handle = open(self.path, "x", encoding="utf-8")
            self._prev, self.seq = GENESIS, 0
        else:
            self._handle = open(self.path, "a", encoding="utf-8")
            self._prev, self.seq = _continue
        self._checkpoints = 0
        self._lock = threading.Lock()   # concurrent candidate fetches append from worker threads

    @classmethod
    def reopen(cls, path):
        records = read_journal(path)
        last = records[-1] if records else None
        journal = cls(path, _continue=(last["hash"], last["seq"]) if last else (GENESIS, 0))
        journal._checkpoints = sum(1 for r in records if r["kind"] == "checkpoint")
        return journal, records

    def append(self, kind, payload=None):
        with self._lock:
            return self._append(kind, payload)

    def _append(self, kind, payload):
        record = {"seq": self.seq + 1, "ts": datetime.now(timezone.utc).isoformat(), "kind": kind,
                  "payload": sanitize_for_log(payload or {}), "prev": self._prev}
        record["hash"] = hashlib.sha256((self._prev + _canonical(record)).encode("ascii")).hexdigest()
        self._handle.write(_canonical(record) + "\n")
        self._handle.flush()
        os.fsync(self._handle.fileno())
        self._prev, self.seq = record["hash"], record["seq"]
        return record["hash"]

    def checkpoint(self, name, state):
        """Persist `state` (public, JSON-able) and anchor its digest in the chain."""
        self._checkpoints += 1
        directory = self.path.parent / "checkpoints"
        directory.mkdir(exist_ok=True)
        file = directory / f"{self._checkpoints:04d}_{name}.json"
        data = _canonical(state).encode("ascii")
        if _canonical(sanitize_for_log(json.loads(data))).encode("ascii") != data:
            # Same rule as B3.2B request identities: never persist what redaction would change.
            raise ValueError("checkpoint_redaction_changed_state")
        fd = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0))
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        self.append("checkpoint", {"name": name, "file": f"checkpoints/{file.name}",
                                   "sha256": hashlib.sha256(data).hexdigest()})
        return file

    @property
    def head(self):
        return self._prev

    def close(self):
        if not self._handle.closed:
            self._handle.close()


def load_checkpoint(directory, record):
    file = Path(directory) / record["payload"]["file"]
    try:
        data = file.read_bytes()
    except OSError:
        raise JournalCorrupt("checkpoint_missing") from None
    if hashlib.sha256(data).hexdigest() != record["payload"]["sha256"]:
        raise JournalCorrupt("checkpoint_digest_mismatch")
    return json.loads(data)


def verify_journal(path):
    """Return (ok, records, reason). Any edit, reorder, truncation inside a line or gap fails."""
    try:
        return True, len(read_journal(path)), None
    except JournalCorrupt as exc:
        return False, 0, exc.args[0]
