"""Durable storage: an append-only CRC-framed journal plus atomically replaced snapshots.

Layout inside DATA_DIR (an "epoch" counts state replacements):
    snapshot.<epoch>.json   full state document (absent for the initial empty state)
    journal.<epoch>.log     operations applied after that snapshot

Replacing the state (reset / import / compaction) writes `snapshot.<epoch+1>.json` through a
temporary file and one rename, so a crash leaves either the old epoch or the new one.
Each journal record is `>II` (payload length, CRC32) plus a JSON payload, fsynced before the
caller replies. A torn or corrupt tail is cut off on start-up.
"""
from __future__ import annotations

import json
import os
import re
import struct
import zlib

from model import State

_HEADER = struct.Struct(">II")
_SNAPSHOT = re.compile(r"snapshot\.([0-9]+)\.json")
COMPACT_AFTER_RECORDS = 20_000


def _fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Store:
    def __init__(self, data_dir: str):
        self.dir = data_dir
        self.epoch = 0
        self._fd: int | None = None
        self._size = 0
        os.makedirs(data_dir, exist_ok=True)

    # ---- start-up ----------------------------------------------------------------------

    def load(self) -> State:
        for name in os.listdir(self.dir):
            if name.endswith(".tmp"):
                os.unlink(os.path.join(self.dir, name))
        epochs = sorted((int(m.group(1)) for n in os.listdir(self.dir)
                         if (m := _SNAPSHOT.fullmatch(n))), reverse=True)
        state = State()
        self.epoch = 0
        for epoch in epochs:
            try:
                with open(self._snapshot_path(epoch), "r", encoding="ascii") as handle:
                    state = State.from_doc(json.load(handle))
                self.epoch = epoch
                break
            except (OSError, ValueError):
                continue
        records = self._replay(state)
        self._cleanup()
        if records > COMPACT_AFTER_RECORDS:
            self.replace(state)
        return state

    def _replay(self, state: State) -> int:
        path = self._journal_path(self.epoch)
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
        _fsync_dir(self.dir)
        with os.fdopen(os.dup(fd), "rb") as handle:
            data = handle.read()
        good = records = 0
        while good + _HEADER.size <= len(data):
            length, crc = _HEADER.unpack_from(data, good)
            end = good + _HEADER.size + length
            if end > len(data):
                break
            payload = data[good + _HEADER.size:end]
            if zlib.crc32(payload) != crc:
                break
            for op in json.loads(payload.decode("ascii")):
                state.apply(op)
            good = end
            records += 1
        if good != len(data):
            os.ftruncate(fd, good)
            os.fsync(fd)
        os.lseek(fd, good, os.SEEK_SET)
        self._fd, self._size = fd, good
        return records

    def _cleanup(self) -> None:
        for name in os.listdir(self.dir):
            match = _SNAPSHOT.fullmatch(name)
            if match and int(match.group(1)) < self.epoch:
                os.unlink(os.path.join(self.dir, name))
            elif name.startswith("journal.") and name != os.path.basename(
                    self._journal_path(self.epoch)):
                os.unlink(os.path.join(self.dir, name))

    # ---- writes ------------------------------------------------------------------------

    def append(self, ops: list) -> None:
        """Write one record and fsync it. Raises OSError, leaving the journal unchanged."""
        payload = json.dumps(ops, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        frame = _HEADER.pack(len(payload), zlib.crc32(payload)) + payload
        fd = self._fd
        try:
            view = memoryview(frame)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        except OSError:
            try:
                os.ftruncate(fd, self._size)
                os.lseek(fd, self._size, os.SEEK_SET)
            except OSError:
                pass
            raise
        self._size += len(frame)

    def replace(self, state: State) -> None:
        """Atomically make `state` the persisted state, discarding the old journal."""
        epoch = self.epoch + 1
        final = self._snapshot_path(epoch)
        temp = final + ".tmp"
        data = json.dumps(state.to_doc(), separators=(",", ":"), ensure_ascii=True)
        with open(temp, "w", encoding="ascii") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.rename(temp, final)
        _fsync_dir(self.dir)
        old_fd = self._fd
        self.epoch = epoch
        fd = os.open(self._journal_path(epoch), os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
        self._fd, self._size = fd, 0
        _fsync_dir(self.dir)
        if old_fd is not None:
            os.close(old_fd)
        self._cleanup()

    def _snapshot_path(self, epoch: int) -> str:
        return os.path.join(self.dir, f"snapshot.{epoch}.json")

    def _journal_path(self, epoch: int) -> str:
        return os.path.join(self.dir, f"journal.{epoch}.log")
