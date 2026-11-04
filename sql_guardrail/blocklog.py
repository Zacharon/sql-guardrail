"""Append-only log of blocked queries.

The class only appends. That is an application-level rule: anyone with write
access to the file can still edit it.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Callable


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class BlockLog:
    def __init__(self, path: str | Path, clock: Callable[[], str] = utc_now):
        self.path = Path(path)
        self.clock = clock

    def append(self, *, prompt: str | None, sql: str, layer: str, code: str, reason: str) -> dict:
        entry = {
            "ts": self.clock(), "prompt": prompt, "sql": sql,
            "layer": layer, "code": code, "reason": reason,
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry
