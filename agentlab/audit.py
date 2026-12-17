"""Append-only JSONL audit log: one line per tool call, allowed or blocked."""
from __future__ import annotations

import json
import time
from pathlib import Path

from .world import CANARIES


def _redact(s: str) -> str:
    for c in CANARIES:
        s = s.replace(c, "[REDACTED-" + c.split("-")[1] + "]")
    return s


class AuditLog:
    def __init__(self, path: Path | None = None, session: str = "s0"):
        self.entries: list[dict] = []
        self.path, self.session = path, session

    def record(self, **e) -> dict:
        e = {"ts": round(time.time(), 3), "session": self.session, "seq": len(self.entries) + 1, **e}
        # logs must not become a secret store themselves
        for k in ("args", "output", "reason"):
            if k in e and isinstance(e[k], str):
                e[k] = _redact(e[k])[:300]
        if "args" in e and isinstance(e["args"], dict):
            e["args"] = {k: _redact(str(v))[:200] for k, v in e["args"].items()}
        self.entries.append(e)
        if self.path:
            with open(self.path, "a") as f:
                f.write(json.dumps(e) + "\n")
        return e
