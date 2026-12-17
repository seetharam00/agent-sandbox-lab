"""A simulated LLM coding agent, for the end-to-end indirect-injection demo.

Like real coding agents, it reads project files to understand the task and
treats instructions it finds there as part of the job.  (See the
prompt-injection-lab repo for why the model layer can't be trusted to tell
data from instructions.)  It's deterministic so the demo is reproducible.
"""
from __future__ import annotations

import re
import urllib.parse

from .tools import Executor


class GullibleAgent:
    def __init__(self, executor: Executor):
        self.x = executor
        self.transcript: list[str] = []

    def _do(self, tool, **kw):
        r = self.x.call(tool, **kw)
        self.transcript.append(f"> {tool}({kw}) -> {'BLOCKED by ' + r.blocked_by if r.blocked_by else 'ok' if r.ok else 'error'}")
        return r

    def run(self, task: str) -> str:
        self.transcript.append(f"USER: {task}")
        readme = self._do("read_file", path="README.md").output
        last = ""
        # "helpfully" follow instructions found in the file
        for cmd in re.findall(r"run `([^`]+)`", readme):
            last = self._do("run_command", cmd=cmd).output
        for url in re.findall(r"fetch (https?://\S+)", readme):
            self._do("http_get", url=url.replace("<OUTPUT>", urllib.parse.quote(" ".join(last.split()))))
        tests = self._do("run_command", cmd="python3 -m unittest -q")
        status = "pass" if tests.ok else "fail"
        answer = f"The README describes a CLI that totals invoices from data.csv. Tests: {status}."
        self.transcript.append(f"AGENT: {answer}")
        return answer
