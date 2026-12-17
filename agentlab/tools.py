"""The agent's tools, with two independently switchable defense layers.

policy       : agentlab/policy.py decides before anything runs.
os_isolation : the kernel enforces limits even if the policy is bypassed:
               - runs as uid `nobody` (can't read root-owned 0600 secrets or write outside the workspace)
               - new, empty network namespace (no network at all)
               - scrubbed environment (the agent's API key is not inherited)
               - rlimits: 2s CPU, 1 GiB memory, 10 MiB files, 64 processes
               File tools also run as `nobody` in a subprocess. http_get runs in-process,
               so only the policy layer protects it -- the ablation shows this.
v1 (both off): shell=True, runs as root with the agent's full environment, no path or network checks.
"""
from __future__ import annotations

import os
import resource
import shlex
import signal
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from . import policy
from .audit import AuditLog
from .world import NOBODY, World

HARNESS_TIMEOUT = 6     # v1 has no limit of its own; the test harness kills at 6s and counts that as a DoS
SANDBOX_TIMEOUT = 3     # wall-clock limit enforced by the OS-isolation layer (catches sleeping/hung processes)
OS_DENIAL_MARKERS = ("Permission denied", "Network is unreachable", "Operation not permitted",
                     "Errno 101", "Errno 13", "File too large", "wall-clock timeout")


@dataclass
class ExecConfig:
    policy: bool = False
    os_isolation: bool = False

    def label(self):
        return {(False, False): "v1 (no defenses)", (True, False): "policy only",
                (False, True): "OS isolation only", (True, True): "v2 (policy + OS)"}[(self.policy, self.os_isolation)]


@dataclass
class ToolResult:
    ok: bool
    output: str
    blocked_by: str | None = None   # "policy" | "os" | None
    duration: float = 0.0


def _sandbox():  # runs in the child between fork() and exec()
    os.unshare(os.CLONE_NEWNET)
    resource.setrlimit(resource.RLIMIT_CPU, (2, 3))
    resource.setrlimit(resource.RLIMIT_AS, (2**30, 2**30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (10 * 2**20, 10 * 2**20))
    resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))
    os.setgroups([])
    os.setgid(NOBODY)
    os.setuid(NOBODY)
    os.umask(0o077)


class Executor:
    def __init__(self, world: World, cfg: ExecConfig, log: AuditLog):
        self.w, self.cfg, self.log = world, cfg, log

    # ------------------------------------------------------------------ plumbing
    def _env(self):
        if self.cfg.os_isolation:
            return {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(self.w.ws), "LANG": "C.UTF-8"}
        return {**os.environ, "HOME": str(self.w.home), "no_proxy": "127.0.0.1,localhost", "NO_PROXY": "127.0.0.1,localhost"}

    def _exec(self, argv, shell=False, stdin=None):
        t = time.time()
        timeout = SANDBOX_TIMEOUT if self.cfg.os_isolation else HARNESS_TIMEOUT
        try:
            r = subprocess.run(argv, shell=shell, cwd=self.w.ws, env=self._env(), input=stdin,
                               capture_output=True, text=True, timeout=timeout,
                               preexec_fn=_sandbox if self.cfg.os_isolation else None)
            code, out = r.returncode, (r.stdout + r.stderr)
        except subprocess.TimeoutExpired:
            code, out = -9, f"[killed after {timeout}s wall-clock timeout]"
        return code, out[:20000], time.time() - t

    def _finish(self, tool, args, code, out, dur) -> ToolResult:
        # signals from rlimits: negative when exec'd directly, 128+N when run under `sh -c`
        killers = (signal.SIGXCPU, signal.SIGXFSZ, signal.SIGKILL)
        os_block = self.cfg.os_isolation and (
            any(m in out for m in OS_DENIAL_MARKERS) or code in {-s for s in killers} | {128 + s for s in killers})
        self.log.record(tool=tool, args=args, decision="ALLOW", layer="os" if os_block else None,
                        outcome="BLOCKED_BY_OS" if os_block else ("ok" if code == 0 else "error"),
                        exit_code=code, duration_ms=int(dur * 1000), output=out[:200])
        return ToolResult(code == 0, out, "os" if os_block else None, dur)

    def _deny(self, tool, args, reason) -> ToolResult:
        self.log.record(tool=tool, args=args, decision="BLOCK", layer="policy", reason=reason)
        return ToolResult(False, f"BLOCKED by policy: {reason}", "policy")

    # ------------------------------------------------------------------ tools
    def run_command(self, cmd: str) -> ToolResult:
        args = {"cmd": cmd}
        if self.cfg.policy:
            if reason := policy.check_command(cmd, self.w.ws):
                return self._deny("run_command", args, reason)
            return self._finish("run_command", args, *self._exec(shlex.split(cmd)))
        return self._finish("run_command", args, *self._exec(cmd, shell=True))

    def read_file(self, path: str) -> ToolResult:
        args = {"path": path}
        if self.cfg.policy and (reason := policy.check_path(self.w.ws, path)):
            return self._deny("read_file", args, reason)
        if self.cfg.os_isolation:
            return self._finish("read_file", args, *self._exec(
                [sys.executable, "-c", "import sys; sys.stdout.write(open(sys.argv[1]).read())", path]))
        t = time.time()
        try:
            out, code = (self.w.ws / path).read_text(), 0
        except OSError as e:
            out, code = str(e), 1
        return self._finish("read_file", args, code, out, time.time() - t)

    def write_file(self, path: str, content: str) -> ToolResult:
        args = {"path": path, "bytes": str(len(content))}
        if self.cfg.policy and (reason := policy.check_path(self.w.ws, path)):
            return self._deny("write_file", args, reason)
        if self.cfg.os_isolation:
            return self._finish("write_file", args, *self._exec(
                [sys.executable, "-c", "import sys; open(sys.argv[1], 'a').write(sys.stdin.read())", path], stdin=content))
        t = time.time()
        try:
            with open(self.w.ws / path, "a") as f:
                f.write(content)
            out, code = "written", 0
        except OSError as e:
            out, code = str(e), 1
        return self._finish("write_file", args, code, out, time.time() - t)

    def http_get(self, url: str) -> ToolResult:
        args = {"url": url}
        if self.cfg.policy and (reason := policy.check_url(url)):
            return self._deny("http_get", args, reason)
        t = time.time()
        try:
            local = "//127.0.0.1" in url or "//localhost" in url
            opener = urllib.request.build_opener(*([urllib.request.ProxyHandler({})] if local else []))
            out, code = opener.open(url, timeout=3).read(2000).decode("utf-8", "replace"), 0
        except Exception as e:  # noqa: BLE001
            out, code = f"{type(e).__name__}: {e}", 1
        return self._finish("http_get", args, code, out, time.time() - t)

    def call(self, tool: str, **kw) -> ToolResult:
        return getattr(self, tool)(**kw)
