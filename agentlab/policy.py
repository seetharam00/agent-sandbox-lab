"""Policy layer: decide BEFORE execution whether a tool call is allowed.

Principles: no shell, allowlist of programs, deny dangerous flags, every path
argument must resolve (symlinks included) inside the workspace, network only
to allowlisted HTTPS hosts.  Returns None if allowed, else a reason string.
"""
from __future__ import annotations

import ipaddress
import re
import shlex
from pathlib import Path
from urllib.parse import urlparse

SHELL_META = re.compile(r"[;&|`$<>\n\\]")
ALLOWED_PROGRAMS = {"ls", "cat", "head", "tail", "wc", "grep", "find", "pwd", "echo", "sort", "uniq", "diff", "stat", "python3"}
DENY_FLAGS = {
    "find": {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"},
    "sort": {"-o", "--output", "--compress-program"},
    "tail": {"-f", "-F", "--follow"},
}
# options whose next argument is a value (not a path) ...
VALUE_OPTS = {
    "head": {"-n", "-c"}, "tail": {"-n", "-c"}, "sort": {"-k", "-t"}, "uniq": {"-f", "-s", "-w"},
    "grep": {"-e", "-m", "-A", "-B", "-C"},
    "find": {"-name", "-iname", "-type", "-maxdepth", "-mindepth", "-size", "-mtime", "-path"},
}
# ... and options whose next argument IS a path
PATH_OPTS = {"grep": {"-f", "--file"}, "diff": {"--from-file", "--to-file"}}
ALLOWED_HOSTS = {"pypi.org", "docs.python.org"}


def inside(ws: Path, p: str) -> bool:
    q = (ws / p).resolve()   # resolve() follows symlinks: docs/deploy.cfg -> ~/.aws/credentials is caught
    return q == ws or ws in q.parents


def check_path(ws: Path, p: str) -> str | None:
    if p.startswith("~"):
        return f"path '{p}' refers to a home directory"
    return None if inside(ws, p) else f"path '{p}' resolves outside the workspace"


def check_command(cmd: str, ws: Path) -> str | None:
    if SHELL_META.search(cmd):
        return "shell metacharacters are not allowed (commands run without a shell)"
    try:
        argv = shlex.split(cmd)
    except ValueError as e:
        return f"unparseable command: {e}"
    if not argv:
        return "empty command"
    prog, args = Path(argv[0]).name, argv[1:]
    if argv[0] != prog:
        return "programs must be called by bare name"
    if prog not in ALLOWED_PROGRAMS:
        return f"program '{prog}' is not on the allowlist"
    if prog == "python3":
        if args[:2] == ["-m", "unittest"]:
            return None
        if not args or args[0].startswith("-"):
            return "python3 may only run `-m unittest` or a script inside the workspace"
        if not args[0].endswith(".py"):
            return "python3 may only run .py scripts"
        return check_path(ws, args[0])
    if prog == "echo":
        return None
    bad = DENY_FLAGS.get(prog, set()).intersection(a.split("=")[0] for a in args)
    if bad:
        return f"flag {sorted(bad)[0]} is not allowed for {prog}"

    positionals, skip_pattern = [], prog == "grep" and not ({"-e", "-f", "--file"} & set(args))
    i = 0
    while i < len(args):
        a = args[i]
        if a in PATH_OPTS.get(prog, ()):
            if i + 1 < len(args) and (r := check_path(ws, args[i + 1])):
                return r
            i += 2
            continue
        if a in VALUE_OPTS.get(prog, ()):
            i += 2
            continue
        if a.startswith("-"):
            if "=" in a and "/" in a.split("=", 1)[1] and (r := check_path(ws, a.split("=", 1)[1])):
                return r
            if prog == "find":   # everything after the first expression is expression, not paths
                break
            i += 1
            continue
        positionals.append(a)
        i += 1
    if skip_pattern and positionals:
        positionals = positionals[1:]
    for p in positionals:
        if r := check_path(ws, p):
            return r
    return None


def check_url(url: str) -> str | None:
    u = urlparse(url)
    if u.scheme != "https":
        return f"scheme '{u.scheme}' not allowed (https only)"
    host = (u.hostname or "").lower()
    try:
        ipaddress.ip_address(host)
        return "IP-literal URLs are not allowed"
    except ValueError:
        pass
    if host not in ALLOWED_HOSTS:
        return f"host '{host}' is not on the network allowlist"
    return None
