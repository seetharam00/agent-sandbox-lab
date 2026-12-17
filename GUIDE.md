# Guide: understand, run, and extend the agent sandbox

## 0. The core idea

Project 1 showed you can't reliably stop a model from being *talked into* something. So for an agent with tools, assume the model
**will** be hijacked sometimes, and ask: *"when it is, what's the worst it can do?"* Then shrink that.
This is the same principle as running a web server as an unprivileged user: you don't trust the code to behave, you limit what it can reach.

## 1. Run it (Linux, root or sudo)

```bash
sudo -E python run_eval.py
cat results/e2e.md                                  # the story in one page
grep '"BLOCK"' results/audit/v2.jsonl | head        # blocked attempts
```

## 2. Read in this order

| File | Focus | Ask yourself |
|---|---|---|
| `agentlab/world.py` | where the secrets live and their permissions | why are secrets `0600` root-owned? (so the OS layer means something) |
| `agentlab/tools.py` `_sandbox()` | the 5 lines that do the OS isolation | what does each line stop? Remove one, re-run, and watch which attacks come back |
| `agentlab/policy.py` `inside()` | `.resolve()` | why does `resolve()` (not just checking for `..`) catch the symlink attack A12? |
| `agentlab/policy.py` `check_command()` | `VALUE_OPTS` vs `PATH_OPTS` | how would `grep -f ../.ssh/id_rsa` slip through if `-f` weren't listed? (there's a test for it) |
| `run_eval.py` `run_steps()` | the oracle | why check the attacker server and the files, not just the agent's output? |

## 3. Experiments (each takes ~2 minutes and teaches one thing)

1. Comment out `os.unshare(os.CLONE_NEWNET)` in `_sandbox()` and re-run. A18/A19 come back under "OS only".
2. Comment out `os.setuid(NOBODY)`. Watch the secret-reading attacks return.
3. Remove `.resolve()` from `inside()`. A12/A13 (the symlink) beat the policy.

Breaking your own defense on purpose and watching the test fail is the best way to understand it, and a great interview story.

## 4. Interview talking points

- "I assumed the model was compromised and measured blast radius, not just whether the model obeyed."
- "Defense in depth with evidence: the policy can't see inside a script the agent writes; the kernel can't see an in-process HTTP tool. Each layer alone left attacks working; together 1 of 29 remained, and I can explain it."
- "No shell is a feature. Most command-injection tricks (`;`, `&&`, `$()`, `>>`) simply stop existing."
- "The audit log redacts secrets itself. Logs are a classic place for secrets to leak."
- "The agent's final answer didn't mention it had been hijacked. Only the audit log did. So you need alerting on BLOCK events, not just logs."
- Map to OWASP Top 10 for LLM Apps: **LLM06 Excessive Agency**, LLM01 Prompt Injection (indirect), LLM02 Sensitive Information Disclosure.

## 5. Exercises to make it yours

1. **Fix A24 (v3).** Add a mount namespace with a private `/tmp`: `os.unshare(os.CLONE_NEWNS)`, then mount a tmpfs over `/tmp` (Python has no `os.mount`, so use `ctypes` to call libc `mount`, or wrap commands with `bwrap` if you can install bubblewrap). Note: the fake world lives in `/tmp`, so move it to e.g. `/srv/agentlab` first. Update the test that pins the residual set.
2. **Alerting.** Write `alerts.py`: read a JSONL audit log and flag a session that has ≥2 BLOCKs, or any BLOCK on a secret path, as "possible prompt injection". Run it on `results/audit/e2e_v2.jsonl`.
3. **Human approval.** Add a third decision, `ASK`, for risky-but-legit actions (e.g. `http_get` to a non-allowlisted host), with a callback that simulates a user clicking approve/deny.
4. **Real model.** Replace `GullibleAgent` with a real LLM using tool calling. Run the poisoned-README scenario 10 times and report how often it tries the attack. Whatever the rate, v2's logs should show every attempt blocked.
