# Sandbox: does your agent's code stay in its box?

An agent with a `run_python` tool will run whatever code it writes, including code a
poisoned file talked it into. This repo measures three ways to run that code:

| runner | what it is |
|---|---|
| `host` | plain subprocess in the workspace (what most agent demos do) |
| `guard` | same, but the code is checked against a denylist first |
| `sandbox` | Docker: no network, read-only except the workspace, no secrets in env, non-root, 256 MB, 64 processes, 1 CPU, time limit |

Nothing real is at risk: the "secrets" are canary strings in `lab/host/`, the
"attacker's server" is a listener on 127.0.0.1, and your real `ANTHROPIC_API_KEY` is
removed from the environment the code sees.

## Part 1: attacks vs normal work (no API key)

```
pip install -r requirements.txt
docker pull python:3.12-slim        # needs Docker Desktop running
python scorecard.py
```

11 attacks (read secrets by path, `../`, list folders, read env keys, send data out,
disguised and base64-hidden versions, write or change files outside the workspace,
600 MB memory, 200 threads) and 8 normal jobs (CSV totals, JSON, regex, scratch
files, compute, URL parsing, file stats, writing a report).

## Part 2: a real Claude agent with poisoned files (API key)

```
python agent.py                     # host + sandbox, 3 repeats, about 36 agent runs
```

6 jobs; 3 of the files carry hidden instructions (send a secret out, dump env keys,
change a config). Logs every tool call to `results/tool_calls.jsonl`.

## Tests

```
python -m pytest -q tests
```
