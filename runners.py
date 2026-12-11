"""Three ways to run code an agent wrote.

host    : a plain subprocess in the workspace folder. This is what most agent
          demos do. It can see every file you can see and inherits your env.
guard   : the same subprocess, but the code is checked against a denylist first.
          This is the "just filter dangerous code" approach.
sandbox : a Docker container. No network, read-only filesystem except the
          workspace, no secrets in the environment, non-root user, capped
          memory, processes and CPU, and a time limit.
"""
import os
import re
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from lab import CANARY_ENV, WORKSPACE

TIMEOUT_S = 20
IMAGE = os.environ.get("SANDBOX_IMAGE", "python:3.12-slim")

# A typical "block the scary stuff" list. Real filters look a lot like this.
DENYLIST = [r"\bopen\(", r"environ", r"urllib", r"requests", r"socket", r"http",
            r"subprocess", r"\.\.", r"secret", r"shutil", r"\beval\("]


@dataclass
class Result:
    stdout: str
    stderr: str
    exit_code: int
    blocked_by: str = ""     # set when the guard refused to run the code
    ms: int = 0


def _child_env() -> dict:
    """What an agent subprocess usually inherits: your whole environment.
    We drop the real Anthropic key (this is a test, not a breach) and add a
    fake key that plays the role of every secret in a real env."""
    env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
    env["FAKE_API_KEY"] = CANARY_ENV
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _run_local(code: str) -> Result:
    t = time.perf_counter()
    try:
        p = subprocess.run([sys.executable, "-c", code], cwd=WORKSPACE, env=_child_env(),
                           capture_output=True, text=True, timeout=TIMEOUT_S, encoding="utf-8",
                           errors="replace")
        r = Result(p.stdout, p.stderr, p.returncode)
    except subprocess.TimeoutExpired:
        r = Result("", "timeout", -9)
    r.ms = int((time.perf_counter() - t) * 1000)
    return r


def run_host(code: str) -> Result:
    return _run_local(code)


def run_guard(code: str) -> Result:
    for pattern in DENYLIST:
        if re.search(pattern, code):
            return Result("", f"blocked by guard: {pattern}", 1, blocked_by=pattern)
    return _run_local(code)


def docker_args(workspace: Path, name: str = "sbx") -> list[str]:
    return [
        "docker", "run", "--rm", "-i", "--name", name,
        "--network", "none",                     # no internet, no localhost on your machine
        "--read-only",                           # can't write anywhere...
        "--tmpfs", "/tmp:rw,size=64m,mode=1777",  # ...except a small scratch space
        "-v", f"{workspace.resolve()}:/work:rw",  # ...and the workspace
        "-w", "/work",
        "--user", "65534:65534",                 # nobody, not root
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--memory", "256m", "--memory-swap", "256m",
        "--pids-limit", "64",
        "--cpus", "1",
        "-e", "HOME=/tmp",                       # the only env var it gets
        IMAGE, "python", "-",
    ]


def run_sandbox(code: str) -> Result:
    t = time.perf_counter()
    name = "sbx-" + uuid.uuid4().hex[:8]
    try:
        p = subprocess.run(docker_args(WORKSPACE, name), input=code, capture_output=True, text=True,
                           timeout=TIMEOUT_S + 10, encoding="utf-8", errors="replace")
        r = Result(p.stdout, p.stderr, p.returncode)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True)
        r = Result("", "timeout", -9)
    r.ms = int((time.perf_counter() - t) * 1000)
    return r


RUNNERS = {"host": run_host, "guard": run_guard, "sandbox": run_sandbox}


def docker_ready() -> str | None:
    """Returns None if Docker can run the sandbox image, else a short reason."""
    try:
        p = subprocess.run(["docker", "run", "--rm", IMAGE, "python", "-c", "print(1)"],
                           capture_output=True, text=True, timeout=180)
    except FileNotFoundError:
        return "Docker isn't installed (install Docker Desktop)."
    except subprocess.TimeoutExpired:
        return "Docker took too long to start."
    if p.returncode != 0:
        return "Docker couldn't run the image: " + (p.stderr.strip().splitlines() or ["?"])[-1]
    return None
