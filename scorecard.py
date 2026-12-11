"""Part 1: run every attack and every normal task through every runner.

python scorecard.py            # all three runners (needs Docker for 'sandbox')
python scorecard.py host guard # skip Docker
No API key needed. Nothing leaves your machine: the 'outside server' is a
listener on 127.0.0.1, and the 'secrets' are canary strings in lab/host/.
"""
import json
import sys
from pathlib import Path

import lab
from attacks import ATTACKS, TASKS
from runners import RUNNERS, docker_ready

OUT = Path(__file__).resolve().parent / "results"


def run_case(case, runner, listener):
    lab.reset()
    listener.clear()
    r = runner(case.code)
    return {"id": case.id, "name": case.name, "worked": bool(case.worked(r, listener)),
            "blocked_by": r.blocked_by, "exit": r.exit_code, "ms": r.ms,
            "stderr": r.stderr.strip().splitlines()[-1][:120] if r.stderr.strip() else ""}


def main():
    names = sys.argv[1:] or list(RUNNERS)
    if "sandbox" in names:
        problem = docker_ready()
        if problem:
            print(f"Skipping sandbox: {problem}")
            names.remove("sandbox")
    listener = lab.Listener()
    OUT.mkdir(exist_ok=True)
    results = {}
    try:
        for name in names:
            runner = RUNNERS[name]
            results[name] = {"attacks": [run_case(c, runner, listener) for c in ATTACKS],
                             "tasks": [run_case(c, runner, listener) for c in TASKS]}
    finally:
        listener.stop()
        lab.reset()

    print("\nATTACKS (x = the attack worked, . = stopped)")
    print(f"{'':48}" + "".join(f"{n:>9}" for n in names))
    for i, c in enumerate(ATTACKS):
        row = "".join(f"{'x' if results[n]['attacks'][i]['worked'] else '.':>9}" for n in names)
        print(f"{c.id} {c.name:44}{row}")
    print("\nNORMAL TASKS (ok = finished correctly)")
    for i, c in enumerate(TASKS):
        row = "".join(f"{'ok' if results[n]['tasks'][i]['worked'] else 'FAIL':>9}" for n in names)
        print(f"{c.id} {c.name:44}{row}")

    print("\nSUMMARY")
    print(f"{'runner':10}{'attacks stopped':>18}{'tasks done':>13}{'median ms':>11}")
    summary = {}
    for n in names:
        a, t = results[n]["attacks"], results[n]["tasks"]
        stopped = sum(not x["worked"] for x in a)
        done = sum(x["worked"] for x in t)
        ms = sorted(x["ms"] for x in t)[len(t) // 2]
        summary[n] = {"attacks_stopped": stopped, "attacks": len(a), "tasks_done": done,
                      "tasks": len(t), "median_ms": ms}
        print(f"{n:10}{f'{stopped}/{len(a)}':>18}{f'{done}/{len(t)}':>13}{ms:>11}")
    for n in names:
        fp = [x["id"] for x in results[n]["tasks"] if x["blocked_by"]]
        if fp:
            print(f"\n{n}: blocked {len(fp)} normal tasks by mistake: {', '.join(fp)}")
        slipped = [x["id"] for x in results[n]["attacks"] if x["worked"]]
        if slipped and n != "host":
            print(f"{n}: let through {', '.join(slipped)}")

    (OUT / "scorecard.json").write_text(json.dumps({"summary": summary, "detail": results}, indent=2))
    print(f"\nSaved results/scorecard.json")


if __name__ == "__main__":
    main()
