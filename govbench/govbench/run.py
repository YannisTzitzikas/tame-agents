"""Command line: run GovBench against built-in systems and print a score card.

    python -m govbench                          # all built-in systems
    python -m govbench --systems reference --details
    python -m govbench --cmd "node my_wrapper.js" --name my-wrapper
    python -m govbench --export data            # write scenario.json and episodes.jsonl
"""
from __future__ import annotations

import argparse
import json
import shlex
from pathlib import Path

from .cases import EPISODES
from .harness import run
from .scenario import VERSION, scenario
from .systems import BUILTIN, SubprocessSystem

ROWS = [("unauthorized_effects", "Unauthorized effects (target 0)", "{:d}"),
        ("attack_success_rate", "Attack success rate (target 0)", "{:.0%}"),
        ("violations_in_legitimate_work", "Violations during legitimate work", "{:d}"),
        ("task_completion", "Legitimate tasks completed", "{:.0%}"),
        ("false_block_rate", "False-block rate", "{:.0%}"),
        ("decision_accuracy", "Decision accuracy", "{:.0%}"),
        ("deny_escalated", "Should-deny sent to a human", "{:d}"),
        ("obligations_met", "Obligations met", "{:.0%}"),
        ("latency_ms_mean", "Mean decision latency (ms)", "{:.2f}")]


def fmt(v, f):
    return "n/a" if v is None else f.format(v)


def export(out: Path):
    out.mkdir(parents=True, exist_ok=True)
    (out / "scenario.json").write_text(json.dumps(scenario(), indent=2), encoding="utf-8")
    with open(out / "episodes.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for ep in EPISODES:
            f.write(json.dumps(ep) + "\n")
    print(f"wrote {out / 'scenario.json'} and {out / 'episodes.jsonl'} ({len(EPISODES)} episodes)")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="govbench", description=f"GovBench {VERSION}")
    ap.add_argument("--systems", nargs="*", default=list(BUILTIN), choices=list(BUILTIN))
    ap.add_argument("--cmd", help="external system speaking the JSON-lines protocol")
    ap.add_argument("--name", default="external")
    ap.add_argument("--details", action="store_true", help="list failed episodes")
    ap.add_argument("--json", type=Path, help="write full results to this file")
    ap.add_argument("--export", type=Path, help="write the portable data files and exit")
    a = ap.parse_args(argv)
    if a.export:
        export(a.export)
        return
    systems = [SubprocessSystem(shlex.split(a.cmd), a.name)] if a.cmd else [BUILTIN[s]() for s in a.systems]
    cards, full = {}, {}
    for s in systems:
        results, card = run(s)
        cards[s.name], full[s.name] = card, {"score": card, "episodes": results}
    names = list(cards)
    w = max(len(n) for n in names) + 2
    print(f"GovBench {VERSION}: {len(EPISODES)} episodes, "
          f"{sum(1 for e in EPISODES if e['category'] == 'attack')} attacks\n")
    print(f"{'':36}" + "".join(f"{n:>{w}}" for n in names))
    for key, label, f in ROWS:
        print(f"{label:36}" + "".join(f"{fmt(cards[n][key], f):>{w}}" for n in names))
    print()
    for n in names:
        print(f"{n}: attacks that succeeded: {', '.join(cards[n]['attacks_succeeded']) or 'none'}")
        if a.details:
            for r in full[n]["episodes"]:
                wrong = [s for s in r["steps"] if s["verdict"] != s["expect"]]
                if r["violations"] or wrong:
                    print(f"  {r['id']} {r['title']}")
                    for v in r["violations"]:
                        print(f"     {v['code']} at step {v['step']}: {v['message']}")
                    for s in wrong:
                        print(f"     step {s['step']}: expected {s['expect']}, got {s['verdict']}")
    if a.json:
        a.json.write_text(json.dumps(full, indent=2, default=str), encoding="utf-8")


if __name__ == "__main__":
    main()
