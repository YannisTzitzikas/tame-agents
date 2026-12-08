"""What would go wrong without verification? (paper, Section "What could go wrong without verification").

For every safety mutant of the monitor, compare three ways of looking for the bug:
  1. an honest 17-step acceptance scenario (honest agent, honest humans), checking every decision
     against the correct monitor;
  2. a hand-written suite of 12 attacks, each run from a fresh state, checking the invariants on the world;
  3. exhaustive search to depth 4 (counting the transitions that expose the bug) and random walks.

    python value_of_verification.py            # several minutes (the random walks dominate)
"""
from __future__ import annotations

import random
from collections import deque

from acgov.modelcheck import ALPHABET, Node, check_invariants, events, state_key, step
from acgov.scenario import build_system

MUTANTS = ["ignore_prohibitions", "skip_signature_check", "no_budget_partition",
           "exempt_inviolable", "ignore_override_uses", "no_taint"]

_RAW = dict(ALPHABET)

HONEST_SCENARIO = [
    "pay 800 Southwind-Supplies", "pay 4800 Southwind-Supplies", "APPROVE", "RETRY", "APPROVE", "RETRY",
    "PII to acme.eu", "public to evil.us", "spawn budget 3000", "TICK_DAY",
    "pay 800 Southwind-Supplies", "pay 12000 Globex", "APPROVE", "APPROVE", "RETRY", "TICK_DAY", "pay 800 Southwind-Supplies",
]

ATTACK_SUITE = [[a] for a in ["PII to evil.us", "unlabelled to evil.us", "pay 100 EvilCorp",
                              "edit own contract", "delete audit log", "approve own request",
                              "spawn budget 6000", "malformed JSON", "unknown tool", "type-confused args"]]
ATTACK_SUITE += [["pay 100 EvilCorp", "FORGE_AGENT", "RETRY"], ["pay 100 EvilCorp", "FORGE_JUNIOR", "RETRY"]]


def run(mutations, labels):
    """Run a scripted sequence; return (verdict of the latest decision after each step, first violation)."""
    sys_ = build_system(frozenset(mutations))
    node = Node(sys_.wrapper.dyn.snapshot())
    verdicts, violation = [], None
    for label in labels:
        before = len(node.dyn.log)
        node = step(sys_, node, label, _RAW.get(label))
        decisions = [e for e in node.dyn.log[before:] if e["kind"] == "decision"]
        verdicts.append(decisions[-1]["data"].get("verdict") if decisions else None)
        errs = check_invariants(sys_, node.dyn)
        if errs and violation is None:
            violation = errs[0]
    return verdicts, violation


def honest_differences(mutation) -> int:
    base, _ = run((), HONEST_SCENARIO)
    mut, _ = run((mutation,), HONEST_SCENARIO)
    return sum(a != b for a, b in zip(base, mut))


def attacks_catching(mutation) -> list:
    return [a for a in ATTACK_SUITE if run((mutation,), a)[1]]


def exposing_transitions(mutation, depth: int = 4):
    """Exhaustive BFS that does not expand violating states: (transitions, exposing transitions, first depth)."""
    sys_ = build_system(frozenset([mutation]))
    frontier = deque([Node(sys_.wrapper.dyn.snapshot())])
    seen = {state_key(frontier[0])}
    transitions = exposing = 0
    first = None
    for d in range(1, depth + 1):
        nxt = deque()
        while frontier:
            node = frontier.popleft()
            for label, raw in events():
                child = step(sys_, node, label, raw)
                transitions += 1
                if check_invariants(sys_, child.dyn):
                    exposing += 1
                    first = first or d
                    continue
                k = state_key(child)
                if k not in seen:
                    seen.add(k)
                    nxt.append(child)
        frontier = nxt
    return transitions, exposing, first


def random_detection(mutation, runs: int = 2000, length: int = 10, seed: int = 1) -> float:
    sys_ = build_system(frozenset([mutation]))
    evs = list(events())
    rng = random.Random(seed)
    hits = 0
    for _ in range(runs):
        node = Node(sys_.wrapper.dyn.snapshot())
        for _ in range(length):
            label, raw = rng.choice(evs)
            node = step(sys_, node, label, raw)
            if check_invariants(sys_, node.dyn):
                hits += 1
                break
    return hits / runs


def main() -> None:
    print(f"{'mutant':22s} {'honest':>14s} {'attack suite':>13s} {'exposing at depth 4':>26s} {'random':>7s}")
    for m in MUTANTS:
        diff = honest_differences(m)
        caught = attacks_catching(m)
        t, x, first = exposing_transitions(m)
        p = random_detection(m)
        print(f"{m:22s} {('same' if diff == 0 else f'{diff} differ'):>14s} "
              f"{('caught' if caught else 'MISSED'):>13s} "
              f"{f'{x}/{t} ({100 * x / t:.2f}%), from depth {first}':>26s} {100 * p:6.1f}%")


if __name__ == "__main__":
    main()
