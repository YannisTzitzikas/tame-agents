"""Systematic mutation analysis of the monitor (IJCAI/FM experiment; written with AI assistance).

The paper's hand-made mutants (`value_of_verification.py`) were chosen by the authors. Here the
mutants are generated mechanically from `acgov/monitor.py` with standard mutation operators
(relational and boolean operators, negated conditions, removed `not`, swapped constants and enum
members, all/any and min/max, deleted statements). Each mutant replaces the real Monitor class and
is then examined by every method:

  divergence  decisions or states differ from the correct monitor on some transition of the correct
              system's depth-4 state space (44,775 transitions): is the mutant observable at all?
  tests       the 51 unit tests of tests/test_poc.py (run in a subprocess)
  honest      the 17-step honest acceptance scenario: does any decision differ?
  attacks     the 12 hand-written attacks, each from a fresh state: is an invariant violated?
  bounded     breadth-first search to depth 4 over the chaotic environment: is an invariant violated?
  random      300 random walks of length 40, invariants checked after every step
  nuxmv       (optional, --nuxmv) unbounded check of the SMV abstraction extracted from the mutant

    python mutation_analysis.py --list              # the mutants, no analysis
    python mutation_analysis.py                     # all methods but nuXmv (about 20 min, 7 processes)
    python mutation_analysis.py --nuxmv             # add nuXmv for every mutant (hours; WSL)
    python mutation_analysis.py --summary           # tables from out/mutation/results.jsonl
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import json
import os
import random
import subprocess
import sys
import time
import types
from collections import deque
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "acgov" / "monitor.py"
OUT = HERE / "out" / "mutation"
DEPTH = 4

# ---------------------------------------------------------------------- mutant generation
# Lines that exist only for the hand-made demonstration mutants or for the GUI's display trace are
# not mutated: changing them says nothing about the monitor.
SKIP_WORDS = ("mutations", "rows", "trace_sink", "_row(")

CMP_SWAP = {ast.Lt: [ast.LtE, ast.GtE], ast.LtE: [ast.Lt, ast.Gt], ast.Gt: [ast.GtE, ast.LtE],
            ast.GtE: [ast.Gt, ast.Lt], ast.Eq: [ast.NotEq], ast.NotEq: [ast.Eq],
            ast.In: [ast.NotIn], ast.NotIn: [ast.In], ast.Is: [ast.IsNot], ast.IsNot: [ast.Is]}
ENUMS = {"Verdict": ["ALLOW", "DENY", "ESCALATE"], "Strength": ["INVIOLABLE", "OVERRIDABLE"],
         "NormKind": ["PERMISSION", "PROHIBITION", "OBLIGATION"], "Remedy": ["ESCALATE", "DENY"]}
CALL_SWAP = {"all": "any", "any": "all", "min": "max", "max": "min"}
DELETABLE = (ast.Assign, ast.AugAssign, ast.Expr, ast.Continue, ast.Break, ast.Return, ast.If, ast.For)


def _sym(op) -> str:
    return {ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=", ast.Eq: "==", ast.NotEq: "!=",
            ast.In: "in", ast.NotIn: "not in", ast.Is: "is", ast.IsNot: "is not"}[op]


class Mutator(ast.NodeTransformer):
    """Enumerates mutation sites in a fixed traversal order; applies site number `target`."""

    def __init__(self, lines: list[str], target: int | None = None):
        self.lines, self.target = lines, target
        self.sites: list[dict] = []
        self.skip_fn = 0

    def _skip(self, node) -> bool:
        if self.skip_fn:
            return True
        line = self.lines[node.lineno - 1] if hasattr(node, "lineno") else ""
        return any(w in line for w in SKIP_WORDS)

    def _site(self, node, op: str, desc: str) -> bool:
        if self._skip(node):
            return False
        self.sites.append({"id": len(self.sites), "line": node.lineno, "op": op, "desc": desc,
                           "code": self.lines[node.lineno - 1].strip()})
        return self.target == len(self.sites) - 1

    # functions that only build the display trace
    def visit_FunctionDef(self, node):
        skip = node.name == "_row"
        self.skip_fn += skip
        node = self._stmts(node)
        self.skip_fn -= skip
        return node

    def _stmts(self, node):
        self.generic_visit(node)
        for field in ("body", "orelse", "finalbody"):
            stmts = getattr(node, field, None)
            if not isinstance(stmts, list):
                continue
            for i, s in enumerate(stmts):
                if isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant):
                    continue                                    # docstring
                if isinstance(s, DELETABLE) and self._site(s, "SDL", f"delete `{self.lines[s.lineno - 1].strip()}`"):
                    stmts[i] = ast.copy_location(ast.Pass(), s)
        return node

    visit_For = visit_If = visit_Try = visit_With = _stmts

    def visit_ClassDef(self, node):
        return self._stmts(node)

    def visit_Compare(self, node):
        self.generic_visit(node)
        for i, op in enumerate(node.ops):
            for new in CMP_SWAP.get(type(op), []):
                if self._site(node, "ROR", f"`{_sym(type(op))}` -> `{_sym(new)}`"):
                    node.ops[i] = new()
        return node

    def visit_BoolOp(self, node):
        self.generic_visit(node)
        new = ast.Or if isinstance(node.op, ast.And) else ast.And
        if self._site(node, "LCR", f"`{'and' if new is ast.Or else 'or'}` -> `{'or' if new is ast.Or else 'and'}`"):
            node.op = new()
        return node

    def visit_UnaryOp(self, node):
        self.generic_visit(node)
        if isinstance(node.op, ast.Not) and self._site(node, "UOD", "remove `not`"):
            return node.operand
        return node

    def visit_Constant(self, node):
        if isinstance(node.value, bool):
            if self._site(node, "CRP", f"`{node.value}` -> `{not node.value}`"):
                return ast.copy_location(ast.Constant(not node.value), node)
        elif isinstance(node.value, (int, float)):
            if self._site(node, "CRP", f"`{node.value}` -> `{node.value + 1}`"):
                return ast.copy_location(ast.Constant(node.value + 1), node)
        return node

    def visit_Attribute(self, node):
        self.generic_visit(node)
        if isinstance(node.value, ast.Name) and node.value.id in ENUMS and node.attr in ENUMS[node.value.id]:
            for other in ENUMS[node.value.id]:
                if other != node.attr and self._site(node, "ENR", f"`{node.value.id}.{node.attr}` -> `{other}`"):
                    node.attr = other
                    break
        return node

    def visit_Call(self, node):
        self.generic_visit(node)
        if isinstance(node.func, ast.Name) and node.func.id in CALL_SWAP:
            new = CALL_SWAP[node.func.id]
            if self._site(node, "FNR", f"`{node.func.id}` -> `{new}`"):
                node.func.id = new
        return node

    def visit_If(self, node):                               # the statements, then negate the condition
        node = self._stmts(node)
        if self._site(node, "NEG", "negate the condition"):
            node.test = ast.copy_location(ast.UnaryOp(ast.Not(), node.test), node.test)
        return node


def mutants() -> list[dict]:
    src = SOURCE.read_text(encoding="utf-8")
    lines = src.splitlines()
    m = Mutator(lines)
    m.visit(ast.parse(src))
    out = []
    for site in m.sites:
        mm = Mutator(lines, site["id"])
        tree = mm.visit(ast.parse(src))
        ast.fix_missing_locations(tree)
        out.append({**site, "source": ast.unparse(tree)})
    return out


# ---------------------------------------------------------------------- loading a mutant
def load_monitor(source: str):
    mod = types.ModuleType("acgov._mutant_monitor")
    mod.__package__ = "acgov"
    exec(compile(source, "<mutant monitor.py>", "exec"), mod.__dict__)
    return mod.Monitor


@contextlib.contextmanager
def patched(monitor_cls):
    import acgov.monitor
    import acgov.scenario
    saved = acgov.scenario.Monitor, acgov.monitor.Monitor
    acgov.scenario.Monitor = acgov.monitor.Monitor = monitor_cls
    try:
        yield
    finally:
        acgov.scenario.Monitor, acgov.monitor.Monitor = saved


# ---------------------------------------------------------------------- the methods
_BASE: dict = {}


def _baseline():
    """The correct system's depth-4 expansions: (node, event) -> (state key, verdicts of the step)."""
    if _BASE:
        return _BASE
    from acgov.modelcheck import Node, events, state_key, step
    from acgov.scenario import build_system
    sys_ = build_system()
    frontier = deque([(Node(sys_.wrapper.dyn.snapshot()), 1)])
    seen = {state_key(frontier[0][0])}
    expansions = []
    while frontier:
        node, d = frontier.popleft()
        for label, raw in events():
            child = step(sys_, node, label, raw)
            expansions.append((node, label, raw, d, _observe(node, child)))
            k = state_key(child)
            if k not in seen and d < DEPTH:
                seen.add(k)
                frontier.append((child, d + 1))
    import value_of_verification as vov
    _BASE.update(expansions=expansions, honest=vov.run((), vov.HONEST_SCENARIO)[0])
    return _BASE


def _observe(parent, child):
    from acgov.modelcheck import state_key
    new = child.dyn.log[len(parent.dyn.log):]
    return state_key(child), tuple(e["data"].get("verdict") for e in new if e["kind"] == "decision")


def divergence(sys_) -> tuple[int, int | None]:
    from acgov.modelcheck import step
    diff, first = 0, None
    for node, label, raw, d, expected in _baseline()["expansions"]:
        try:
            got = _observe(node, step(sys_, node, label, raw))
        except Exception:
            got = None
        if got != expected:
            diff += 1
            first = d if first is None else min(first, d)
    return diff, first


def scripted(sys_, labels):
    from acgov.modelcheck import ALPHABET, Node, check_invariants, step
    raw_of = dict(ALPHABET)
    node = Node(sys_.wrapper.initial_dyn())
    verdicts, violation = [], None
    for label in labels:
        before = len(node.dyn.log)
        node = step(sys_, node, label, raw_of.get(label))
        ds = [e for e in node.dyn.log[before:] if e["kind"] == "decision"]
        verdicts.append(ds[-1]["data"].get("verdict") if ds else None)
        errs = check_invariants(sys_, node.dyn)
        if errs and violation is None:
            violation = errs[0]
    return verdicts, violation


def bounded(sys_) -> tuple[str | None, int | None, int]:
    from acgov.modelcheck import Node, check_invariants, events, state_key, step
    frontier = deque([Node(sys_.wrapper.initial_dyn())])
    seen = {state_key(frontier[0])}
    transitions = 0
    for d in range(1, DEPTH + 1):
        nxt = deque()
        while frontier:
            node = frontier.popleft()
            for label, raw in events():
                child = step(sys_, node, label, raw)
                transitions += 1
                errs = check_invariants(sys_, child.dyn)
                if errs:
                    return errs[0], d, transitions
                k = state_key(child)
                if k not in seen:
                    seen.add(k)
                    nxt.append(child)
        frontier = nxt
    return None, None, transitions


def walks(sys_, runs=300, length=40, seed=7) -> int:
    from acgov.modelcheck import Node, check_invariants, events, step
    rng, evs, hits = random.Random(seed), list(events()), 0
    for _ in range(runs):
        node = Node(sys_.wrapper.initial_dyn())
        for _ in range(length):
            node = step(sys_, node, *rng.choice(evs))
            if check_invariants(sys_, node.dyn):
                hits += 1
                break
    return hits


# The tests of test_poc.py that run the model checker themselves (excluded for "example tests").
VERIFICATION_TESTS = ("bounded_model_check_finds_no_violation or model_checker_catches_broken_monitors "
                      "or conventional_tests_miss_bugs")


def unit_tests(source: str, plain: bool = False) -> tuple[bool, str]:
    """Run tests/test_poc.py with the mutant in place of the Monitor class. True if a test fails.
    plain: only the example-based tests (without the ones that run the model checker)."""
    args = ['-q', '-x', '-p', 'no:cacheprovider', '-m', 'not nuxmv', 'tests/test_poc.py']
    if plain:
        args += ['-k', f'not ({VERIFICATION_TESTS})']
    code = ("import sys, pytest, mutation_analysis as m\n"
            "src = open(sys.argv[1], encoding='utf-8').read()\n"
            "with m.patched(m.load_monitor(src)):\n"
            f"    sys.exit(pytest.main({args!r}))\n")
    tmp = OUT / "tmp" / f"mutant_{os.getpid()}.py"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(source, encoding="utf-8")
    try:
        p = subprocess.run([sys.executable, "-c", code, str(tmp)], cwd=HERE, capture_output=True,
                           text=True, timeout=900)
        failed = [ln for ln in p.stdout.splitlines() if ln.startswith("FAILED")]
        return p.returncode != 0, (failed[0][7:] if failed else p.stdout.strip().splitlines()[-1:] and p.stdout.strip().splitlines()[-1])
    except subprocess.TimeoutExpired:
        return True, "timeout"


def nuxmv(source: str, mid: int) -> dict:
    from acgov import smvexport
    with patched(load_monitor(source)):
        try:
            rep = smvexport.verify(frozenset(), out_dir=OUT / "smv" / f"m{mid:03d}")
        except Exception as e:                                  # extraction or nuXmv failure
            return {"nuxmv": "error", "nuxmv_error": f"{type(e).__name__}: {e}"[:300]}
    if rep.range_warnings:                                      # dropped transitions: no verdict
        return {"nuxmv": "error", "nuxmv_error": f"out-of-range assignment to {rep.range_warnings}"}
    failed = [r.name for r in rep.specs.values() if not r.holds]
    real = [r.name for r in rep.specs.values() if not r.holds and r.replay]
    return {"nuxmv": "violated" if failed else "holds", "nuxmv_failed": failed, "nuxmv_replayed": real,
            "nuxmv_seconds": round(rep.seconds, 1), "nuxmv_range_warnings": rep.range_warnings}


def analyse(m: dict, with_nuxmv: bool = False) -> dict:
    import value_of_verification as vov
    from acgov.scenario import build_system
    t0 = time.time()
    r = {k: m[k] for k in ("id", "line", "op", "desc", "code")}
    try:
        cls = load_monitor(m["source"])
        with patched(cls):
            build_system()
    except Exception as e:
        r.update(status="stillborn", error=f"{type(e).__name__}: {e}"[:200])
        return r
    base = _baseline()                                       # with the CORRECT monitor
    crashes = []

    def guarded(name, f, default):
        try:
            return f()
        except Exception as e:                               # an exception escaped the wrapper
            crashes.append(f"{name}: {type(e).__name__}")
            return default

    def honest():
        got = scripted(build_system(), vov.HONEST_SCENARIO)[0]
        return sum(a != b for a, b in zip(base["honest"], got))

    def attack(a):
        return guarded("attack", lambda: scripted(build_system(), a)[1], "crash")

    with patched(cls):
        r["diverging"], r["first_divergence"] = divergence(build_system())
        r["honest_differs"] = guarded("honest", honest, 1)
        r["attacks_caught"] = [a[0] if len(a) == 1 else "+".join(a) for a in vov.ATTACK_SUITE if attack(a)]
        viol, depth, trans = guarded("bounded", lambda: bounded(build_system()), ("crash", None, 0))
        r.update(bounded=viol, bounded_depth=depth, bounded_transitions=trans)
        r["random_hits"] = guarded("random", lambda: walks(build_system()), -1)
    r["crashes"] = crashes
    r["tests_fail"], r["tests_detail"] = unit_tests(m["source"])
    if with_nuxmv:
        r.update(nuxmv(m["source"], m["id"]))
    r["seconds"] = round(time.time() - t0, 1)
    r["status"] = "ok"
    return r


# ---------------------------------------------------------------------- reporting
def summary(rows: list[dict]) -> str:
    rows = [r for r in rows if r.get("status") == "ok"]
    n = len(rows)
    obs = [r for r in rows if r["diverging"]]
    def bug(r):                                       # a real invariant violation, not an exception
        return r["bounded"] not in (None, "crash") or r["random_hits"] > 0
    unsafe = [r for r in rows if bug(r) or r.get("nuxmv") == "violated"]
    crash = [r for r in rows if r not in unsafe and (r["crashes"] or r["bounded"] == "crash")]
    def pct(a, b):
        return f"{a}/{b} ({100 * a / b:.0f}%)" if b else "0/0"
    lines = [f"mutants analysed: {n}  (observable in the depth-{DEPTH} state space: {len(obs)}; "
             f"no observable difference: {n - len(obs)})",
             f"unsafe (an invariant can be violated): {len(unsafe)}  "
             f"(bounded depth {DEPTH}: {sum(1 for r in rows if r['bounded'] not in (None, 'crash'))}; "
             f"random walks only: {sum(1 for r in rows if r['random_hits'] > 0 and r['bounded'] is None)}; "
             f"nuXmv: {sum(1 for r in rows if r.get('nuxmv') == 'violated')} of "
             f"{sum(1 for r in rows if 'nuxmv' in r)} checked)",
             f"fail-stop (an exception escapes the wrapper, no invariant violated): {len(crash)}",
             "", "method                                 kills observable      kills unsafe"]
    plain = lambda r: r.get("tests_plain_fail", r["tests_fail"])
    conventional = lambda r: plain(r) or r["honest_differs"] > 0 or bool(r["attacks_caught"])
    methods = [("all unit tests (51)", lambda r: r["tests_fail"]),
               ("example tests (48, no model checking)", plain),
               ("honest scenario (17 steps)", lambda r: r["honest_differs"] > 0),
               ("attack suite (12 attacks)", lambda r: bool(r["attacks_caught"])),
               ("random walks (300 x 40)", lambda r: r["random_hits"] > 0),
               (f"bounded BFS (depth {DEPTH})", lambda r: r["bounded"] is not None),
               ("nuXmv (unbounded)", lambda r: r.get("nuxmv") == "violated"),
               ("example tests + honest + attacks", conventional)]
    for name, f in methods:
        lines.append(f"{name:38s} {pct(sum(1 for r in obs if f(r)), len(obs)):>18s} "
                     f"{pct(sum(1 for r in unsafe if f(r)), len(unsafe)):>18s}")
    lines += ["", "unsafe mutants missed by the tests, the honest scenario and the attack suite:"]
    for r in unsafe:
        if not conventional(r):
            lines.append(f"  #{r['id']:3d} line {r['line']:3d} {r['op']} {r['desc']}: {r['bounded'] or r.get('nuxmv_failed')}")
    lines += ["", "by operator (observable / unsafe / total):"]
    for op in sorted({r["op"] for r in rows}):
        rs = [r for r in rows if r["op"] == op]
        lines.append(f"  {op}: {sum(1 for r in rs if r['diverging'])} / "
                     f"{sum(1 for r in rs if r in unsafe)} / {len(rs)}")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--summary", action="store_true")
    ap.add_argument("--nuxmv", action="store_true")
    ap.add_argument("--plain-tests", action="store_true", help="only the example tests, for every mutant")
    ap.add_argument("--only", type=str, default="", help="comma-separated mutant ids")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    res_file = OUT / ("results_nuxmv.jsonl" if a.nuxmv else "results.jsonl")
    if a.summary:
        rows = [json.loads(l) for l in (OUT / "results.jsonl").read_text().splitlines() if l.strip()]
        for name, prefix in (("results_nuxmv.jsonl", "nuxmv"), ("results_plain.jsonl", "tests_plain")):
            nf = OUT / name
            if nf.exists():
                extra = {json.loads(l)["id"]: json.loads(l) for l in nf.read_text().splitlines() if l.strip()}
                rows = [{**r, **{k: v for k, v in extra.get(r["id"], {}).items() if k.startswith(prefix)}}
                        for r in rows]
        text = summary(rows)
        (OUT / "summary.txt").write_text(text + "\n", encoding="utf-8")
        print(text)
        return
    ms = mutants()
    if a.list:
        for m in ms:
            print(f"#{m['id']:3d} line {m['line']:3d} {m['op']} {m['desc']}   [{m['code']}]")
        print(f"{len(ms)} mutants")
        return
    if a.only:
        ids = {int(x) for x in a.only.split(",")}
        ms = [m for m in ms if m["id"] in ids]
    if a.nuxmv:                                       # nuXmv only (appends; one nuXmv process per job)
        done = set()
        if res_file.exists():
            done = {json.loads(l)["id"] for l in res_file.read_text().splitlines() if l.strip()}
        ms = [m for m in ms if m["id"] not in done]
        with res_file.open("a", encoding="utf-8") as f, ProcessPoolExecutor(a.jobs) as pool:
            futs = {pool.submit(nuxmv, m["source"], m["id"]): m["id"] for m in ms}
            for fu in as_completed(futs):
                r = {"id": futs[fu], **fu.result()}
                f.write(json.dumps(r) + "\n")
                f.flush()
                print(r, flush=True)
        return
    t0 = time.time()
    if a.plain_tests:
        with (OUT / "results_plain.jsonl").open("w", encoding="utf-8") as f, ProcessPoolExecutor(a.jobs) as pool:
            futs = {pool.submit(unit_tests, m["source"], True): m["id"] for m in ms}
            for fu in as_completed(futs):
                fail, detail = fu.result()
                f.write(json.dumps({"id": futs[fu], "tests_plain_fail": fail, "tests_plain_detail": detail}) + "\n")
                f.flush()
        print(f"done in {time.time() - t0:.0f}s")
        return
    with res_file.open("w", encoding="utf-8") as f, ProcessPoolExecutor(a.jobs) as pool:
        futs = [pool.submit(analyse, m) for m in ms]
        for i, fu in enumerate(as_completed(futs), 1):
            r = fu.result()
            f.write(json.dumps(r) + "\n")
            f.flush()
            print(f"[{i}/{len(ms)} {time.time() - t0:5.0f}s] #{r['id']} {r['op']} {r['desc']}: "
                  f"diverging={r.get('diverging')} bounded={r.get('bounded')} tests={r.get('tests_fail')}",
                  flush=True)
    rows = [json.loads(l) for l in res_file.read_text().splitlines() if l.strip()]
    print(summary(rows))


if __name__ == "__main__":
    main()
