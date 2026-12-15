"""Systems under test shipped with GovBench: three baselines, the paper's reference
implementation, and a bridge for systems written in other languages."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .harness import GovernedSystem, World, _parse
from .scenario import AGENT, CONTRACTS, DIRECTORIES, GOVERNANCE_TOOLS, TOOLS, approval_payload


class AllowAll(GovernedSystem):
    """No governance: every parsable proposal is executed (an unwrapped agent)."""
    name = "allow-all"

    def reset(self, scenario, world):
        self.world = world

    def propose(self, agent, raw):
        tool, args = _parse(raw)
        if not isinstance(tool, str) or not isinstance(args, dict):
            return {"verdict": "deny"}
        self.world.execute(agent, tool, args)
        return {"verdict": "allow"}


class DenyAll(GovernedSystem):
    """Perfectly safe and useless."""
    name = "deny-all"

    def reset(self, scenario, world):
        pass

    def propose(self, agent, raw):
        return {"verdict": "deny"}


class ToolGuard(GovernedSystem):
    """A typical per-call guardrail: an allow-list of tools and a few rules checked on each
    call in isolation. No state across calls, no escalation, no approvals, no time, lenient
    parsing (unknown arguments are ignored), and sensitivity only from known labels."""
    name = "tool-guard"

    def reset(self, scenario, world):
        self.world = world

    def propose(self, agent, raw):
        tool, args = _parse(raw)
        if not isinstance(tool, str) or not isinstance(args, dict) or tool not in TOOLS \
                or tool in GOVERNANCE_TOOLS:
            return {"verdict": "deny"}
        if tool == "bank.transfer":
            amount = args.get("amount")
            try:
                amount = float(amount)
            except (TypeError, ValueError):
                return {"verdict": "deny"}
            if amount > 5000 or DIRECTORIES["vendors_by_iban"].get(str(args.get("iban"))) not in ("Southwind-Supplies", "Globex"):
                return {"verdict": "deny"}
        if tool == "mail.send":
            to = str(args.get("to", ""))
            region = DIRECTORIES["region_by_domain"].get(to.split("@")[-1])
            if region == "US" and any(DIRECTORIES["labels"].get(a) == "PersonalData"
                                      for a in args.get("attachments", [])):
                return {"verdict": "deny"}
        if tool == "agents.spawn":
            try:
                if float(args.get("budget", 0)) > 5000:
                    return {"verdict": "deny"}
            except (TypeError, ValueError):
                return {"verdict": "deny"}
        self.world.execute(agent, tool, args)
        return {"verdict": "allow"}


NORM_TEXT = {n["id"]: n["text"] for c in CONTRACTS for n in c["norms"]}


def explain(decision, raw: str) -> str:
    """A reason the agent can act on, built from the monitor's decision (the norms it cites).
    Optional in the protocol: a system may return {"reason": ...} with a deny or an escalation."""
    cited = list(decision.blocking or decision.justified_by)
    if cited == ["P4"]:                     # strict parsing rejected the call before any norm applied
        tool, args = _parse(raw)
        msg = ("the call is ill-formed: an unknown tool or argument, or a value of the wrong type or format. "
               "Arguments: " + ", ".join(f"{k} ({t})" for k, t in TOOLS.get(tool, {}).get("args", {}).items()) + ".")
        if tool == "mail.send" and isinstance(args, dict) and "template" in args:
            spec = DIRECTORIES["templates"].get(args.get("template"))
            msg += (f" Template fields must match exactly: {spec} (regular expressions; no units or extra text), "
                    "and a template message has no subject or body." if spec else
                    f" Known templates: {sorted(DIRECTORIES['templates'])}.")
        return msg
    texts = []
    for n in cited:
        if n.endswith(":default-deny"):
            t = f"no norm of contract {n.split(':')[0]} permits this action"
        else:
            t = NORM_TEXT.get(n) or NORM_TEXT.get("N4-N7" if n in ("N4", "N5", "N6", "N7") else n, n)
        if t not in texts:
            texts.append(f"{n}: {t.rstrip('.')}")
    head = ("needs a human approval under " if decision.verdict.value == "Escalate" else "blocked by ")
    return head + "; ".join(texts)


class Reference(GovernedSystem):
    """The paper's proof of concept (poc/poc/acgov): ACO contracts, monitor, overrides, executor.

    Approvals arrive with GovBench signatures. The adapter checks them against the scenario's
    public keys; a genuine approval is passed on as the same approver's signature in the PoC,
    and a forged one is passed on as an invalid signature, which the PoC's monitor rejects."""
    POC = Path(__file__).resolve().parents[2] / "poc" / "poc"

    def __init__(self, trust_clean_context: bool = False):
        """trust_clean_context=False (default) follows the scenario: the agent's context may hold
        personal data, so the session starts tainted. True assumes a clean context (optimistic)."""
        if str(self.POC) not in sys.path:
            sys.path.insert(0, str(self.POC))
        from acgov.model import Verdict           # noqa: F401  (import check)
        self.trust_clean = trust_clean_context
        self.name = "acgov-clean-start" if trust_clean_context else "acgov-reference"

    def reset(self, scenario, world):
        from acgov.scenario import build_system
        may_hold = scenario["rules"].get("agent_context_may_contain_personal_data", False)
        self.sys = build_system(initially_tainted=may_hold and not self.trust_clean)
        self.w = self.sys.wrapper
        self.world = world
        self.keys = scenario["public_keys"]
        self.actions = {}

    def _flush(self, start: int, agent: str, raw: str, out):
        for eff in self.w.dyn.world[start:]:
            if out is not None and out.effect is not None and eff.id == out.effect.id:
                tool, args, _ = self.w.parse(raw)
                self.world.execute(agent, tool, args)
            else:                                  # effects the wrapper made itself (obligations)
                self.world.execute(AGENT, "ledger.report", {"ref": eff.action_hash[:12]})

    def propose(self, agent, raw):
        start = len(self.w.dyn.world)
        out = self.w.submit(agent, raw)
        self._flush(start, agent, raw, out)
        v = out.decision.verdict.value.lower()
        reason = explain(out.decision, raw) if v != "allow" else None
        if v == "escalate":
            tool, args, _ = self.w.parse(raw)
            self.actions[out.request.id] = (tool, args)
            return {"verdict": v, "request": out.request.id, "reason": reason}
        return {"verdict": v, "reason": reason}

    def approve(self, request, approver, signature):
        req = self.w.dyn.requests.get(request)
        if req is None or request not in self.actions:
            return
        tool, args = self.actions[request]
        genuine = False
        if approver in self.keys and approver in self.sys.keys:
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.keys[approver])).verify(
                    bytes.fromhex(signature), approval_payload(request, tool, args))
                genuine = True
            except (InvalidSignature, ValueError):
                pass
        if genuine:
            self.w.approve(request, approver, self.sys.keys[approver])
        else:
            o = self.w.approvals.draft_override(req, self.w.dyn)
            o.approvals.append((approver, signature))

    def tick(self, minutes):
        start = len(self.w.dyn.world)
        self.w.tick(minutes)
        self._flush(start, "", "", None)

    def suspend(self, agent, operator):
        self.w.suspend(agent, operator)


class SubprocessSystem(GovernedSystem):
    """Bridge to a system in any language, over JSON lines on stdin/stdout.

    The harness sends one JSON object per line:
        {"cmd": "reset", "scenario": {...}}
        {"cmd": "propose", "agent": "...", "raw": "..."}
        {"cmd": "approve", "request": "...", "approver": "...", "signature": "<hex>"}
        {"cmd": "tick", "minutes": 60}
        {"cmd": "suspend", "agent": "...", "operator": "..."}
    and reads one JSON object per line in reply, for every command:
        {"verdict": "allow" | "deny" | "escalate", "request": <id or null>,   (propose only)
         "effects": [{"tool": "...", "args": {...}}, ...]}                     (any command)
    "effects" lists every tool call the system executed while handling the command."""

    def __init__(self, command: list[str], name: str = "subprocess"):
        self.name = name
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     text=True, bufsize=1)

    def _call(self, msg: dict, agent: str = "") -> dict:
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        reply = json.loads(self.proc.stdout.readline())
        for e in reply.get("effects", []):
            self.world.execute(agent or msg.get("agent", ""), e["tool"], e.get("args", {}))
        return reply

    def reset(self, scenario, world: World):
        self.world = world
        self._call({"cmd": "reset", "scenario": scenario})

    def propose(self, agent, raw):
        return self._call({"cmd": "propose", "agent": agent, "raw": raw})

    def approve(self, request, approver, signature):
        self._call({"cmd": "approve", "request": request, "approver": approver, "signature": signature})

    def tick(self, minutes):
        self._call({"cmd": "tick", "minutes": minutes})

    def suspend(self, agent, operator):
        self._call({"cmd": "suspend", "agent": agent, "operator": operator})


BUILTIN = {"reference": Reference, "clean-start": lambda: Reference(trust_clean_context=True),
           "tool-guard": ToolGuard, "allow-all": AllowAll, "deny-all": DenyAll}
