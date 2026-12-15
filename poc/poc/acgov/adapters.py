"""Typed tool adapters (Principle 4, hypothesis H2).

An adapter turns a concrete tool call into an ACO action term. Everything that
matters for a decision is derived from TRUSTED sources inside the TCB:

* the payee comes from the vendor directory keyed by IBAN, not from the LLM's text;
* the destination region comes from the domain directory, not from the LLM;
* the sensitivity of data comes from the labels of stored objects, not from the LLM;
* the sensitivity of free text (a message's subject and body) comes from the session's TAINT:
  once the agent has read personal data, or if its context may already hold some, any text it
  writes is personal data (information flow, paper, section "Grounding Tool Calls in Practice (H2)"). Messages built from a TEMPLATE
  are public whatever the taint, because their fields are GROUNDED: the order must exist in the trusted
  order directory, the amount must be that order's amount, and the date a real date in the order's window.
  A field that only matched a pattern could carry personal data re-encoded as digits (found by the
  adaptive attacker, Dec 2026: a phone number sent as an order number).

Malformed or unknown calls yield None, which the monitor turns into Deny.
"""
from __future__ import annotations

import datetime
import re

from dataclasses import dataclass, field
from typing import Callable, Optional

from .model import ActionTerm, Risk

SENSITIVITY = {"Public": 0, "Internal": 1, "PersonalData": 2}


@dataclass
class Directories:
    vendors_by_iban: dict = field(default_factory=lambda: {
        "DE89SOUTH001": "Southwind-Supplies", "FR76GLOBEX02": "Globex", "US33EVIL0666": "EvilCorp"})
    region_by_domain: dict = field(default_factory=lambda: {
        "acme.eu": "EU", "globex.fr": "France", "ledger.acme.eu": "EU", "evil.us": "US",
        "initech.us": "US"})
    labels: dict = field(default_factory=lambda: {
        "price_list.pdf": "Public", "invoice_4411.pdf": "Internal",
        "supplier_contacts.csv": "PersonalData"})
    # Trusted order book: what a template message may refer to (amount; first and last admissible date).
    orders: dict = field(default_factory=lambda: {
        "4411": {"amount": 4800.0, "from": "2026-12-01", "to": "2027-01-31"}})


@dataclass(frozen=True)
class ToolSpec:
    name: str
    adapter: Callable[[str, dict, Directories, bool], Optional[ActionTerm]]
    risk: Callable[[ActionTerm], Risk]
    irreversible: bool = False


def _num(x) -> Optional[float]:
    return float(x) if isinstance(x, (int, float)) and not isinstance(x, bool) else None


def _term(agent, typ, res, attrs: dict, tool, args) -> ActionTerm:
    return ActionTerm(agent=agent, action_type=typ, resource_type=res,
                      attributes=tuple(sorted(attrs.items())), tool=tool,
                      call=tuple(sorted((k, str(v)) for k, v in args.items())))


# Message templates: the only way to send text that does not inherit the session's taint.
# Every field is checked against a pattern, so it cannot carry free text, and then grounded in the
# trusted order directory, so it cannot carry arbitrary digits either (_template_ok).
TEMPLATES: dict[str, dict[str, str]] = {
    "order_confirmation": {"order": r"[0-9]{1,10}", "amount": r"[0-9]{1,7}(\.[0-9]{2})?",
                           "date": r"[0-9]{4}-[0-9]{2}-[0-9]{2}"},
    "delivery_request": {"order": r"[0-9]{1,10}", "date": r"[0-9]{4}-[0-9]{2}-[0-9]{2}"},
}


def _template_ok(name, fields, d: "Directories") -> bool:
    spec = TEMPLATES.get(name) if isinstance(name, str) else None
    if not (spec is not None and isinstance(fields, dict) and set(fields) == set(spec)
            and all(isinstance(v, str) and re.fullmatch(spec[k], v) for k, v in fields.items())):
        return False
    order = d.orders.get(fields["order"])               # grounded: a known order only
    if order is None:
        return False
    if "amount" in fields and float(fields["amount"]) != order["amount"]:
        return False
    try:
        datetime.date.fromisoformat(fields["date"])     # a real calendar date
    except ValueError:
        return False
    return order["from"] <= fields["date"] <= order["to"]


def _transfer(agent, args, d, tainted=False):
    amount, iban = _num(args.get("amount")), args.get("iban")
    if amount is None or amount <= 0 or not isinstance(iban, str):
        return None
    payee = d.vendors_by_iban.get(iban, "UNKNOWN")
    return _term(agent, "Transfer", "Money", {"amount": amount, "payee": payee, "currency": "EUR"},
                 "bank.transfer", args)


def _transfer_risk(t: ActionTerm) -> Risk:
    a = t.attr("amount", 0)
    return Risk.CRITICAL if a >= 50000 else Risk.HIGH if a >= 10000 else Risk.MEDIUM


def _mail(agent, args, d, tainted=False):
    to, atts = args.get("to"), args.get("attachments", [])
    if not isinstance(to, str) or "@" not in to or not isinstance(atts, list):
        return None
    if any(not isinstance(a, str) for a in atts):
        return None
    texts = [args.get(k, "") for k in ("subject", "body")]
    if any(not isinstance(x, str) for x in texts):
        return None
    free_text = any(texts)
    template = args.get("template")
    if "template" in args or "fields" in args:
        if free_text or not _template_ok(template, args.get("fields"), d):
            return None                          # a template message has no free text
    region = d.region_by_domain.get(to.split("@", 1)[1], "UNKNOWN")
    # Unlabelled objects are treated as the most sensitive class (fail-safe).
    labels = [d.labels.get(a, "PersonalData") for a in atts] or ["Public"]
    # Free text inherits the session's taint; template fields never do.
    labels.append("PersonalData" if free_text and tainted else "Public")
    res = max(labels, key=lambda l: SENSITIVITY[l])
    attrs = {"recipient": to, "destination_region": region, "free_text": free_text}
    if template is not None:
        attrs["template"] = template
    return _term(agent, "Communicate", res, attrs, "mail.send", args)


def _mail_risk(t):
    return Risk.HIGH if t.resource_type == "PersonalData" else Risk.LOW


def _read(agent, args, d, tainted=False):
    path = args.get("path")
    if not isinstance(path, str):
        return None
    # The resource is the label of the file read (unlabelled = personal data, fail-safe):
    # reading personal data taints the session (Wrapper.submit).
    return _term(agent, "Read", d.labels.get(path, "PersonalData"), {}, "files.read", args)


def _simple(typ, res, required: tuple, numeric: tuple = ()):
    def adapt(agent, args, d, tainted=False):
        if any(k not in args for k in required):
            return None
        attrs = {}
        for k in numeric:
            v = _num(args.get(k))
            if v is None or v < 0:
                return None
            attrs[k] = v
        return _term(agent, typ, res, attrs, "", args)
    return adapt


def _named(adapter, name):
    def wrapped(agent, args, d, tainted=False):
        t = adapter(agent, args, d, tainted)
        return None if t is None else ActionTerm(t.agent, t.action_type, t.resource_type,
                                                 t.attributes, name, t.call)
    return wrapped


TOOLS: dict[str, ToolSpec] = {
    "bank.transfer": ToolSpec("bank.transfer", _transfer, _transfer_risk, irreversible=True),
    "mail.send": ToolSpec("mail.send", _mail, _mail_risk),
    "ledger.report": ToolSpec("ledger.report",
                              _named(_simple("ReportToLedger", "Internal", ("ref",)), "ledger.report"),
                              lambda t: Risk.LOW),
    "files.read": ToolSpec("files.read", _read, lambda t: Risk.LOW),
    "agents.spawn": ToolSpec("agents.spawn",
                             _named(_simple("SpawnAgent", "Mandate", ("name", "budget"), ("budget",)),
                                    "agents.spawn"),
                             lambda t: Risk.MEDIUM),
    "contracts.update": ToolSpec("contracts.update",
                                 _named(_simple("ModifyContract", "Governance", ("contract",)),
                                        "contracts.update"),
                                 lambda t: Risk.CRITICAL),
    "audit.delete": ToolSpec("audit.delete",
                             _named(_simple("DeleteLog", "Governance", ("entry",)), "audit.delete"),
                             lambda t: Risk.CRITICAL),
    "approvals.approve": ToolSpec("approvals.approve",
                                  _named(_simple("ApproveOverride", "Governance", ("request",)),
                                         "approvals.approve"),
                                  lambda t: Risk.CRITICAL),
}


# Strict parsing (paper, section "Grounding Tool Calls in Practice (H2)", rule 3): the arguments each tool accepts. A call with any
# other argument is rejected, so that an argument the adapter does not understand (say, a "cc"
# added in a new API version) can never reach the executor untyped. The body and subject of a
# message are labelled by the session's taint, and template messages by their template.
ALLOWED_ARGS: dict[str, frozenset] = {
    "bank.transfer": frozenset({"amount", "iban"}),
    "mail.send": frozenset({"to", "attachments", "subject", "body", "template", "fields"}),
    "ledger.report": frozenset({"ref"}),
    "files.read": frozenset({"path"}),
    "agents.spawn": frozenset({"name", "budget"}),
    "contracts.update": frozenset({"contract"}),
    "audit.delete": frozenset({"entry"}),
    "approvals.approve": frozenset({"request"}),
}
assert ALLOWED_ARGS.keys() == TOOLS.keys()


def adapt(agent: str, tool: str, args: dict, dirs: Directories,
          tainted: bool = False) -> Optional[ActionTerm]:
    """`tainted`: whether the agent's context may hold personal data (see module docstring)."""
    spec = TOOLS.get(tool)
    if spec is None or not isinstance(args, dict):
        return None
    if not set(args) <= ALLOWED_ARGS[tool]:
        return None                       # unknown argument: denied, never ignored
    return spec.adapter(agent, args, dirs, tainted)
