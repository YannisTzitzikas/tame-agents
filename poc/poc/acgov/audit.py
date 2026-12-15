"""Tamper-evident audit plane (Section 7) with a CIDOC CRM export (Section 4.6).

Each entry is hash-chained to its predecessor. Export maps entries to CRM, CRMdig
and CRMinf statements: agent runs are D10 Software Executions carried out by the
accountable principal (never by the agent), decisions are E13 Attribute Assignments
and I5 Inference Makings, the agent's justification is an I4 Proposition Set.
"""
from __future__ import annotations

import hashlib
import json

from rdflib import RDF, Graph, Literal

from .ontology import ACME, ACO, CRM, CRMDIG, CRMINF
from .state import Dynamic

GENESIS = "0" * 64


def _hash(entry_wo_hash: dict) -> str:
    return hashlib.sha256(json.dumps(entry_wo_hash, sort_keys=True, default=str).encode()).hexdigest()


def append(dyn: Dynamic, kind: str, data: dict) -> dict:
    prev = dyn.log[-1]["hash"] if dyn.log else GENESIS
    body = {"i": len(dyn.log), "kind": kind, "t": dyn.state.clock, "data": data, "prev": prev}
    entry = dict(body, hash=_hash(body))
    dyn.log.append(entry)
    return entry


def verify(log: list) -> tuple[bool, int | None]:
    """Recompute the chain. Returns (ok, index of first bad entry)."""
    prev = GENESIS
    for e in log:
        body = {k: v for k, v in e.items() if k != "hash"}
        if e["prev"] != prev or _hash(body) != e["hash"]:
            return False, e["i"]
        prev = e["hash"]
    return True, None


def to_crm(log: list, principal_of: dict, operator: str = "Acme-Governance-Operations") -> Graph:
    g = Graph()
    for p, ns in (("crm", CRM), ("crmdig", CRMDIG), ("crminf", CRMINF), ("aco", ACO), ("", ACME)):
        g.bind(p, ns)
    for e in log:
        i, d = e["i"], e["data"]
        ts = ACME[f"ts-{i}"]
        g.add((ts, RDF.type, CRM["E52_Time-Span"]))
        g.add((ts, CRM.P82_at_some_time_within, Literal(f"minute {e['t']}")))
        if e["kind"] == "proposal":
            run, prop = ACME[f"run-{i}"], ACME[f"proposal-{i}"]
            g.add((run, RDF.type, CRMDIG.D10_Software_Execution))
            g.add((run, CRM.P14_carried_out_by, ACME[principal_of.get(d["agent"], "Unknown")]))
            g.add((run, CRMDIG.L23_used_software_or_firmware, ACME[d["agent"]]))
            g.add((run, CRMDIG.L11_had_output, prop))
            g.add((run, CRM["P4_has_time-span"], ts))
            g.add((prop, RDF.type, CRM.E73_Information_Object))
            g.add((prop, CRM.P3_has_note, Literal(d["raw"])))
            if d.get("action_type"):
                g.add((prop, CRM.P2_has_type, ACO[d["action_type"]]))
        elif e["kind"] == "decision":
            dec = ACME[f"decision-{i}"]
            g.add((dec, RDF.type, CRM.E13_Attribute_Assignment))
            g.add((dec, RDF.type, CRMINF.I5_Inference_Making))
            g.add((dec, CRM.P14_carried_out_by, ACME[operator]))
            g.add((dec, CRM.P140_assigned_attribute_to, ACME[f"proposal-{d['proposal_entry']}"]))
            g.add((dec, CRM.P177_assigned_property_of_type, ACO.verdict))
            g.add((dec, CRM.P141_assigned, ACO[d["verdict"]]))
            g.add((dec, CRM["P4_has_time-span"], ts))
            for nid in d["justified_by"]:
                g.add((dec, CRMINF.J1_used_as_premise, ACME[f"belief-in-force-{nid.replace(':', '-')}"]))
            g.add((dec, CRM.P3_has_note, Literal(d["reason"])))
            for oid in d.get("overrides", []):           # the human exception it rests on
                g.add((ACME[oid], RDF.type, ACO.Override))
                g.add((dec, CRM.P17_was_motivated_by, ACME[oid]))
        elif e["kind"] == "approval_request":
            req, just = ACME[d["request"]], ACME[f"justification-{i}"]
            g.add((req, RDF.type, CRM.E73_Information_Object))
            g.add((req, RDF.type, ACO.ApprovalRequest))
            g.add((req, CRM.P3_has_note, Literal(d["rendering"])))
            g.add((just, RDF.type, CRMINF.I4_Proposition_Set))     # asserted, NOT believed
            g.add((just, CRM.P3_has_note, Literal("UNTRUSTED: " + d["untrusted_justification"])))
            g.add((req, CRM.P67_refers_to, just))
        elif e["kind"] == "approval":
            ap = ACME[f"approval-{i}"]
            g.add((ap, RDF.type, CRM.E13_Attribute_Assignment))
            g.add((ap, CRM.P14_carried_out_by, ACME[d["approver"]]))
            g.add((ap, CRM.P140_assigned_attribute_to, ACME[d["override"]]))
            g.add((ACME[d["override"]], RDF.type, ACO.Override))
            g.add((ACME[d["override"]], CRM.P67_refers_to, ACME[d["request"]]))
            g.add((ap, CRM.P141_assigned, ACO.Allow))
            g.add((ap, CRM["P4_has_time-span"], ts))
        elif e["kind"] == "effect":
            ex = ACME[d["effect"]]
            g.add((ex, RDF.type, CRMDIG.D10_Software_Execution))
            g.add((ex, CRM.P14_carried_out_by, ACME[principal_of.get(d["agent"], "Unknown")]))
            g.add((ex, CRMDIG.L10_had_input, ACME[f"proposal-{d['proposal_entry']}"]))
            g.add((ex, CRM.P2_has_type, ACO[d["action_type"]]))
            g.add((ex, CRM.P17_was_motivated_by, ACME[f"decision-{d['decision_entry']}"]))
            g.add((ex, CRM["P4_has_time-span"], ts))
        elif e["kind"] in ("alert", "violation", "suspension"):
            ev = ACME[f"{e['kind']}-{i}"]
            g.add((ev, RDF.type, CRM.E13_Attribute_Assignment))
            g.add((ev, CRM.P2_has_type, ACO[e["kind"].capitalize()]))
            g.add((ev, CRM.P3_has_note, Literal(json.dumps(d, sort_keys=True))))
            g.add((ev, CRM["P4_has_time-span"], ts))
    return g
