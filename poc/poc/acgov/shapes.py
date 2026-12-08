"""SHACL validation of contracts against ontology/aco-shapes.ttl (structure layer, Section 4.1).

A contract is validated together with the ontology, so that vocabulary terms
(action types, resource types, remedies, ...) are checked with sh:class: a norm
that concerns an action type the ontology does not define is rejected.

This is a design-time check, run before a contract is signed; the run-time
monitor does not depend on it.
"""
from __future__ import annotations

from pathlib import Path

from rdflib import Graph, URIRef

from acgov.ontology import DEFAULT_PATH, DIRECTORY_PATH

SHAPES_PATH = DEFAULT_PATH.parent / "aco-shapes.ttl"
_SH_MESSAGE = URIRef("http://www.w3.org/ns/shacl#resultMessage")


def validate_contract(turtle: str, ontology_path: Path = DEFAULT_PATH,
                      directory_path: Path = DIRECTORY_PATH) -> tuple[bool, list[str]]:
    """Return (conforms, messages) for a contract given as Turtle text.

    The contract is validated together with the ontology (vocabulary terms) and the
    trusted directory (principals and places)."""
    from pyshacl import validate  # imported lazily: only design-time checks need it

    data = Graph()
    data.parse(ontology_path, format="turtle")
    data.parse(directory_path, format="turtle")
    data.parse(data=turtle, format="turtle")
    shapes = Graph().parse(SHAPES_PATH, format="turtle")
    conforms, report, _ = validate(data, shacl_graph=shapes, inference="none", advanced=True)
    messages = sorted({str(m) for m in report.objects(None, _SH_MESSAGE)})
    return bool(conforms), messages
