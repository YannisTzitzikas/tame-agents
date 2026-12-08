"""Ontology access: the action/resource thesaurus (CRM E55 Types linked by P127).

Subsumption is precomputed once at load time, so the run-time monitor only does
set lookups (Section 4.1: heavy reasoning at design time, compiled at run time).
"""
from __future__ import annotations

from pathlib import Path

from rdflib import Graph, Namespace

ACO = Namespace("https://w3id.org/tame/aco#")
CRM = Namespace("http://www.cidoc-crm.org/cidoc-crm/")
CRMDIG = Namespace("http://www.cidoc-crm.org/extensions/crmdig/")
CRMINF = Namespace("http://www.cidoc-crm.org/extensions/crminf/")
ACME = Namespace("https://example.org/acme#")

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "ontology" / "aco.ttl"
# Trusted reference data of the running example: places (crm:P89_falls_within) and data labels.
DIRECTORY_PATH = DEFAULT_PATH.parent / "directory.ttl"


def local(uri) -> str:
    s = str(uri)
    return s.split("#")[-1] if "#" in s else s.rsplit("/", 1)[-1]


class Ontology:
    def __init__(self, path: Path = DEFAULT_PATH, directory: Path = DIRECTORY_PATH):
        self.graph = Graph()
        self.graph.parse(path, format="turtle")
        broader: dict[str, set[str]] = {}
        for s, _, o in self.graph.triples((None, CRM.P127_has_broader_term, None)):
            broader.setdefault(local(s), set()).add(local(o))
        self._ancestors: dict[str, frozenset] = {}
        terms = set(broader) | {t for v in broader.values() for t in v}
        for t in terms:
            self._ancestors[t] = frozenset(self._closure(t, broader))
        # Places: crm:P89_falls_within, closed transitively at load time (for aco:permittedRegion).
        self.directory = Graph()
        self.directory.parse(directory, format="turtle")
        falls_within: dict[str, set[str]] = {}
        for s, _, o in self.directory.triples((None, CRM.P89_falls_within, None)):
            falls_within.setdefault(local(s), set()).add(local(o))
        self._regions = {p: frozenset(self._closure(p, falls_within)) for p in falls_within}

    @staticmethod
    def _closure(term: str, broader: dict) -> set:
        seen, stack = {term}, [term]
        while stack:
            for b in broader.get(stack.pop(), ()):
                if b not in seen:
                    seen.add(b)
                    stack.append(b)
        return seen

    def is_a(self, term: str, ancestor: str) -> bool:
        """True if `term` equals `ancestor` or has it as a (transitive) broader term."""
        return ancestor in self._ancestors.get(term, frozenset({term}))

    def within(self, place: str, region: str) -> bool:
        """True if `place` is `region` or falls within it (crm:P89, transitively).
        An unknown place (e.g. UNKNOWN) falls within nothing but itself."""
        return region in self._regions.get(place, frozenset({place}))

    def data_labels(self) -> dict:
        """Data item -> data class, from aco:hasDataClass in the directory (one label per item here)."""
        return {local(s): local(o) for s, _, o in self.directory.triples((None, ACO.hasDataClass, None))}

    def known(self, term: str) -> bool:
        return term in self._ancestors
