"""Ontology access: the action/resource thesaurus (CRM E55 Types linked by P127).

Subsumption is precomputed once at load time, so the run-time monitor only does
set lookups (Section 4.1: heavy reasoning at design time, compiled at run time).
"""
from __future__ import annotations

from pathlib import Path

from rdflib import Graph, Namespace

ACO = Namespace("https://example.org/aco#")
CRM = Namespace("http://www.cidoc-crm.org/cidoc-crm/")
CRMDIG = Namespace("http://www.cidoc-crm.org/extensions/crmdig/")
CRMINF = Namespace("http://www.cidoc-crm.org/extensions/crminf/")
ACME = Namespace("https://example.org/acme#")

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "ontology" / "aco.ttl"


def local(uri) -> str:
    s = str(uri)
    return s.split("#")[-1] if "#" in s else s.rsplit("/", 1)[-1]


class Ontology:
    def __init__(self, path: Path = DEFAULT_PATH):
        self.graph = Graph()
        self.graph.parse(path, format="turtle")
        broader: dict[str, set[str]] = {}
        for s, _, o in self.graph.triples((None, CRM.P127_has_broader_term, None)):
            broader.setdefault(local(s), set()).add(local(o))
        self._ancestors: dict[str, frozenset] = {}
        terms = set(broader) | {t for v in broader.values() for t in v}
        for t in terms:
            self._ancestors[t] = frozenset(self._closure(t, broader))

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

    def known(self, term: str) -> bool:
        return term in self._ancestors
