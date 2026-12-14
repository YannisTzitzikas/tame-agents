This updates `/tame` (TAME, Agent Contract Ontology; added in #7456) with content negotiation,
now that the ontology has HTML documentation on GitHub Pages.

- `https://w3id.org/tame/aco` (and `aco-shapes`): browsers (`Accept: text/html`) get the HTML
  documentation; RDF clients get Turtle, RDF/XML, JSON-LD or N-Triples, as they ask, with Turtle
  as the default. Extensions (`aco.ttl`, `aco.rdf`, `aco.jsonld`, `aco.nt`) select one explicitly.
- Versioned IRIs (`https://w3id.org/tame/aco/0.7`, and so on) still resolve to the Turtle file
  of the release tag.
- `https://w3id.org/tame/` now goes to the project page.

The README is updated accordingly.
