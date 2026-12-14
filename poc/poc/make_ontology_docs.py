"""Generate the HTML documentation and the RDF serializations of the Agent Contract Ontology.

Writes, at the repository root (served by GitHub Pages from the docs/ folder):
  docs/index.html                  landing page (links to the ontology and the project)
  docs/aco/index.html              human-readable documentation of ACO (every term has an anchor
                                   equal to its local name, so https://w3id.org/tame/aco#Permission
                                   opens at the right place in a browser)
  docs/aco/aco.ttl, aco.rdf, aco.jsonld, aco.nt   the ontology in four serializations
  docs/aco-shapes/index.html, aco-shapes.ttl      the SHACL shapes

Run from poc/poc:   ..\\.venv\\Scripts\\python.exe make_ontology_docs.py
"""
from __future__ import annotations

import html
import shutil
from collections import defaultdict
from pathlib import Path

import rdflib
from rdflib.namespace import DCTERMS, FOAF, OWL, RDF, RDFS, SKOS

HERE = Path(__file__).resolve().parent
ONTO = HERE / "ontology" / "aco.ttl"
SHAPES = HERE / "ontology" / "aco-shapes.ttl"
DOCS = HERE.parent.parent / "docs"
A = rdflib.Namespace("https://w3id.org/tame/aco#")
CRM = "http://www.cidoc-crm.org/cidoc-crm/"
VANN = rdflib.Namespace("http://purl.org/vocab/vann/")
BIBO = rdflib.Namespace("http://purl.org/ontology/bibo/")
ONT = rdflib.URIRef("https://w3id.org/tame/aco")
PAPER = "https://arxiv.org/abs/2612.18321"
TUTORIAL = "http://www.ics.forth.gr/~tzitzik/demos/tame/TAMEtutorial.pdf"
REPO = "https://github.com/YannisTzitzikas/tame-agents"
MODULES = ["Actors", "Actions and resources", "Norms", "Governance", "Accountability", "Risk", "Legal provenance"]

PREFIXES = {
    str(A): "aco:", CRM: "crm:", "http://www.cidoc-crm.org/extensions/crmdig/": "crmdig:",
    "http://www.cidoc-crm.org/extensions/crminf/": "crminf:", str(OWL): "owl:", str(RDFS): "rdfs:",
    "http://www.w3.org/2001/XMLSchema#": "xsd:", "http://www.w3.org/ns/odrl/2/": "odrl:", str(SKOS): "skos:",
}

CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;color:#1c212d;line-height:1.5}
header{background:#1f4e8c;color:#fff;padding:28px 40px}
header h1{margin:0 0 4px;font-size:28px} header p{margin:0;opacity:.9}
main{max-width:1050px;margin:0 auto;padding:24px 40px 60px}
a{color:#1f4e8c} code{font-family:Consolas,Menlo,monospace;font-size:.92em;background:#f1f3f7;padding:1px 4px;border-radius:3px}
table.meta{border-collapse:collapse;margin:12px 0 20px} table.meta td{border:1px solid #ccd3df;padding:5px 10px;vertical-align:top}
table.meta td:first-child{font-weight:600;background:#f4f6fa;white-space:nowrap}
nav.toc{background:#f4f6fa;border:1px solid #dde3ec;border-radius:6px;padding:12px 18px;margin:18px 0}
nav.toc a{margin-right:14px;white-space:nowrap}
.term{border:1px solid #dde3ec;border-radius:6px;padding:12px 16px;margin:12px 0}
.term h3{margin:0 0 4px;font-size:18px} .term .iri{font-size:13px;color:#5b6475;margin-bottom:6px}
.term dl{display:grid;grid-template-columns:150px 1fr;gap:3px 12px;margin:8px 0 0;font-size:14px}
.term dt{font-weight:600;color:#3a4252} .term dd{margin:0}
.badge{display:inline-block;font-size:12px;background:#e2ecf8;color:#1f4e8c;border-radius:10px;padding:1px 8px;margin-left:6px;vertical-align:middle}
h2{border-bottom:2px solid #1f4e8c;padding-bottom:4px;margin-top:36px}
.index a{display:inline-block;margin:2px 10px 2px 0}
footer{color:#5b6475;font-size:13px;margin-top:40px;border-top:1px solid #dde3ec;padding-top:12px}
"""


def short(u) -> str:
    s = str(u)
    for ns, p in PREFIXES.items():
        if s.startswith(ns):
            return p + s[len(ns):]
    return s


def link(u) -> str:
    s = str(u)
    if s.startswith(str(A)):
        loc = s[len(str(A)):]
        return f'<a href="#{loc}"><code>{html.escape(short(u))}</code></a>'
    return f'<a href="{html.escape(s)}"><code>{html.escape(short(u))}</code></a>'


def lit(g, s, p) -> str:
    v = g.value(s, p)
    return "" if v is None else str(v)


def local(u) -> str:
    return str(u)[len(str(A)):]


def term_block(g, s, kind) -> str:
    label = lit(g, s, RDFS.label) or local(s)
    rows = []

    def row(name, values):
        values = [v for v in values if v]
        if values:
            rows.append(f"<dt>{name}</dt><dd>{', '.join(values)}</dd>")

    row("Definition", [html.escape(lit(g, s, RDFS.comment))])
    if kind == "class":
        row("Subclass of", [link(o) for o in sorted(g.objects(s, RDFS.subClassOf), key=short)])
        row("Superclass of", [link(o) for o in sorted(g.subjects(RDFS.subClassOf, s), key=short)])
    if kind in ("object", "datatype"):
        row("Domain", [link(o) for o in g.objects(s, RDFS.domain)])
        row("Range", [link(o) for o in g.objects(s, RDFS.range)])
        row("Subproperty of", [link(o) for o in g.objects(s, RDFS.subPropertyOf)])
        chars = [short(t) for t in g.objects(s, RDF.type) if t in (OWL.FunctionalProperty, OWL.TransitiveProperty)]
        row("Characteristics", [html.escape(c) for c in chars])
    if kind == "term":
        row("Type", [link(o) for o in sorted(g.objects(s, RDF.type), key=short) if str(o).startswith((str(A), CRM))])
        row("Broader term", [link(o) for o in g.objects(s, rdflib.URIRef(CRM + "P127_has_broader_term"))])
        row("Narrower terms", [link(o) for o in sorted(g.subjects(rdflib.URIRef(CRM + "P127_has_broader_term"), s), key=short)])
    row("CRM path", [html.escape(lit(g, s, A.crmPath))])
    row("Hohfeld position", [html.escape(lit(g, s, A.hohfeldPosition))])
    for p, name in ((SKOS.exactMatch, "ODRL exact match"), (SKOS.closeMatch, "ODRL close match"),
                    (SKOS.relatedMatch, "ODRL related match"), (SKOS.broadMatch, "broad match"), (SKOS.narrowMatch, "narrow match")):
        row(name, [link(o) for o in g.objects(s, p)])
    mod = lit(g, s, A.module)
    badge = f'<span class="badge">{html.escape(mod)}</span>' if mod else ""
    return (f'<div class="term" id="{local(s)}"><h3>{html.escape(label)}{badge}</h3>'
            f'<div class="iri">{html.escape(str(s))}</div><dl>{"".join(rows)}</dl></div>')


def page(title, subtitle, body) -> str:
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{html.escape(title)}</title><style>{CSS}</style></head><body>'
            f'<header><h1>{html.escape(title)}</h1><p>{subtitle}</p></header><main>{body}'
            f'<footer>Generated from the Turtle source by <code>poc/poc/make_ontology_docs.py</code> in <a href="{REPO}">{REPO}</a>. '
            f'Licensed under <a href="https://creativecommons.org/licenses/by/4.0/">CC BY 4.0</a>.</footer></main></body></html>')


def aco_page(g) -> str:
    def names(p):
        out = []
        for c in g.objects(ONT, p):
            n = html.escape(str(g.value(c, FOAF.name) or c))
            out.append(f'{n} (<a href="{c}">ORCID</a>)' if str(c).startswith("https://orcid.org/") else n)
        return ", ".join(out)

    version = lit(g, ONT, OWL.versionInfo)
    vi, pv = g.value(ONT, OWL.versionIRI), g.value(ONT, OWL.priorVersion)
    lic = g.value(ONT, DCTERMS.license)
    meta = [
        ("IRI", f'<code>{ONT}</code>'),
        ("Namespace", f'<code>{lit(g, ONT, VANN.preferredNamespaceUri)}</code> (prefix <code>{lit(g, ONT, VANN.preferredNamespacePrefix)}:</code>)'),
        ("This version", f'<a href="{vi}">{vi}</a> (version {html.escape(version)})'),
        ("Prior version", f'<a href="{pv}">{pv}</a>' if pv else ""),
        ("Creators", names(DCTERMS.creator)),
        ("Publisher", names(DCTERMS.publisher)),
        ("Issued / modified", f'{lit(g, ONT, DCTERMS.issued)} / {lit(g, ONT, DCTERMS.modified)}'),
        ("Licence", f'<a href="{lic}">CC BY 4.0</a>' if lic else ""),
        ("DOI", f'<a href="https://doi.org/{lit(g, ONT, BIBO.doi)}">{lit(g, ONT, BIBO.doi)}</a> (Zenodo archive of the code, ontology and benchmark)' if g.value(ONT, BIBO.doi) else ""),
        ("Serializations", ' '.join(f'<a href="aco.{e}">{n}</a>' for e, n in (("ttl", "Turtle"), ("rdf", "RDF/XML"), ("jsonld", "JSON-LD"), ("nt", "N-Triples")))),
        ("SHACL shapes", '<a href="https://w3id.org/tame/aco-shapes"><code>https://w3id.org/tame/aco-shapes</code></a> (<a href="../aco-shapes/">documentation</a>)'),
        ("Cite as", html.escape(lit(g, ONT, DCTERMS.bibliographicCitation))),
        ("Paper, tutorial, code", f'<a href="{PAPER}">arXiv:2612.18321</a> · <a href="{TUTORIAL}">tutorial slides</a> · <a href="{REPO}">GitHub</a>'),
    ]
    body = ['<table class="meta">' + "".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in meta if v) + "</table>"]
    body.append(f"<h2 id='abstract'>Abstract</h2><p>{html.escape(lit(g, ONT, DCTERMS.description))}</p>")
    body.append(
        "<p>ACO has two layers. Its <b>descriptive layer</b> (actors, events, provenance and arguments) specializes "
        "CIDOC CRM 7.1.3 (ISO 21127:2023), CRMdig and CRMinf, and never contradicts them; an AI agent is modelled as software "
        "(CRMdig D14), never as a CRM actor. Its <b>normative layer</b> (permissions, prohibitions, obligations, overrides) is ACO's own, "
        "grounded in Hohfeld's legal positions and mapped to W3C ODRL 2.2 with SKOS mapping properties. Open vocabularies "
        "(action types, resource types, data classes, roles, remedies, verdicts) are CRM E55 Types organized by "
        "<code>crm:P127_has_broader_term</code>, so new domains add terms, not schema.</p>")

    classes = sorted((s for s in g.subjects(RDF.type, OWL.Class) if str(s).startswith(str(A))), key=local)
    objp = sorted((s for s in g.subjects(RDF.type, OWL.ObjectProperty) if str(s).startswith(str(A))), key=local)
    datp = sorted((s for s in g.subjects(RDF.type, OWL.DatatypeProperty) if str(s).startswith(str(A))), key=local)
    annp = sorted((s for s in g.subjects(RDF.type, OWL.AnnotationProperty) if str(s).startswith(str(A))), key=local)
    props = set(objp) | set(datp) | set(annp) | set(classes)
    terms = sorted({s for s in g.subjects(RDF.type, None) if str(s).startswith(str(A)) and s not in props and s != ONT}, key=local)

    toc = [("abstract", "Abstract"), ("classes", f"Classes ({len(classes)})"), ("objectprops", f"Object properties ({len(objp)})"),
           ("dataprops", f"Datatype properties ({len(datp)})"), ("annotprops", f"Annotation properties ({len(annp)})"),
           ("terms", f"Vocabulary terms ({len(terms)})")]
    body.insert(1, '<nav class="toc">' + "".join(f'<a href="#{i}">{t}</a>' for i, t in toc) + "</nav>")

    by_mod = defaultdict(list)
    for c in classes:
        by_mod[lit(g, c, A.module) or "Other"].append(c)
    body.append(f"<h2 id='classes'>Classes</h2>")
    body.append('<p class="index">' + " ".join(link(c) for c in classes) + "</p>")
    for m in MODULES + sorted(set(by_mod) - set(MODULES)):
        if by_mod.get(m):
            body.append(f"<h3>Module: {html.escape(m)}</h3>" + "".join(term_block(g, c, "class") for c in by_mod[m]))
    for anchor, title, items, kind in (("objectprops", "Object properties", objp, "object"),
                                       ("dataprops", "Datatype properties", datp, "datatype"),
                                       ("annotprops", "Annotation properties", annp, "annotation")):
        body.append(f"<h2 id='{anchor}'>{title}</h2>")
        body.append('<p class="index">' + " ".join(link(c) for c in items) + "</p>")
        body.append("".join(term_block(g, c, kind) for c in items))
    body.append("<h2 id='terms'>Vocabulary terms</h2><p>Instances of the open vocabularies (CRM E55 Types), grouped by vocabulary.</p>")
    groups = defaultdict(list)
    for t in terms:
        ts = [o for o in g.objects(t, RDF.type) if str(o).startswith(str(A))]
        groups[local(ts[0]) if ts else "Other"].append(t)
    for k in sorted(groups):
        body.append(f"<h3>{html.escape(k)}</h3>" + "".join(term_block(g, t, "term") for t in groups[k]))
    title = lit(g, ONT, DCTERMS.title) or "Agent Contract Ontology"
    return page(title, f"Version {html.escape(version)} · <code style='background:none;color:#fff'>{ONT}</code>", "".join(body))


def shapes_page(sg) -> str:
    SH = rdflib.Namespace("http://www.w3.org/ns/shacl#")
    S = rdflib.URIRef("https://w3id.org/tame/aco-shapes")
    blocks = []
    for shp in sorted(sg.subjects(RDF.type, SH.NodeShape), key=str):
        targets = ", ".join(link(t) for t in sg.objects(shp, SH.targetClass))
        msgs = sorted({str(m) for pr in sg.objects(shp, SH.property) for m in sg.objects(pr, SH.message)} |
                      {str(m) for m in sg.objects(shp, SH.message)})
        name = str(shp).split("#")[-1]
        blocks.append(f'<div class="term" id="{name}"><h3>{html.escape(name)}</h3><div class="iri">{html.escape(str(shp))}</div>'
                      f'<dl><dt>Targets</dt><dd>{targets or "(see the SPARQL target)"}</dd><dt>Checks</dt><dd><ul>'
                      + "".join(f"<li>{html.escape(m)}</li>" for m in msgs) + "</ul></dd></dl></div>")
    meta = (f'<table class="meta"><tr><td>IRI</td><td><code>{S}</code></td></tr>'
            f'<tr><td>Version</td><td>{html.escape(lit(sg, S, OWL.versionInfo))}</td></tr>'
            f'<tr><td>For</td><td><a href="../aco/">Agent Contract Ontology (ACO)</a></td></tr>'
            f'<tr><td>Download</td><td><a href="aco-shapes.ttl">Turtle</a></td></tr>'
            f'<tr><td>Licence</td><td><a href="https://creativecommons.org/licenses/by/4.0/">CC BY 4.0</a></td></tr></table>'
            f"<p>{html.escape(lit(sg, S, DCTERMS.description))} Validate a contract graph merged with the ontology and with the reference data "
            f"(principals, places), so that vocabulary terms can be checked with <code>sh:class</code>.</p>")
    return page(lit(sg, S, DCTERMS.title) or "ACO shapes", "SHACL shapes", meta + "<h2>Node shapes</h2>" + "".join(blocks))


def landing() -> str:
    body = (f"<p>Permanent identifiers and documentation of the TAME project: contract-based, ontology-grounded and verifiable governance of LLM agents.</p>"
            f'<ul><li><a href="aco/">Agent Contract Ontology (ACO)</a>: <code>https://w3id.org/tame/aco</code></li>'
            f'<li><a href="aco-shapes/">SHACL shapes for ACO contracts</a>: <code>https://w3id.org/tame/aco-shapes</code></li>'
            f'<li>Paper: <a href="{PAPER}">arXiv:2612.18321</a></li><li>Tutorial: <a href="{TUTORIAL}">slides (PDF)</a></li>'
            f'<li>Code, benchmark and demo app: <a href="{REPO}">{REPO}</a></li></ul>')
    return page("TAME", "Tamper-resistant, Auditable, Model-independent Enforcement of agent contracts", body)


def main():
    g = rdflib.Graph().parse(ONTO)
    sg = rdflib.Graph().parse(SHAPES)
    (DOCS / "aco").mkdir(parents=True, exist_ok=True)
    (DOCS / "aco-shapes").mkdir(parents=True, exist_ok=True)
    (DOCS / ".nojekyll").write_text("")
    (DOCS / "index.html").write_text(landing(), encoding="utf-8")
    (DOCS / "aco" / "index.html").write_text(aco_page(g), encoding="utf-8")
    shutil.copyfile(ONTO, DOCS / "aco" / "aco.ttl")
    g.serialize(DOCS / "aco" / "aco.rdf", format="xml")
    g.serialize(DOCS / "aco" / "aco.jsonld", format="json-ld", indent=2)
    g.serialize(DOCS / "aco" / "aco.nt", format="nt")
    (DOCS / "aco-shapes" / "index.html").write_text(shapes_page(sg), encoding="utf-8")
    shutil.copyfile(SHAPES, DOCS / "aco-shapes" / "aco-shapes.ttl")
    print(f"wrote {DOCS} ({len(g)} triples in ACO, {len(sg)} in the shapes)")


if __name__ == "__main__":
    main()
