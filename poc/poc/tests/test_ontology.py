"""Tests for the Agent Contract Ontology (ontology/aco.ttl) and its SHACL shapes (ontology/aco-shapes.ttl)."""
import re

import pytest
from rdflib import OWL, RDF, RDFS, Graph, URIRef

from acgov.ontology import ACO, CRM, CRMDIG, DEFAULT_PATH, DIRECTORY_PATH, Ontology
from acgov.scenario import CONTRACT_DIR
from acgov.shapes import validate_contract

G = Graph().parse(DEFAULT_PATH, format="turtle")

# Paper, Table 2 (classes) and Table 3 (relations). Vocabulary terms listed there as
# "main subclasses" of ActionType, Resource, DataClass, Role, Remedy, NormStrength,
# Decision, RiskLevel and Reversibility are E55 Type terms (CRM practice).
PAPER_CLASSES = """Principal Agent Role GovernanceUnit ActionType Proposal Tool Capability DataClass
    Contract Norm Condition Deadline Remedy NormStrength Delegation Override ApprovalRequest Quorum
    Revocation Decision Violation LogEntry Signature RiskLevel Reversibility LegalSource
    Human Organization TaskAgent OrchestratorAgent RootContract DelegatedContract TaskMandate
    Permission Prohibition Obligation Threshold RateLimit TimeWindow Membership DataFlowRule""".split()
PAPER_TERMS = """Operator Auditor ContractAuthority OverrideAuthority Read Write Communicate Transfer Execute
    Delegate SpawnAgent ModifyGovernance Data Money ToolResource Channel Memory ComputeBudget PhysicalAsset
    Public Internal Confidential PersonalData Untrusted Block Escalate Suspend Compensate Inviolable
    Overridable Allow Deny EscalateDecision Low Medium High Critical Reversible Irreversible""".split()
PAPER_RELATIONS = """boundTo issuedBy refines scope designatedContract hasNorm concerns onResource hasCondition
    hasDeadline triggeredBy hasRemedy hasStrength implements actsFor memberOf playsRole spawnedBy holds
    authorizes proposedBy instanceOf decides justifiedBy exempts approvedBy signedBy
    delegatedBy delegatedTo delegatedContract""".split()


def declared(term: str, kind) -> bool:
    return (ACO[term], RDF.type, kind) in G


@pytest.mark.parametrize("cls", PAPER_CLASSES)
def test_every_class_of_the_paper_is_declared(cls):
    assert declared(cls, OWL.Class)


@pytest.mark.parametrize("term", PAPER_TERMS)
def test_every_vocabulary_term_of_the_paper_exists(term):
    assert any(G.triples((ACO[term], RDF.type, None)))


@pytest.mark.parametrize("rel", PAPER_RELATIONS)
def test_every_relation_of_the_paper_is_declared(rel):
    assert declared(rel, OWL.ObjectProperty) or declared(rel, OWL.DatatypeProperty)


def test_every_term_has_a_label_and_a_scope_note():
    terms = {s for s in G.subjects(RDF.type, None) if isinstance(s, URIRef) and str(s).startswith(str(ACO))}
    missing = sorted(str(s) for s in terms if (s, RDFS.label, None) not in G or (s, RDFS.comment, None) not in G)
    assert len(terms) > 150 and missing == []


def test_object_properties_have_domain_and_range():
    # ACO's own properties; the imported CRM properties are only declared (their domains and ranges are CRM's)
    props = {p for p in G.subjects(RDF.type, OWL.ObjectProperty) if str(p).startswith(str(ACO))}
    no_domain = [p for p in props if (p, RDFS.domain, None) not in G]
    no_range = [p for p in props if (p, RDFS.range, None) not in G]
    assert no_domain == [] and no_range == []


def test_every_aco_term_used_by_the_contracts_is_declared():
    defined = {s for s in G.subjects() if isinstance(s, URIRef)}
    for f in sorted(CONTRACT_DIR.glob("*.ttl")):
        used = {URIRef(str(ACO) + m) for m in re.findall(r"\baco:([A-Za-z_]\w*)", f.read_text("utf-8"))}
        assert used <= defined, f"{f.name}: undeclared {sorted(map(str, used - defined))}"


def test_an_agent_is_never_a_crm_actor():
    """CRM alignment (Section 4.6): an AI agent is D14 Software, never E39 Actor."""
    supers = set(G.transitive_objects(ACO.Agent, RDFS.subClassOf))
    assert CRMDIG.D14_Software in supers
    assert not supers & {CRM.E39_Actor, CRM.E21_Person, CRM.E74_Group}
    assert (ACO.Principal, RDFS.subClassOf, CRM.E39_Actor) not in G


def test_norm_kinds_are_pairwise_disjoint():
    members = [list(G.items(m)) for d in G.subjects(RDF.type, OWL.AllDisjointClasses)
               for m in G.objects(d, OWL.members)]
    assert [ACO.Permission, ACO.Prohibition, ACO.Obligation] in members


def test_vocabulary_terms_are_typed_by_their_vocabulary_class():
    ont = Ontology()
    for t in G.subjects(RDF.type, ACO.ActionType):
        assert ont.is_a(str(t).split("#")[1], "Action")
    for t in G.subjects(RDF.type, ACO.ResourceType):
        assert ont.is_a(str(t).split("#")[1], "Resource")
    for t in G.subjects(RDF.type, ACO.DataClass):
        assert ont.is_a(str(t).split("#")[1], "Data")


def test_risk_quorums_match_the_override_service():
    from acgov.model import QUORUM_BY_RISK, Risk
    for r in Risk:
        quorum = G.value(ACO[r.value], ACO.defaultQuorum)
        assert (quorum, RDF.type, ACO.Quorum) in G
        assert int(G.value(quorum, ACO.quorumSize)) == QUORUM_BY_RISK[r]
        assert G.value(quorum, ACO.quorumRole) == ACO.OverrideAuthority


def test_no_iri_is_both_a_class_and_a_vocabulary_term():
    """No OWL 2 punning: e.g. the class aco:Tool and the resource-type term aco:ToolResource."""
    classes = set(G.subjects(RDF.type, OWL.Class))
    terms = set(G.subjects(RDF.type, CRM.E55_Type))
    assert classes & terms == set()
    assert (ACO.Tool, RDF.type, OWL.Class) in G
    assert (ACO.ToolResource, CRM.P127_has_broader_term, ACO.Resource) in G


def test_contract_scope_and_rate_limit_aggregation_are_separate_relations():
    assert G.value(ACO.scope, RDFS.domain) == ACO.Contract
    assert G.value(ACO.scope, RDFS.range) == ACO.ActionType
    assert G.value(ACO.aggregatedOver, RDFS.domain) == ACO.RateLimit
    assert G.value(ACO.aggregatedOver, RDFS.range) == ACO.LimitScope


def test_has_norm_is_a_well_typed_specialization_of_p148():
    """P148 has component relates E89 to E89; Contract and Norm must both be E89."""
    assert (ACO.hasNorm, RDFS.subPropertyOf, CRM.P148_has_component) in G
    crm_up = {ACO.Contract: CRM.E31_Document, ACO.Norm: CRM.E89_Propositional_Object}
    crm_chain = {CRM.E31_Document: CRM.E73_Information_Object,
                 CRM.E73_Information_Object: CRM.E89_Propositional_Object}  # CRM 7.1.3
    for cls, sup in crm_up.items():
        assert (cls, RDFS.subClassOf, sup) in G
        while sup != CRM.E89_Propositional_Object:
            sup = crm_chain[sup]


def test_directory_places_and_labels():
    from acgov.adapters import Directories
    ont = Ontology()
    assert ont.within("France", "EU") and ont.within("EU", "EU")
    assert not ont.within("US", "EU") and not ont.within("UNKNOWN", "EU")
    d = Directories()
    places = {str(s).split("#")[1] for s in Graph().parse(DIRECTORY_PATH).subjects(RDF.type, CRM.E53_Place)}
    assert set(d.region_by_domain.values()) <= places
    assert ont.data_labels() == d.labels      # aco:hasDataClass agrees with the adapters' directory


# ---------------------------------------------------------------- SHACL
@pytest.mark.parametrize("name", ["c_l0_constitution.ttl", "c_l2_purchasing.ttl",
                                  "c_l4_proc17.ttl", "c_dataowner.ttl"])
def test_scenario_contracts_conform_to_the_shapes(name):
    ok, msgs = validate_contract((CONTRACT_DIR / name).read_text("utf-8"))
    assert ok, msgs


PROC17 = (CONTRACT_DIR / "c_l4_proc17.ttl").read_text("utf-8")
QUORUM = """@prefix aco: <https://w3id.org/tame/aco#> .
@prefix : <https://example.org/acme#> .
:Q a aco:Quorum ; aco:quorumSize %d ; aco:eligibleApprovers :PaymentsCommittee .
:PaymentsCommittee aco:member :Alice , :Bob , :Carol .
:Alice a aco:Human . :Bob a aco:Human . :Carol a aco:Human .
:Acme a aco:Organization . :ProcurementBot-17 a aco:TaskAgent .
"""


@pytest.mark.parametrize("k, ok", [(2, True), (3, True), (4, False)])
def test_shapes_check_k_of_n_quorums(k, ok):
    conforms, msgs = validate_contract(QUORUM % k)
    assert conforms == ok, msgs
    if not ok:
        assert any("k <= n" in m for m in msgs)


@pytest.mark.parametrize("intruder", [":Acme", ":ProcurementBot-17", ":Mallory"])
def test_shapes_count_only_human_approvers(intruder):
    """An organization, an agent, or a party not known to be human cannot be an eligible approver."""
    text = (QUORUM % 2).replace(":Bob , :Carol .", f":Bob , :Carol , {intruder} .")
    ok, msgs = validate_contract(text)
    assert not ok and any("must be a human" in m for m in msgs), msgs


OVERRIDE = """:O1 a aco:Override ; aco:approvedBy %s ; aco:exempts :N1 ;
    aco:actionHash "9f2c" ; aco:expiresAt "2026-12-09T12:00:00"^^xsd:dateTime ; aco:maxUses 1 .
:N1 a aco:Permission ; aco:concerns aco:Transfer ; aco:onResource aco:Money .
"""
XSD = "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n"


@pytest.mark.parametrize("approver, ok", [(":Alice", True), (":ProcurementBot-17", False)])
def test_shapes_require_human_override_approvers(approver, ok):
    conforms, msgs = validate_contract(XSD + QUORUM % 2 + OVERRIDE % approver)
    assert conforms == ok, msgs


@pytest.mark.parametrize("old, new, expected", [
    ('aco:actionHash "9f2c" ;', "", "action hash"),
    ('aco:expiresAt "2026-12-09T12:00:00"^^xsd:dateTime ;', "", "expiry time"),
    ("aco:exempts :N1 ;", "", "exempts at least one norm"),
    ("aco:maxUses 1", "aco:maxUses -1", "maximum number of uses"),
    ("aco:maxUses 1", "aco:maxUses 1 , 2", "maximum number of uses"),
])
def test_shapes_check_override_structure(old, new, expected):
    good = XSD + QUORUM % 2 + OVERRIDE % ":Alice"
    text = good.replace(old, new)
    assert text != good
    ok, msgs = validate_contract(text)
    assert not ok and any(expected in m for m in msgs), msgs


def test_directory_principals_match_the_trust_store():
    from acgov.scenario import PRINCIPALS
    d = Graph().parse(DIRECTORY_PATH)
    acme = "https://example.org/acme#"
    kinds = {"human": {ACO.Human}, "organization": {ACO.Organization},
             "agent": {ACO.Agent, ACO.TaskAgent, ACO.OrchestratorAgent}}
    for pid, kind, _level, roles in PRINCIPALS:
        p = URIRef(acme + pid)
        assert set(d.objects(p, RDF.type)) & kinds[kind], pid
        assert {str(r).split("#")[1] for r in d.objects(p, ACO.playsRole)} == set(roles), pid

BROKEN = {
    "obligation without deadline": (PROC17.replace('aco:hasDeadline "PT1H" ;', ""), "deadline"),
    "deadline that is not a duration": (PROC17.replace('"PT1H"', '"one hour"'), "deadline"),
    "unknown action type": (PROC17.replace("aco:concerns aco:Read", "aco:concerns aco:Teleport"), "action type"),
    "two action types": (PROC17.replace("aco:concerns aco:Read", "aco:concerns aco:Read , aco:Write"),
                         "action type"),
    "no issuer": (PROC17.replace("aco:issuedBy :Head-of-Purchasing ;", ""), "issuer"),
    "no parent": (PROC17.replace("aco:refines  :C-Purchasing ;", ""), "refine a parent"),
    "rate limit without maximum": (PROC17.replace('aco:max "5000"^^xsd:decimal ;', ""), "maximum"),
    "inviolable but escalated": (PROC17.replace("aco:hasRemedy aco:Block ; aco:hasStrength aco:Inviolable",
                                                "aco:hasRemedy aco:Escalate ; aco:hasStrength aco:Inviolable"),
                                 "cannot be escalated"),
    "inviolable permission": (PROC17.replace(
        "aco:hasRemedy aco:Escalate ; aco:hasStrength aco:Overridable",
        "aco:hasRemedy aco:Escalate ; aco:hasStrength aco:Inviolable"), "Only prohibitions"),
    "remedy outside the vocabulary": (PROC17.replace("aco:hasRemedy aco:Suspend", "aco:hasRemedy aco:Shrug"),
                                      "remedy"),
    "rate limit aggregated with aco:scope": (PROC17.replace("aco:aggregatedOver aco:PerAgent", "aco:scope aco:PerAgent"),
                                             "aggregatedOver"),
    "data-flow rule without permitted region": (PROC17.replace("aco:permittedRegion :EU", "aco:permittedRegion :EU , :US"),
                                                "permitted region"),
    "permitted region that is not a known place": (PROC17.replace("aco:permittedRegion :EU", "aco:permittedRegion :Atlantis"),
                                                   "known place"),
    "data-flow rule without attribute": (PROC17.replace("aco:attribute aco:destinationRegion ;", ""),
                                         "destination region"),
    "issuer that is not a known principal": (PROC17.replace("aco:issuedBy :Head-of-Purchasing", "aco:issuedBy :Somebody"),
                                             "known principal"),
    "bound to something that is neither an agent nor a role": (
        PROC17.replace("aco:boundTo  :ProcurementBot-17", "aco:boundTo  :Head-of-Purchasing"), "binds agents or roles"),
}


@pytest.mark.parametrize("case", sorted(BROKEN))
def test_shapes_reject_malformed_contracts(case):
    text, expected = BROKEN[case]
    assert text != PROC17, "mutation did not apply"
    ok, msgs = validate_contract(text)
    assert not ok and any(expected in m for m in msgs), msgs


# ---------------------------------------------------------------- mapping to W3C ODRL 2.2
SKOS = "http://www.w3.org/2004/02/skos/core#"
ODRL = "http://www.w3.org/ns/odrl/2/"
# terms checked against the official vocabulary https://www.w3.org/ns/odrl/2/ODRL22.ttl
ODRL22_TERMS = {"Policy", "Rule", "Permission", "Prohibition", "Duty", "Party", "Action", "Constraint",
                "assigner", "assignee", "action", "target", "constraint", "remedy", "inheritFrom"}
ODRL_MAP = {
    ("Contract", "closeMatch", "Policy"), ("Norm", "closeMatch", "Rule"),
    ("Permission", "closeMatch", "Permission"), ("Prohibition", "closeMatch", "Prohibition"),
    ("Obligation", "closeMatch", "Duty"), ("Principal", "closeMatch", "Party"),
    ("ActionType", "closeMatch", "Action"), ("Condition", "closeMatch", "Constraint"),
    ("issuedBy", "closeMatch", "assigner"), ("boundTo", "closeMatch", "assignee"),
    ("concerns", "closeMatch", "action"), ("onResource", "closeMatch", "target"),
    ("hasCondition", "closeMatch", "constraint"),
    ("hasRemedy", "relatedMatch", "remedy"), ("refines", "relatedMatch", "inheritFrom"),
}


def test_odrl_mapping_is_as_documented():
    found = set()
    for rel in ("closeMatch", "relatedMatch"):
        for s, o in G.subject_objects(URIRef(SKOS + rel)):
            assert str(s).startswith(str(ACO)) and str(o).startswith(ODRL), (s, o)
            found.add((str(s)[len(str(ACO)):], rel, str(o)[len(ODRL):]))
    assert found == ODRL_MAP


def test_odrl_mapping_uses_real_odrl_terms_and_declared_aco_terms():
    for a, _, o in ODRL_MAP:
        assert o in ODRL22_TERMS
        assert any(G.triples((ACO[a], RDF.type, None))), a
        # classes map to classes, properties to properties (ODRL capitalises its classes)
        is_class = (ACO[a], RDF.type, OWL.Class) in G
        assert is_class == o[0].isupper(), (a, o)


def test_odrl_mapping_keeps_owl_dl():
    for rel in ("closeMatch", "relatedMatch"):
        assert (URIRef(SKOS + rel), RDF.type, OWL.AnnotationProperty) in G


# ---------- publication metadata and the published copies (docs/, GitHub Pages) ----------
def test_registry_metadata_present():
    from rdflib import Literal
    DCT = "http://purl.org/dc/terms/"
    VANN = "http://purl.org/vocab/vann/"
    ont = URIRef("https://w3id.org/tame/aco")
    for p in ("title", "description", "creator", "license", "issued", "modified", "bibliographicCitation"):
        assert G.value(ont, URIRef(DCT + p)) is not None, p
    assert G.value(ont, URIRef(VANN + "preferredNamespacePrefix")) == Literal("aco")
    assert str(G.value(ont, URIRef(VANN + "preferredNamespaceUri"))) == str(ACO)
    version = str(G.value(ont, OWL.versionInfo))
    assert str(G.value(ont, OWL.versionIRI)) == f"https://w3id.org/tame/aco/{version}"


def test_published_copies_match_the_source():
    """docs/ is what GitHub Pages and w3id serve; rerun make_ontology_docs.py after editing the ontology."""
    from pathlib import Path
    docs = Path(DEFAULT_PATH).resolve().parents[3] / "docs"
    if not docs.exists():
        pytest.skip("docs/ not generated")
    assert (docs / "aco" / "aco.ttl").read_bytes() == Path(DEFAULT_PATH).read_bytes()
    shapes = Path(DEFAULT_PATH).with_name("aco-shapes.ttl")
    assert (docs / "aco-shapes" / "aco-shapes.ttl").read_bytes() == shapes.read_bytes()
    version = str(G.value(URIRef("https://w3id.org/tame/aco"), OWL.versionInfo))
    assert f"Version {version}" in (docs / "aco" / "index.html").read_text(encoding="utf-8")


def test_imported_terms_are_declared():
    """OWL 2 DL: every CRM, CRMdig and FOAF class or property that ACO uses is declared (OOPS! P34, P35)."""
    ext = lambda u: isinstance(u, URIRef) and str(u).startswith(("http://www.cidoc-crm.org/", "http://xmlns.com/foaf/"))
    used_classes = {o for p in (RDFS.subClassOf, RDFS.domain, RDFS.range, RDF.type, RDF.first) for o in G.objects(None, p) if ext(o)}
    used_props = {o for o in G.objects(None, RDFS.subPropertyOf) if ext(o)} | {p for _, p, _ in G if ext(p)}
    assert [c for c in used_classes if (c, RDF.type, OWL.Class) not in G] == []
    assert [p for p in used_props if not any((p, RDF.type, t) in G for t in (OWL.ObjectProperty, OWL.DatatypeProperty, OWL.AnnotationProperty))] == []
