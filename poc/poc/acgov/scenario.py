"""The Acme scenario of the paper: principals, keys, signed contracts, one agent."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .adapters import Directories
from .executor import Executor
from .monitor import Monitor
from .ontology import Ontology
from .overrides import ApprovalService
from .registry import ContractRegistry, Principal, TrustStore, keypair_from_seed
from .wrapper import Wrapper

CONTRACT_DIR = Path(__file__).resolve().parent.parent / "contracts"
AGENT = "ProcurementBot-17"

# id, kind, level, roles
PRINCIPALS = [
    ("RootAuthority",           "organization", 0, {"ContractAuthority", "OverrideAuthority"}),
    ("Acme",                    "organization", 0, set()),
    ("Maria-Board",             "human",        1, {"OverrideAuthority"}),
    ("Data-Protection-Officer", "human",        1, {"ContractAuthority", "OverrideAuthority"}),
    ("Head-of-Purchasing",      "human",        2, {"ContractAuthority", "OverrideAuthority"}),
    ("Operator-Anna",           "human",        4, {"Operator", "OverrideAuthority"}),
    (AGENT,                     "agent",        5, set()),
]

# (file, issuer) in registration order: parents before children
CONTRACT_FILES = [
    ("c_l0_constitution.ttl", "RootAuthority"),
    ("c_l2_purchasing.ttl", "Head-of-Purchasing"),
    ("c_l4_proc17.ttl", "Head-of-Purchasing"),
    ("c_dataowner.ttl", "Data-Protection-Officer"),
]


@dataclass
class System:
    wrapper: Wrapper
    keys: dict
    trust: TrustStore
    registry: ContractRegistry
    ontology: Ontology


def build_system(mutations: frozenset = frozenset(), contract_overrides: dict | None = None,
                 initially_tainted: bool = False) -> System:
    """contract_overrides: {filename: turtle_text} to simulate edited/tampered files
    WITHOUT re-signing them (the signature is always over the original file).
    initially_tainted: the agent's context may hold personal data from the start (fail-safe
    when its memory or prompt is not known to be free of it)."""
    ont = Ontology()
    trust = TrustStore()
    keys = {}
    for pid, kind, level, roles in PRINCIPALS:
        sk = keypair_from_seed(f"acme-demo-key::{pid}")
        keys[pid] = sk
        trust.add(Principal(pid, kind, level, frozenset(roles), sk.public_key()))

    registry = ContractRegistry(trust)
    for fname, issuer in CONTRACT_FILES:
        original = (CONTRACT_DIR / fname).read_text()
        signature = keys[issuer].sign(original.encode())       # issuer signs the original
        presented = (contract_overrides or {}).get(fname, original)
        registry.submit(presented, issuer, signature)

    registry.designate(AGENT, "C-Proc-17")
    monitor = Monitor(ont, registry, trust, tcb_key=b"tcb-internal-hmac-key",
                      units={AGENT: "Purchasing"}, mutations=frozenset(mutations))
    wrapper = Wrapper(monitor, Executor(monitor), ApprovalService(registry, trust), registry,
                      Directories(), principal_of={AGENT: "Acme"},
                      initially_tainted=frozenset({AGENT}) if initially_tainted else frozenset())
    return System(wrapper, keys, trust, registry, ont)
