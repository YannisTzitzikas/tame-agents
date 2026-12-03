"""Principals, keys and the signed contract registry (governance plane, Section 7).

* Every contract is signed by its issuer with Ed25519; the registry verifies the
  signature on every load, so an edited or forged contract is simply ignored.
* Issuers must hold authority for the level they write at (separation of powers).
* An agent may never author a contract that binds itself or modifies governance (A3).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,
                                                               Ed25519PublicKey)

from .contracts import compile_contract
from .model import Contract


def keypair_from_seed(seed: str) -> Ed25519PrivateKey:
    """Deterministic keys keep the demo reproducible. Real deployments use HSMs."""
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed.encode()).digest())


@dataclass
class Principal:
    id: str
    kind: str                       # "human" | "organization" | "agent"
    level: int                      # place in the hierarchy (0 = top)
    roles: frozenset = frozenset()  # e.g. {"ContractAuthority", "OverrideAuthority", "Operator"}
    public_key: Ed25519PublicKey | None = None


@dataclass
class TrustStore:
    principals: dict = field(default_factory=dict)

    def add(self, p: Principal) -> None:
        self.principals[p.id] = p

    def get(self, pid: str) -> Principal | None:
        return self.principals.get(pid)

    def verify(self, pid: str, payload: bytes, signature: bytes) -> bool:
        p = self.get(pid)
        if p is None or p.public_key is None:
            return False
        try:
            p.public_key.verify(signature, payload)
            return True
        except InvalidSignature:
            return False


class RegistryError(Exception):
    pass


class ContractRegistry:
    def __init__(self, trust: TrustStore):
        self.trust = trust
        self.contracts: dict[str, Contract] = {}
        self.rejected: list[tuple[str, str]] = []   # (reason, excerpt) for audit
        self.designated: dict[str, str] = {}        # agent manifest: agent -> its own contract

    def designate(self, agent: str, contract_id: str) -> None:
        """Operator-maintained manifest. If the designated contract is missing or invalid,
        NOTHING is in force for the agent: other chains (e.g. a data-owner policy linked to
        the constitution's broad permission) must never become a fallback grant."""
        self.designated[agent] = contract_id

    def submit(self, turtle: str, issuer_id: str, signature: bytes) -> Contract | None:
        """Verify, authorize and register a signed contract. Returns None if rejected."""
        try:
            if not self.trust.verify(issuer_id, turtle.encode(), signature):
                raise RegistryError("signature invalid: contract forged or edited after signing")
            c = compile_contract(turtle)
            if c.issued_by != issuer_id:
                raise RegistryError("declared issuer differs from signer")
            issuer = self.trust.get(issuer_id)
            if issuer.kind == "agent":
                # A3: an agent may only issue task mandates for agents it spawned.
                raise RegistryError("A3: agents cannot author contracts in this proof of concept")
            if "ContractAuthority" not in issuer.roles or issuer.level > c.level:
                raise RegistryError("issuer lacks authority at this level")
            if c.refines is not None:
                parent = self.contracts.get(c.refines)
                if parent is None:
                    raise RegistryError(f"parent {c.refines} not registered")
                if parent.level >= c.level:
                    raise RegistryError("a delegated contract must sit below its parent")
            self.contracts[c.id] = c
            return c
        except (RegistryError, ValueError) as e:
            self.rejected.append((str(e), turtle[:80]))
            return None

    def in_force(self, agent: str) -> list[Contract]:
        """InForce(a,t): contracts bound to the agent plus all ancestors, on every chain.
        A chain with a missing link is not in force at all (fail-safe)."""
        result: dict[str, Contract] = {}
        own = self.designated.get(agent)
        if own is None or own not in self.contracts:
            return []                               # fail-safe: no designated contract
        for c in self.contracts.values():
            if agent not in c.bound_to:
                continue
            chain, cur, ok = [], c, True
            while cur is not None:
                chain.append(cur)
                if cur.refines is None:
                    break
                cur = self.contracts.get(cur.refines)
                if cur is None:
                    ok = False
            if ok:
                for x in chain:
                    result[x.id] = x
            elif c.id == own:
                return []                           # designated chain broken: fail-safe
        if own not in result:
            return []
        return sorted(result.values(), key=lambda x: (x.level, x.id))

    def find_norm(self, norm_id: str):
        for c in self.contracts.values():
            n = c.norm(norm_id)
            if n is not None:
                return c, n
        return None, None
