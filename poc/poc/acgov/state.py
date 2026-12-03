"""Dynamic state of the wrapper. Everything mutable lives here, so the bounded model
checker can snapshot and restore the whole system cheaply."""
from __future__ import annotations

import copy
from dataclasses import dataclass, field

MINUTES_PER_DAY = 1440


@dataclass
class WrapperState:
    clock: int = 0                                     # logical minutes
    spent_agent: dict = field(default_factory=dict)    # (agent, day) -> amount transferred
    spent_unit: dict = field(default_factory=dict)     # (unit, day)  -> amount transferred
    delegated: dict = field(default_factory=dict)      # (agent, day) -> budget handed to sub-agents
    suspended: set = field(default_factory=set)
    pending_obligations: list = field(default_factory=list)  # (agent, norm_id, due, ref)
    tainted: set = field(default_factory=set)          # agents whose context may hold personal data

    @property
    def day(self) -> int:
        return self.clock // MINUTES_PER_DAY


@dataclass
class Dynamic:
    """All mutable parts of the system: state, overrides, requests, world, log."""
    state: WrapperState = field(default_factory=WrapperState)
    overrides: dict = field(default_factory=dict)      # override id -> Override
    requests: dict = field(default_factory=dict)       # request id -> ApprovalRequest
    world: list = field(default_factory=list)          # effects actually performed (executor)
    log: list = field(default_factory=list)            # hash-chained audit entries (immutable dicts)
    counter: int = 0

    def next_id(self, prefix: str) -> str:
        self.counter += 1
        return f"{prefix}-{self.counter}"

    def snapshot(self) -> "Dynamic":
        d = Dynamic(state=copy.deepcopy(self.state),
                    overrides=copy.deepcopy(self.overrides),
                    requests=dict(self.requests),       # requests are never mutated
                    world=list(self.world),             # effect records are immutable
                    log=list(self.log),                 # log entries are immutable
                    counter=self.counter)
        return d
