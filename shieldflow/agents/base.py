"""Base class for ShieldFlow agents.

An agent is a small, predictable Python class with:
  * a clear role (one sentence),
  * the inputs it accepts and the outputs it produces,
  * an explicit list of permitted actions. None of them is destructive, and none of them
    contacts anyone or changes anything outside the app - those can only be *proposed*
    (propose:<type>) and then wait for a human.
"""
from __future__ import annotations


class Agent:
    name: str = "Agent"
    role: str = ""
    inputs: tuple[str, ...] = ()
    outputs: tuple[str, ...] = ()
    permitted_actions: frozenset[str] = frozenset()

    def describe(self) -> dict:
        return {"name": self.name, "role": self.role, "inputs": list(self.inputs), "outputs": list(self.outputs),
                "permitted_actions": sorted(self.permitted_actions)}

    def __repr__(self) -> str:
        return f"<{self.name}>"
