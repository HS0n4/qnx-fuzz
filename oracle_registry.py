"""
oracle_registry.py - Registry primitives for harness oracles.
"""

from __future__ import annotations

from typing import Protocol


class HarnessOracle(Protocol):
    name: str

    def check(self, harness) -> None:
        ...
