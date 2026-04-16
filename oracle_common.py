"""
oracle_common.py - Shared finding/oracle primitives for fuzz harnesses.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    kind: str
    title: str
    detail: str

    def format_message(self) -> str:
        return f"{self.kind}: {self.title} - {self.detail}"


class OracleFinding(Exception):
    def __init__(self, finding: Finding):
        self.finding = finding
        super().__init__(finding.format_message())


def raise_oracle(kind: str, title: str, detail: str):
    raise OracleFinding(Finding(kind=kind, title=title, detail=detail))
