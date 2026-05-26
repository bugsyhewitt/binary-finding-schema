"""Core Pydantic models for binary-analysis findings.

``BinaryFinding`` is the canonical shared finding type for the necromancer
suite. It covers both:

* angr-backed tools (autopsy) that produce a taint trace alongside each finding.
* radare2-backed tools (blight) that record the dangerous library symbol at
  the call site.

All fields use string representations for portability across JSON boundaries:
``cwe_id`` is a string like ``"CWE-78"`` rather than a bare int, and
``address`` is a hex string like ``"0x40114f"``.
"""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, field_validator

#: Allowed confidence levels for a finding. ``"high"`` means tight evidence
#: (e.g. a taint trace confirmed through multiple program points with no
#: mitigating check observed); ``"medium"`` means source and sink are both
#: present but the flow evidence is weaker; ``"low"`` means the sink is present
#: but the source/flow is uncertain.
Confidence = Literal["high", "medium", "low"]
CONFIDENCE_LEVELS: tuple[str, ...] = ("high", "medium", "low")


class TaintTrace(BaseModel):
    """A single program point along a taint trace.

    Attributes:
        address: Hex string of the instruction address (e.g. ``"0x401136"``).
        description: Human-readable note about the role of this point.
    """

    address: str
    description: str

    @field_validator("address")
    @classmethod
    def address_must_be_hex(cls, v: str) -> str:
        if not v.startswith("0x"):
            raise ValueError(f"address must be a hex string starting with '0x', got: {v!r}")
        return v

    def to_dict(self) -> dict[str, str]:
        return {"address": self.address, "description": self.description}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TaintTrace":
        return cls(address=d["address"], description=d["description"])


class BinaryFinding(BaseModel):
    """A single vulnerability finding from a binary-analysis tool.

    This is the canonical shared schema for the necromancer suite. Fields
    cover the common ground between angr-backed (autopsy) and
    radare2-backed (blight) tools.

    Attributes:
        cwe_id: CWE identifier as a string, e.g. ``"CWE-78"``.
        function: Name of the function containing the finding.
        address: Hex string of the relevant instruction address.
        evidence: Human-readable explanation of why the finding was raised.
        taint_trace: Program points along the taint path (angr tools). Empty
            for tools that do not produce taint traces.
        symbol: The dangerous library symbol involved (radare2/static tools).
            ``None`` for tools that do not record a symbol.
        confidence: Triage confidence level — one of ``"high"``, ``"medium"``,
            or ``"low"``. Defaults to ``"medium"`` so existing producers that
            do not set it remain valid. Computed by each check from the
            specificity of the evidence it gathered.
    """

    cwe_id: str
    function: str
    address: str
    evidence: str
    taint_trace: list[TaintTrace] = []
    symbol: str | None = None
    confidence: Confidence = "medium"

    @field_validator("cwe_id")
    @classmethod
    def cwe_id_must_be_valid(cls, v: str) -> str:
        if not v.startswith("CWE-"):
            raise ValueError(
                f"cwe_id must start with 'CWE-' (e.g. 'CWE-78'), got: {v!r}"
            )
        suffix = v[4:]
        if not suffix.isdigit():
            raise ValueError(
                f"cwe_id suffix must be numeric (e.g. 'CWE-78'), got: {v!r}"
            )
        return v

    @field_validator("address")
    @classmethod
    def address_must_be_hex(cls, v: str) -> str:
        if not v.startswith("0x"):
            raise ValueError(
                f"address must be a hex string starting with '0x', got: {v!r}"
            )
        return v

    @field_validator("confidence")
    @classmethod
    def confidence_must_be_level(cls, v: str) -> str:
        if v not in CONFIDENCE_LEVELS:
            raise ValueError(
                f"confidence must be one of {CONFIDENCE_LEVELS!r}, got: {v!r}"
            )
        return v

    # ------------------------------------------------------------------
    # Serialization helpers
    # ------------------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Return the canonical dictionary representation.

        Includes all fields. ``taint_trace`` is always present (empty list
        when absent). ``symbol`` is always present (``None`` when absent).
        ``confidence`` is always present (``"medium"`` when not set).
        """
        return {
            "cwe_id": self.cwe_id,
            "function": self.function,
            "address": self.address,
            "evidence": self.evidence,
            "taint_trace": [tp.to_dict() for tp in self.taint_trace],
            "symbol": self.symbol,
            "confidence": self.confidence,
        }

    def to_json(self, indent: int = 2) -> str:
        """Serialize to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "BinaryFinding":
        """Construct a :class:`BinaryFinding` from a plain dictionary.

        Accepts the canonical form produced by :meth:`to_dict`.
        """
        trace_raw = d.get("taint_trace", [])
        trace = [TaintTrace.from_dict(tp) for tp in trace_raw]
        return cls(
            cwe_id=d["cwe_id"],
            function=d["function"],
            address=d["address"],
            evidence=d["evidence"],
            taint_trace=trace,
            symbol=d.get("symbol"),
            confidence=d.get("confidence", "medium"),
        )

    @classmethod
    def from_json(cls, s: str) -> "BinaryFinding":
        """Construct from a JSON string."""
        return cls.from_dict(json.loads(s))
