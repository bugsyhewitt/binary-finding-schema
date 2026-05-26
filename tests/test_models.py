"""Tests for BinaryFinding and TaintTrace models."""

from __future__ import annotations

import json

import pytest

from binary_finding_schema import BinaryFinding, TaintTrace


# ---------------------------------------------------------------------------
# TaintTrace
# ---------------------------------------------------------------------------

class TestTaintTrace:
    def test_construction(self) -> None:
        tp = TaintTrace(address="0x401136", description="tainted input read")
        assert tp.address == "0x401136"
        assert tp.description == "tainted input read"

    def test_to_dict(self) -> None:
        tp = TaintTrace(address="0x401136", description="tainted input read")
        assert tp.to_dict() == {"address": "0x401136", "description": "tainted input read"}

    def test_from_dict_roundtrip(self) -> None:
        tp = TaintTrace(address="0x401140", description="index from atoi")
        tp2 = TaintTrace.from_dict(tp.to_dict())
        assert tp2 == tp

    def test_address_must_be_hex(self) -> None:
        with pytest.raises(Exception):
            TaintTrace(address="401136", description="missing 0x prefix")


# ---------------------------------------------------------------------------
# BinaryFinding — construction
# ---------------------------------------------------------------------------

class TestBinaryFindingConstruction:
    def test_minimal_finding(self) -> None:
        f = BinaryFinding(
            cwe_id="CWE-120",
            function="copy_it",
            address="0x40114a",
            evidence="call to strcpy",
        )
        assert f.cwe_id == "CWE-120"
        assert f.function == "copy_it"
        assert f.address == "0x40114a"
        assert f.evidence == "call to strcpy"
        assert f.taint_trace == []
        assert f.symbol is None

    def test_finding_with_symbol(self) -> None:
        f = BinaryFinding(
            cwe_id="CWE-78",
            function="run_cmd",
            address="0x40118f",
            evidence="call to system with non-constant arg",
            symbol="system",
        )
        assert f.symbol == "system"

    def test_finding_with_taint_trace(self) -> None:
        trace = [
            TaintTrace(address="0x401136", description="input via fgets()"),
            TaintTrace(address="0x40118f", description="reaches system()"),
        ]
        f = BinaryFinding(
            cwe_id="CWE-78",
            function="run_cmd",
            address="0x40118f",
            evidence="tainted command",
            taint_trace=trace,
        )
        assert len(f.taint_trace) == 2
        assert f.taint_trace[0].address == "0x401136"

    def test_cwe_id_requires_cwe_prefix(self) -> None:
        with pytest.raises(Exception):
            BinaryFinding(
                cwe_id="78",
                function="f",
                address="0x1",
                evidence="missing prefix",
            )

    def test_cwe_id_requires_numeric_suffix(self) -> None:
        with pytest.raises(Exception):
            BinaryFinding(
                cwe_id="CWE-abc",
                function="f",
                address="0x1",
                evidence="non-numeric suffix",
            )

    def test_address_must_be_hex(self) -> None:
        with pytest.raises(Exception):
            BinaryFinding(
                cwe_id="CWE-78",
                function="f",
                address="401136",
                evidence="missing 0x",
            )


# ---------------------------------------------------------------------------
# BinaryFinding — serialization round-trip
# ---------------------------------------------------------------------------

class TestBinaryFindingSerialization:
    def test_to_dict_contains_all_fields(self) -> None:
        f = BinaryFinding(
            cwe_id="CWE-120",
            function="copy_it",
            address="0x40114a",
            evidence="strcpy without bound",
            symbol="strcpy",
        )
        d = f.to_dict()
        assert set(d) == {
            "cwe_id",
            "function",
            "address",
            "evidence",
            "taint_trace",
            "symbol",
            "confidence",
        }

    def test_to_dict_values(self) -> None:
        f = BinaryFinding(
            cwe_id="CWE-120",
            function="copy_it",
            address="0x40114a",
            evidence="strcpy without bound",
            symbol="strcpy",
        )
        d = f.to_dict()
        assert d["cwe_id"] == "CWE-120"
        assert d["function"] == "copy_it"
        assert d["address"] == "0x40114a"
        assert d["evidence"] == "strcpy without bound"
        assert d["taint_trace"] == []
        assert d["symbol"] == "strcpy"

    def test_taint_trace_in_dict(self) -> None:
        trace = [TaintTrace(address="0x401136", description="input")]
        f = BinaryFinding(
            cwe_id="CWE-78",
            function="run_cmd",
            address="0x40118f",
            evidence="tainted command",
            taint_trace=trace,
        )
        d = f.to_dict()
        assert d["taint_trace"] == [{"address": "0x401136", "description": "input"}]

    def test_from_dict_roundtrip_minimal(self) -> None:
        f = BinaryFinding(
            cwe_id="CWE-242",
            function="main",
            address="0x401158",
            evidence="call to gets",
        )
        f2 = BinaryFinding.from_dict(f.to_dict())
        assert f2 == f

    def test_from_dict_roundtrip_with_symbol(self) -> None:
        f = BinaryFinding(
            cwe_id="CWE-120",
            function="copy_it",
            address="0x40114a",
            evidence="strcpy without bound",
            symbol="strcpy",
        )
        f2 = BinaryFinding.from_dict(f.to_dict())
        assert f2 == f

    def test_from_dict_roundtrip_with_taint_trace(self) -> None:
        trace = [
            TaintTrace(address="0x401136", description="input via fgets()"),
            TaintTrace(address="0x40118f", description="reaches system()"),
        ]
        f = BinaryFinding(
            cwe_id="CWE-78",
            function="run_cmd",
            address="0x40118f",
            evidence="tainted command",
            taint_trace=trace,
        )
        f2 = BinaryFinding.from_dict(f.to_dict())
        assert f2 == f

    def test_json_roundtrip(self) -> None:
        f = BinaryFinding(
            cwe_id="CWE-416",
            function="leak_fn",
            address="0x401200",
            evidence="freed pointer reused",
            taint_trace=[
                TaintTrace(address="0x401190", description="malloc"),
                TaintTrace(address="0x4011a0", description="free"),
                TaintTrace(address="0x401200", description="use-after-free"),
            ],
        )
        j = f.to_json()
        parsed = json.loads(j)
        assert parsed["cwe_id"] == "CWE-416"
        assert len(parsed["taint_trace"]) == 3

        f2 = BinaryFinding.from_json(j)
        assert f2 == f

    def test_to_json_is_valid_json(self) -> None:
        f = BinaryFinding(
            cwe_id="CWE-78",
            function="run_cmd",
            address="0x40118f",
            evidence="non-constant command",
            symbol="system",
        )
        j = f.to_json()
        parsed = json.loads(j)
        assert parsed["cwe_id"] == "CWE-78"


# ---------------------------------------------------------------------------
# Validation edge cases
# ---------------------------------------------------------------------------

class TestValidation:
    def test_empty_function_is_allowed(self) -> None:
        # Tools may produce anonymous functions; we don't reject empty string.
        f = BinaryFinding(
            cwe_id="CWE-78",
            function="",
            address="0x1",
            evidence="e",
        )
        assert f.function == ""

    def test_symbol_none_by_default(self) -> None:
        f = BinaryFinding(
            cwe_id="CWE-119",
            function="store_at",
            address="0x401140",
            evidence="scaled-index write",
        )
        assert f.symbol is None

    def test_taint_trace_empty_by_default(self) -> None:
        f = BinaryFinding(
            cwe_id="CWE-119",
            function="store_at",
            address="0x401140",
            evidence="scaled-index write",
        )
        assert f.taint_trace == []


# ---------------------------------------------------------------------------
# Confidence
# ---------------------------------------------------------------------------

class TestBinaryFindingConfidence:
    def _finding(self, **overrides) -> BinaryFinding:
        kwargs = dict(
            cwe_id="CWE-119",
            function="store_at",
            address="0x401140",
            evidence="scaled-index write",
        )
        kwargs.update(overrides)
        return BinaryFinding(**kwargs)

    def test_confidence_medium_by_default(self) -> None:
        assert self._finding().confidence == "medium"

    def test_confidence_accepts_all_levels(self) -> None:
        for level in ("high", "medium", "low"):
            assert self._finding(confidence=level).confidence == level

    def test_confidence_rejects_unknown_level(self) -> None:
        with pytest.raises(ValueError):
            self._finding(confidence="critical")

    def test_confidence_in_to_dict(self) -> None:
        d = self._finding(confidence="high").to_dict()
        assert d["confidence"] == "high"

    def test_confidence_default_in_to_dict(self) -> None:
        assert self._finding().to_dict()["confidence"] == "medium"

    def test_confidence_from_dict_roundtrip(self) -> None:
        f = self._finding(confidence="low")
        f2 = BinaryFinding.from_dict(f.to_dict())
        assert f2 == f
        assert f2.confidence == "low"

    def test_from_dict_without_confidence_defaults_to_medium(self) -> None:
        # Legacy payloads predating the confidence field must still parse.
        legacy = {
            "cwe_id": "CWE-78",
            "function": "run_cmd",
            "address": "0x40118f",
            "evidence": "tainted command",
        }
        f = BinaryFinding.from_dict(legacy)
        assert f.confidence == "medium"
