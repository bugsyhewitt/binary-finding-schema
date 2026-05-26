# binary-finding-schema

Shared Pydantic schema for binary-analysis findings in the [necromancer suite](https://github.com/bugsyhewitt).

## Overview

`binary-finding-schema` provides the canonical `BinaryFinding` model used across necromancer tools. It captures the common shape of a CWE-aligned vulnerability finding from binary analysis, covering both:

- **angr-backed tools** (e.g. `autopsy`) that produce a taint trace alongside each finding.
- **radare2-backed tools** (e.g. `blight`) that record the dangerous library symbol at the call site.

## Installation

```bash
pip install git+https://github.com/bugsyhewitt/binary-finding-schema
```

## Usage

```python
from binary_finding_schema import BinaryFinding, TaintTrace

# Construct a finding (radare2/static style, with symbol)
f = BinaryFinding(
    cwe_id="CWE-120",
    function="copy_it",
    address="0x40114a",
    evidence="call to strcpy: strcpy copies without a destination size bound",
    symbol="strcpy",
)

# Construct a finding (angr/taint-trace style)
f = BinaryFinding(
    cwe_id="CWE-78",
    function="run_cmd",
    address="0x40118f",
    evidence="call to system() with program input read via fgets()",
    taint_trace=[
        TaintTrace(address="0x401136", description="attacker-controlled input read via fgets()"),
        TaintTrace(address="0x40118f", description="tainted data reaches command sink system()"),
    ],
)

# Serialize
d = f.to_dict()          # canonical dict
j = f.to_json()          # JSON string

# Deserialize
f2 = BinaryFinding.from_dict(d)
f3 = BinaryFinding.from_json(j)
```

## Schema

`BinaryFinding` fields:

| Field | Type | Required | Description |
|---|---|---|---|
| `cwe_id` | `str` | yes | CWE identifier, e.g. `"CWE-78"` |
| `function` | `str` | yes | Name of the function containing the finding |
| `address` | `str` | yes | Hex address of the call/instruction site, e.g. `"0x40114f"` |
| `evidence` | `str` | yes | Human-readable explanation |
| `taint_trace` | `list[TaintTrace]` | no | Program points along the taint path (default: `[]`) |
| `symbol` | `str \| None` | no | Dangerous library symbol (default: `None`) |

`TaintTrace` fields:

| Field | Type | Description |
|---|---|---|
| `address` | `str` | Hex address of the program point |
| `description` | `str` | Human-readable note about this point |

## Running tests

```bash
python3 -m venv /tmp/bfs-venv
/tmp/bfs-venv/bin/pip install -e ".[dev]"
/tmp/bfs-venv/bin/pytest
```
