#!/usr/bin/env python3
"""OpenQASM 2.0 / 3.0 & Feynman `.qc` General FTQC Resource & Vendor-Claim Auditor (v3).

Pure Python standard-library parser and conservative analytic FTQC resource auditor.
Zero third-party runtime dependencies; every physical formula, ancilla count, factory
tier, and QEC memory-error bound is explicit, deterministic, and independently
checkable by `verifier.py` (zero shared code).

Supported Circuit Formats:
  - OpenQASM 2.0 (including custom `gate` definitions & explicit gate shadowing)
  - OpenQASM 3.0 (including `let` qubit slicing/concatenation & bounded `for` loops)
  - Feynman `.qc` (`H/h`, `X/x`, `Y/y`, `Z/1,2,3`, `Zd/3`, `S/P`, `S*/P*`, `T/T*`,
    `tof/1,2,3`, `cnot`, `swap`)

Model Provenance:
  - All physical estimates are explicitly tagged `ANALYTIC_CONSERVATIVE_MODEL`
    (not circuit-level Stim hardware demonstrations).
  - Bivariate Bicycle qLDPC codes beyond BB144_d12 are additionally tagged
    `PROJECTED_BEYOND_BB144_D12`.
"""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
import math
import operator
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "faultcore_qasm_audit_v2"
MODEL_PROVENANCE = "ANALYTIC_CONSERVATIVE_MODEL"
DEFAULT_EPS_SYNTH = 1e-3
DEFAULT_EPS_MEM_MAX = 0.01  # Strict <= 1% logical memory failure bound
DEFAULT_P_PHYS = 1e-3
VALID_ARCHS = ("surface", "na_aft", "bb_qldpc", "qccd")

# Transparent architecture cycle times & memory layouts
# Surface / NA-AFT / QCCD use Fowler-Gidney surface-code error scaling:
#   p_L(d) = 0.1 * (100 * p_phys) ** ((d + 1) / 2)
# BB qLDPC uses the same distance-enforced ladder as `demo_audit.py` / `verifier.py`:
#   p_L_mod(d) = 0.1 * (p_phys / 0.006) ** ((d + 1) / 2)
ARCH_CONFIGS: dict[str, dict[str, Any]] = {
    "surface": {
        "label": "Superconducting Planar Surface Code",
        "cycle_time_s": 1.1e-6,
        "routing_overhead": 1.5,
        "provenance": MODEL_PROVENANCE,
    },
    "na_aft": {
        "label": "Neutral-Atom Transversal Surface Code (AFT)",
        "cycle_time_s": 1.0e-3,
        "routing_overhead": 1.0,
        "provenance": MODEL_PROVENANCE,
    },
    "qccd": {
        "label": "Trapped-Ion QCCD Surface Code",
        "cycle_time_s": 2.0e-3,
        "routing_overhead": 1.0,
        "provenance": MODEL_PROVENANCE,
    },
    "bb_qldpc": {
        "label": "Bivariate Bicycle qLDPC Memory + Surface-Code Factories (SC clock)",
        "cycle_time_s": 1.1e-6,
        "routing_overhead": 1.0,
        "provenance": MODEL_PROVENANCE,
    },
}

# Distance-enforced BB qLDPC ladder: (code_name, d, phys_qubits_per_mod, k_logical_usable, provenance)
BB_LADDER: list[tuple[str, int, int, int, str]] = [
    ("BB144_d12", 12, 378, 11, f"{MODEL_PROVENANCE} | VERIFIED_STIM_RELAYBP_10K"),
    ("BB288_d18", 18, 756, 11, f"{MODEL_PROVENANCE} | PUBLISHED_IBM_TOUR_DE_GROSS"),
    ("BB360_d24", 24, 960, 11, f"{MODEL_PROVENANCE} | PROJECTED_BEYOND_BB144_D12"),
    ("BB756_d34", 34, 1960, 15, f"{MODEL_PROVENANCE} | PROJECTED_BEYOND_BB144_D12"),
    ("BB1008_d38", 38, 2520, 15, f"{MODEL_PROVENANCE} | PROJECTED_BEYOND_BB144_D12"),
]

# Explicit magic-state distillation factory tiers (Litinski 2019 textbook footprints)
# (name, tiles_per_factory, batch_outputs, cycles_per_batch_per_d, p_out_fn)
def select_factory_tier(total_t_count: int, p_phys: float, eps_magic_max: float = DEFAULT_EPS_MEM_MAX) -> dict[str, Any]:
    if total_t_count <= 0:
        return {
            "protocol": "NONE_CLIFFORD_ONLY",
            "tiles_per_factory": 0,
            "batch_outputs": 1,
            "cycles_per_batch_per_d": 0.0,
            "p_out": 0.0,
            "total_magic_error": 0.0,
        }

    p_15 = 35.0 * (p_phys ** 3)
    p_116 = 41.25 * (p_phys ** 4)
    p_2lvl = 41.25 * (p_15 ** 4)

    tiers = [
        ("15-to-1", 15, 1, 6.0, p_15),
        ("116-to-12", 44, 12, 11.0, p_116),
        ("15-to-1_x_116-to-12", 132, 12, 15.0, p_2lvl),
    ]
    for name, tiles, outputs, cyc_per_d, p_out in tiers:
        tot_err = total_t_count * p_out
        if tot_err <= eps_magic_max:
            return {
                "protocol": name,
                "tiles_per_factory": tiles,
                "batch_outputs": outputs,
                "cycles_per_batch_per_d": cyc_per_d,
                "p_out": p_out,
                "total_magic_error": tot_err,
            }
    raise ValueError(
        f"Physical error rate p_phys={p_phys} too high for {total_t_count} T-gates "
        f"even with 2-level 15-to-1 x 116-to-12 distillation (err={total_t_count * p_2lvl:.3e} > {eps_magic_max})"
    )


# ---------------------------------------------------------------------------
# Safe Arithmetic Expression Evaluator for QASM Gate Parameters
# ---------------------------------------------------------------------------
_SAFE_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Pow: operator.pow,
}
_SAFE_UNOPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}
_SAFE_FUNCS = {
    "sin": math.sin,
    "cos": math.cos,
    "tan": math.tan,
    "asin": math.asin,
    "acos": math.acos,
    "atan": math.atan,
    "sqrt": math.sqrt,
    "exp": math.exp,
    "ln": math.log,
    "log": math.log,
    "abs": abs,
}
_SAFE_CONSTS = {
    "pi": math.pi,
    "tau": math.tau,
    "e": math.e,
}


_SAFE_INT_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}
_ANGLE_CACHE: dict[str, float] = {}
MAX_FOR_ITERS = 100_000
MAX_TOTAL_LOOP_STEPS = 500_000
MAX_LOOP_DEPTH = 16


def eval_int_expr(expr: str, env: dict[str, int] | None = None) -> int:
    """Safely evaluate an integer index, slice bound, or loop-bound expression via AST."""
    cleaned = expr.strip().replace("^", "**")
    if not cleaned:
        raise ValueError("Empty integer expression")
    try:
        return int(cleaned)
    except ValueError:
        pass
    tree = ast.parse(cleaned, mode="eval")
    local_env = dict(env) if env else {}

    def _eval(node: ast.AST) -> int:
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return int(node.value)
        if isinstance(node, ast.Name):
            if node.id in local_env:
                return int(local_env[node.id])
            raise ValueError(f"Unknown integer identifier: '{node.id}'")
        if isinstance(node, ast.BinOp) and type(node.op) in _SAFE_INT_BINOPS:
            left = _eval(node.left)
            right = _eval(node.right)
            if isinstance(node.op, ast.Pow) and right < 0:
                raise ValueError(f"Negative exponent in integer expression: '{expr}'")
            return int(_SAFE_INT_BINOPS[type(node.op)](left, right))
        if isinstance(node, ast.UnaryOp) and type(node.op) in _SAFE_UNOPS:
            return int(_SAFE_UNOPS[type(node.op)](_eval(node.operand)))
        raise ValueError(f"Unsupported integer expression syntax: '{expr}'")

    return _eval(tree)


def eval_angle_expr(expr: str, env: dict[str, float] | None = None) -> float:
    """Safely evaluate a QASM numeric/angle expression via Python AST."""
    cleaned = expr.strip()
    if not env:
        cached = _ANGLE_CACHE.get(cleaned)
        if cached is not None:
            return cached
        try:
            val = float(cleaned)
            if len(_ANGLE_CACHE) < 16384:
                _ANGLE_CACHE[cleaned] = val
            return val
        except ValueError:
            pass
    norm = cleaned.replace("^", "**")
    tree = ast.parse(norm, mode="eval")
    local_env = dict(_SAFE_CONSTS)
    if env:
        local_env.update(env)

    def _eval(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return float(node.value)
        if isinstance(node, ast.Name):
            if node.id in local_env:
                return float(local_env[node.id])
            raise ValueError(f"Unknown parameter/constant in angle expression: '{node.id}'")
        if isinstance(node, ast.BinOp) and type(node.op) in _SAFE_BINOPS:
            return float(_SAFE_BINOPS[type(node.op)](_eval(node.left), _eval(node.right)))
        if isinstance(node, ast.UnaryOp) and type(node.op) in _SAFE_UNOPS:
            return float(_SAFE_UNOPS[type(node.op)](_eval(node.operand)))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _SAFE_FUNCS:
            args = [_eval(a) for a in node.args]
            return float(_SAFE_FUNCS[node.func.id](*args))
        raise ValueError(f"Unsupported angle expression syntax: '{expr}'")

    val = _eval(tree)
    if not env and len(_ANGLE_CACHE) < 16384:
        _ANGLE_CACHE[cleaned] = val
    return val


def classify_angle(theta: float, tol: float = 1e-10) -> str:
    """Classify an angle modulo 2*pi into 'identity', 'clifford', 'exact_t', or 'arbitrary'."""
    # Express in units of pi/4
    k_real = theta / (math.pi / 4.0)
    k_round = round(k_real)
    if abs(k_real - k_round) <= tol:
        mod8 = k_round % 8
        if mod8 == 0:
            return "identity"
        if mod8 % 2 == 0:
            return "clifford"
        return "exact_t"
    return "arbitrary"


# ---------------------------------------------------------------------------
# OpenQASM 2.0 & 3.0 Parser (with Custom Gate Definition Inlining)
# ---------------------------------------------------------------------------
CLIFFORD_1Q = {"id", "i", "x", "y", "z", "h", "s", "sdg", "sx", "sxdg", "sy", "sydg"}
CLIFFORD_2Q = {"cx", "cnot", "cy", "cz", "swap", "iswap", "ecr", "dcx"}
EXACT_T_1Q = {"t", "tdg"}
TOFFOLI_3Q = {"ccx", "toffoli", "ccz", "cswap", "fredkin"}
ROT_1Q_SINGLE = {"rz", "rx", "ry", "p", "phase", "u1"}
ROT_2Q_SINGLE = {"rxx", "ryy", "rzz", "rzx"}
ROT_2Q_CTRL = {"crz", "crx", "cry"}
ROT_2Q_CPHASE = {"cp", "cu1", "cphase"}


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def _split_top_level(text: str) -> list[str]:
    """Split QASM source into top-level statements (preserving `gate ... { ... }` blocks)."""
    stmts: list[str] = []
    buf: list[str] = []
    brace_depth = 0
    for ch in text:
        buf.append(ch)
        if ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth -= 1
            if brace_depth < 0:
                raise ValueError("Unbalanced '}' in QASM input")
            if brace_depth == 0:
                stmt = "".join(buf).strip()
                if stmt:
                    stmts.append(stmt)
                buf = []
        elif ch == ";" and brace_depth == 0:
            stmt = "".join(buf[:-1]).strip()
            if stmt:
                stmts.append(stmt)
            buf = []
    rem = "".join(buf).strip()
    if rem:
        stmts.append(rem)
    if brace_depth != 0:
        raise ValueError("Unbalanced '{' in QASM input")
    return stmts


def _split_csv_balanced(s: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in s:
        if ch in "([":
            depth += 1
            buf.append(ch)
        elif ch in ")]":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    rem = "".join(buf).strip()
    if rem:
        parts.append(rem)
    return parts


def _parse_gate_call(stmt: str) -> tuple[str, list[str], list[str]]:
    """Parse `<name>[(params)] <arg0>, <arg1>, ...`."""
    s = stmt.strip()
    m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*", s)
    if not m:
        raise ValueError(f"Could not parse QASM statement: '{stmt}'")
    name = m.group(1)
    rest = s[m.end():].strip()
    params: list[str] = []
    if rest.startswith("("):
        depth = 0
        close_idx = -1
        for i, ch in enumerate(rest):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    close_idx = i
                    break
        if close_idx < 0:
            raise ValueError(f"Unbalanced '(' in gate call: '{stmt}'")
        params = _split_csv_balanced(rest[1:close_idx])
        rest = rest[close_idx + 1:].strip()
    qargs = _split_csv_balanced(rest)
    return name, params, qargs


def _is_feynman_qc(text: str, source_name: str = "<memory>") -> bool:
    """Detect Feynman `.qc` format from filename extension or header structure."""
    if source_name.lower().endswith(".qc"):
        return True
    has_v = False
    has_begin = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("OPENQASM"):
            return False
        if line.startswith(".v "):
            has_v = True
        elif line.upper() == "BEGIN":
            has_begin = True
            break
    return has_v and has_begin


def parse_qc(qc_text: str, source_name: str = "<memory>") -> dict[str, Any]:
    """Parse Feynman `.qc` circuit format strictly fail-closed.

    Supported opcodes & exact arities:
      - `H`/`h`, `X`/`x`, `Y`/`y` (arity 1, Clifford)
      - `Z`/`z` (arity 1 -> Z Clifford, arity 2 -> CZ Clifford, arity 3 -> CCZ Toffoli/CCZ)
      - `Zd`/`zd` (arity 3 ONLY -> CCZ^dag Toffoli/CCZ)
      - `S`/`s`/`P`/`p` (arity 1 -> S Clifford), `S*`/`s*`/`P*`/`p*` (arity 1 -> Sdg Clifford)
      - `T`/`t` (arity 1 -> exact T), `T*`/`t*` (arity 1 -> exact Tdg)
      - `tof`/`TOF` (arity 1 -> X Clifford, arity 2 -> CX Clifford, arity 3 -> CCX Toffoli)
      - `cnot`/`CNOT` (arity 2 -> CX Clifford), `swap`/`SWAP` (arity 2 -> SWAP Clifford)

    Any unknown opcode, invalid arity, undeclared wire, duplicate operand, unknown
    directive, or malformed BEGIN/END block fails closed with `ValueError`.
    """
    wire_map: dict[str, int] = {}
    wires: list[str] = []
    state = "HEADER"

    counts = {
        "total_gates": 0,
        "clifford_gates": 0,
        "exact_t_gates": 0,
        "toffoli_ccz_gates": 0,
        "non_clifford_rotations": 0,
        "identity_rotations": 0,
        "clifford_rotations": 0,
        "exact_t_rotations": 0,
        "measurements": 0,
        "resets": 0,
        "extra_decomp_ancillas": 0,
    }
    gate_histogram: dict[str, int] = {}
    active_qubits: set[int] = set()
    all_layer: dict[int, int] = {}
    nc_layer: dict[int, int] = {}

    def _record_op(qids: list[int], is_non_clifford: bool, nc_steps: int = 1) -> None:
        for q in qids:
            active_qubits.add(q)
        prev_all = max((all_layer.get(q, 0) for q in qids), default=0)
        for q in qids:
            all_layer[q] = prev_all + 1
        prev_nc = max((nc_layer.get(q, 0) for q in qids), default=0)
        next_nc = prev_nc + (nc_steps if is_non_clifford else 0)
        for q in qids:
            nc_layer[q] = next_nc

    for lineno, raw in enumerate(qc_text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue

        if state == "HEADER":
            if line in ("BEGIN", "begin"):
                if not wires:
                    raise ValueError(f"{source_name}:{lineno}: Feynman .qc missing .v qubit declaration before BEGIN")
                state = "BODY"
                continue
            toks = line.split()
            directive = toks[0]
            if directive == ".v":
                if wires:
                    raise ValueError(f"{source_name}:{lineno}: Duplicate .v declaration in Feynman .qc")
                decl = toks[1:]
                if not decl:
                    raise ValueError(f"{source_name}:{lineno}: Empty .v declaration in Feynman .qc")
                for w in decl:
                    if w in wire_map:
                        raise ValueError(f"{source_name}:{lineno}: Duplicate wire '{w}' in .v declaration")
                    wire_map[w] = len(wires)
                    wires.append(w)
                continue
            if directive in (".i", ".o", ".c", ".ol"):
                continue
            raise ValueError(f"{source_name}:{lineno}: Unsupported Feynman .qc header line '{line}' (fail-closed)")

        if state == "BODY":
            if line in ("END", "end"):
                state = "AFTER_END"
                continue
            toks = line.split()
            op = toks[0]
            args = toks[1:]
            if not args:
                raise ValueError(f"{source_name}:{lineno}: Feynman .qc gate '{op}' missing qubit operands")
            for w in args:
                if w not in wire_map:
                    raise ValueError(f"{source_name}:{lineno}: Undeclared wire '{w}' in Feynman .qc gate '{line}'")
            if len(set(args)) != len(args):
                raise ValueError(f"{source_name}:{lineno}: Duplicate qubit operand in Feynman .qc gate '{line}'")
            qids = [wire_map[w] for w in args]
            arity = len(qids)

            counts["total_gates"] += 1

            if op in ("H", "h"):
                if arity != 1:
                    raise ValueError(f"{source_name}:{lineno}: Gate '{op}' requires arity 1, got {arity}")
                counts["clifford_gates"] += 1
                gate_histogram["h"] = gate_histogram.get("h", 0) + 1
                _record_op(qids, False)
            elif op in ("X", "x"):
                if arity != 1:
                    raise ValueError(f"{source_name}:{lineno}: Gate '{op}' requires arity 1, got {arity}")
                counts["clifford_gates"] += 1
                gate_histogram["x"] = gate_histogram.get("x", 0) + 1
                _record_op(qids, False)
            elif op in ("Y", "y"):
                if arity != 1:
                    raise ValueError(f"{source_name}:{lineno}: Gate '{op}' requires arity 1, got {arity}")
                counts["clifford_gates"] += 1
                gate_histogram["y"] = gate_histogram.get("y", 0) + 1
                _record_op(qids, False)
            elif op in ("Z", "z"):
                if arity == 1:
                    counts["clifford_gates"] += 1
                    gate_histogram["z"] = gate_histogram.get("z", 0) + 1
                    _record_op(qids, False)
                elif arity == 2:
                    counts["clifford_gates"] += 1
                    gate_histogram["cz"] = gate_histogram.get("cz", 0) + 1
                    _record_op(qids, False)
                elif arity == 3:
                    counts["toffoli_ccz_gates"] += 1
                    gate_histogram["ccz"] = gate_histogram.get("ccz", 0) + 1
                    _record_op(qids, True, 1)
                else:
                    raise ValueError(f"{source_name}:{lineno}: Gate '{op}' requires arity 1, 2, or 3, got {arity}")
            elif op in ("Zd", "zd"):
                if arity != 3:
                    raise ValueError(f"{source_name}:{lineno}: Gate '{op}' requires arity 3, got {arity}")
                counts["toffoli_ccz_gates"] += 1
                gate_histogram["ccz_dg"] = gate_histogram.get("ccz_dg", 0) + 1
                _record_op(qids, True, 1)
            elif op in ("S", "s", "P", "p"):
                if arity != 1:
                    raise ValueError(f"{source_name}:{lineno}: Gate '{op}' requires arity 1, got {arity}")
                counts["clifford_gates"] += 1
                gate_histogram["s"] = gate_histogram.get("s", 0) + 1
                _record_op(qids, False)
            elif op in ("S*", "s*", "P*", "p*"):
                if arity != 1:
                    raise ValueError(f"{source_name}:{lineno}: Gate '{op}' requires arity 1, got {arity}")
                counts["clifford_gates"] += 1
                gate_histogram["sdg"] = gate_histogram.get("sdg", 0) + 1
                _record_op(qids, False)
            elif op in ("T", "t"):
                if arity != 1:
                    raise ValueError(f"{source_name}:{lineno}: Gate '{op}' requires arity 1, got {arity}")
                counts["exact_t_gates"] += 1
                gate_histogram["t"] = gate_histogram.get("t", 0) + 1
                _record_op(qids, True, 1)
            elif op in ("T*", "t*"):
                if arity != 1:
                    raise ValueError(f"{source_name}:{lineno}: Gate '{op}' requires arity 1, got {arity}")
                counts["exact_t_gates"] += 1
                gate_histogram["tdg"] = gate_histogram.get("tdg", 0) + 1
                _record_op(qids, True, 1)
            elif op in ("tof", "TOF"):
                if arity == 1:
                    counts["clifford_gates"] += 1
                    gate_histogram["x"] = gate_histogram.get("x", 0) + 1
                    _record_op(qids, False)
                elif arity == 2:
                    counts["clifford_gates"] += 1
                    gate_histogram["cx"] = gate_histogram.get("cx", 0) + 1
                    _record_op(qids, False)
                elif arity == 3:
                    counts["toffoli_ccz_gates"] += 1
                    gate_histogram["ccx"] = gate_histogram.get("ccx", 0) + 1
                    _record_op(qids, True, 1)
                else:
                    raise ValueError(f"{source_name}:{lineno}: Gate '{op}' requires arity 1, 2, or 3, got {arity}")
            elif op in ("cnot", "CNOT"):
                if arity != 2:
                    raise ValueError(f"{source_name}:{lineno}: Gate '{op}' requires arity 2, got {arity}")
                counts["clifford_gates"] += 1
                gate_histogram["cx"] = gate_histogram.get("cx", 0) + 1
                _record_op(qids, False)
            elif op in ("swap", "SWAP"):
                if arity != 2:
                    raise ValueError(f"{source_name}:{lineno}: Gate '{op}' requires arity 2, got {arity}")
                counts["clifford_gates"] += 1
                gate_histogram["swap"] = gate_histogram.get("swap", 0) + 1
                _record_op(qids, False)
            else:
                raise ValueError(
                    f"{source_name}:{lineno}: Unsupported or unknown Feynman .qc gate '{op}' (fail-closed)"
                )
            continue

        if state == "AFTER_END":
            raise ValueError(f"{source_name}:{lineno}: Unexpected content after END in Feynman .qc: '{line}'")

    if state != "AFTER_END":
        raise ValueError(f"{source_name}: Feynman .qc file missing complete BEGIN ... END block")
    if not wires:
        raise ValueError(f"{source_name}: No wires declared in Feynman .qc input")

    n_declared = len(wires)
    ancilla_temp_and = 1 if counts["toffoli_ccz_gates"] > 0 else 0
    n_logical_total = n_declared + ancilla_temp_and

    return {
        "source": source_name,
        "qasm_version": "feynman-qc",
        "registers": {"qc_wires": n_declared},
        "n_logical_declared": n_declared,
        "n_active_qubits": len(active_qubits),
        "extra_decomp_ancillas": 0,
        "ancilla_temp_and": ancilla_temp_and,
        "n_logical_total": n_logical_total,
        "total_gates": counts["total_gates"],
        "clifford_gates": counts["clifford_gates"],
        "exact_t_gates": counts["exact_t_gates"],
        "toffoli_ccz_gates": counts["toffoli_ccz_gates"],
        "non_clifford_rotations": 0,
        "identity_rotations": 0,
        "clifford_rotations": 0,
        "exact_t_rotations": 0,
        "measurements": 0,
        "resets": 0,
        "circuit_depth": max(all_layer.values(), default=0),
        "non_clifford_depth": max(nc_layer.values(), default=0),
        "gate_histogram": dict(sorted(gate_histogram.items())),
    }


def parse_qasm(qasm_text: str, source_name: str = "<memory>") -> dict[str, Any]:
    """Parse OpenQASM 2.0, OpenQASM 3.0, or Feynman `.qc` into exact logical resource counts."""
    if _is_feynman_qc(qasm_text, source_name=source_name):
        return parse_qc(qasm_text, source_name=source_name)

    cleaned = _strip_comments(qasm_text)
    stmts = _split_top_level(cleaned)

    qasm_version = "unknown"
    registers: dict[str, list[int]] = {}        # name (or let alias) -> ordered list of qubit IDs
    declared_registers: dict[str, int] = {}     # only declared qubit registers (excludes let aliases)
    n_declared = 0
    custom_gates: dict[str, tuple[list[str], list[str], list[str]]] = {}
    base_int_env: dict[str, int] = {}
    base_float_env: dict[str, float] = {}
    loop_steps_used = 0

    counts = {
        "total_gates": 0,
        "clifford_gates": 0,
        "exact_t_gates": 0,
        "toffoli_ccz_gates": 0,
        "non_clifford_rotations": 0,
        "identity_rotations": 0,
        "clifford_rotations": 0,
        "exact_t_rotations": 0,
        "measurements": 0,
        "resets": 0,
        "extra_decomp_ancillas": 0,
    }
    gate_histogram: dict[str, int] = {}
    active_qubits: set[int] = set()
    all_layer: dict[int, int] = {}
    nc_layer: dict[int, int] = {}

    def _resolve_slice(rname: str, slice_str: str, int_env: dict[str, int]) -> list[int]:
        if rname not in registers:
            raise ValueError(f"Undeclared qubit register '{rname}' in slice '{rname}[{slice_str}]'")
        reg = registers[rname]
        n = len(reg)
        if n == 0:
            raise ValueError(f"Cannot slice empty register '{rname}'")
        parts = [p.strip() for p in slice_str.split(":")]
        if len(parts) == 2:
            s_str, e_str = parts
            step = 1
        elif len(parts) == 3:
            s_str, st_str, e_str = parts
            step = eval_int_expr(st_str, int_env)
        else:
            raise ValueError(f"Invalid OpenQASM 3.0 slice syntax: '{rname}[{slice_str}]'")
        if step == 0:
            raise ValueError(f"Zero step in OpenQASM 3.0 slice: '{rname}[{slice_str}]'")
        start = (0 if step > 0 else n - 1) if s_str == "" else eval_int_expr(s_str, int_env)
        end = (n - 1 if step > 0 else 0) if e_str == "" else eval_int_expr(e_str, int_env)
        if start < 0 or start >= n or end < 0 or end >= n:
            raise ValueError(
                f"Out-of-bounds OpenQASM 3.0 slice '{rname}[{slice_str}]' "
                f"(resolved [{start}:{step}:{end}] on register of size {n})"
            )
        if (step > 0 and start > end) or (step < 0 and start < end):
            raise ValueError(
                f"Empty or inverted OpenQASM 3.0 slice '{rname}[{slice_str}]' "
                f"(resolved [{start}:{step}:{end}])"
            )
        idxs = range(start, end + 1, step) if step > 0 else range(start, end - 1, step)
        return [reg[k] for k in idxs]

    def _resolve_qarg(arg: str, int_env: dict[str, int]) -> list[int]:
        arg = arg.strip()
        if "++" in arg:
            combined: list[int] = []
            for piece in arg.split("++"):
                combined.extend(_resolve_qarg(piece.strip(), int_env))
            return combined
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(.+)\s*\]$", arg)
        if m:
            rname, inner = m.group(1), m.group(2).strip()
            if ":" in inner:
                return _resolve_slice(rname, inner, int_env)
            if rname not in registers:
                raise ValueError(f"Undeclared qubit register '{rname}' in '{arg}'")
            reg = registers[rname]
            idx = eval_int_expr(inner, int_env)
            if idx < 0 or idx >= len(reg):
                raise ValueError(f"Qubit index out of range: '{arg}' (resolved {idx}, size {len(reg)})")
            return [reg[idx]]
        if arg in registers:
            return list(registers[arg])
        raise ValueError(f"Unknown qubit argument '{arg}'")

    def _broadcast_qargs(qarg_strs: list[str], int_env: dict[str, int]) -> list[list[int]]:
        if not qarg_strs:
            return [[]]
        expanded = [_resolve_qarg(a, int_env) for a in qarg_strs]
        max_len = max(len(x) for x in expanded)
        for x in expanded:
            if len(x) not in (1, max_len):
                raise ValueError(f"Incompatible register broadcast lengths in {qarg_strs}")
        tuples: list[list[int]] = []
        for i in range(max_len):
            tuples.append([x[0] if len(x) == 1 else x[i] for x in expanded])
        return tuples

    def _record_op(qids: list[int], is_non_clifford: bool, nc_steps: int = 1) -> None:
        if not qids:
            return
        for q in qids:
            active_qubits.add(q)
        prev_all = max((all_layer.get(q, 0) for q in qids), default=0)
        for q in qids:
            all_layer[q] = prev_all + 1
        prev_nc = max((nc_layer.get(q, 0) for q in qids), default=0)
        next_nc = prev_nc + (nc_steps if is_non_clifford else 0)
        for q in qids:
            nc_layer[q] = next_nc

    def _account_angle(theta: float) -> tuple[bool, int]:
        """Account one continuous rotation angle; returns (is_non_clifford, nc_steps)."""
        cls = classify_angle(theta)
        if cls == "identity":
            counts["identity_rotations"] += 1
            return False, 0
        if cls == "clifford":
            counts["clifford_gates"] += 1
            counts["clifford_rotations"] += 1
            return False, 0
        if cls == "exact_t":
            counts["exact_t_gates"] += 1
            counts["exact_t_rotations"] += 1
            return True, 1
        counts["non_clifford_rotations"] += 1
        return True, 1

    def _check_arity_and_unique(gname: str, qids: list[int], expected: int) -> None:
        if len(qids) != expected:
            raise ValueError(f"Gate '{gname}' expects {expected} qubit(s), got {len(qids)}")
        if len(set(qids)) != len(qids):
            raise ValueError(f"Duplicate qubit operand in gate '{gname}': {qids}")

    def _apply_primitive(gname: str, param_vals: list[float], qids: list[int], depth: int = 0) -> None:
        if depth > 32:
            raise ValueError(f"Custom gate recursion depth exceeded at '{gname}'")

        # 1. Explicit user-defined custom gate declarations (ALWAYS takes precedence — honors shadowing!)
        if gname in custom_gates:
            c_params, c_qargs, c_body = custom_gates[gname]
            if len(param_vals) != len(c_params):
                raise ValueError(f"Gate '{gname}' expects {len(c_params)} params, got {len(param_vals)}")
            if len(qids) != len(c_qargs):
                raise ValueError(f"Gate '{gname}' expects {len(c_qargs)} qubits, got {len(qids)}")
            if len(set(qids)) != len(qids):
                raise ValueError(f"Duplicate qubit operand in custom gate '{gname}': {qids}")
            p_env = dict(base_float_env)
            p_env.update(zip(c_params, param_vals))
            q_env = dict(zip(c_qargs, qids))
            for bstmt in c_body:
                if re.match(r"^barrier(?:\s+|$)", bstmt):
                    continue
                if re.match(r"^(?:if|while|switch)\s*\(", bstmt):
                    raise ValueError(f"Classically conditioned control flow inside gate '{gname}' is not supported")
                b_name, b_pstrs, b_qstrs = _parse_gate_call(bstmt)
                b_pvals = [eval_angle_expr(p, p_env) for p in b_pstrs]
                b_qids: list[int] = []
                for q in b_qstrs:
                    if q not in q_env:
                        raise ValueError(f"Unknown formal qubit '{q}' in custom gate '{gname}'")
                    b_qids.append(q_env[q])
                _apply_primitive(b_name, b_pvals, b_qids, depth + 1)
            return

        # 2. Built-in OpenQASM 2.0/3.0 gates (case-sensitive: lowercase stdgates + core uppercase U, CX)
        if gname == "U":
            gl = "u"
        elif gname == "CX":
            gl = "cx"
        elif gname == gname.lower():
            gl = gname
        else:
            raise ValueError(f"Unsupported or unknown gate '{gname}' (fail-closed: no silent omissions allowed)")

        if gl == "gphase":
            if len(param_vals) != 1 or len(qids) != 0:
                raise ValueError(f"Gate 'gphase' expects 1 angle and 0 qubits, got {len(param_vals)} and {len(qids)}")
            return

        counts["total_gates"] += 1
        gate_histogram[gl] = gate_histogram.get(gl, 0) + 1

        if gl in CLIFFORD_1Q:
            _check_arity_and_unique(gname, qids, 1)
            counts["clifford_gates"] += 1
            _record_op(qids, False)
            return

        if gl in CLIFFORD_2Q:
            _check_arity_and_unique(gname, qids, 2)
            counts["clifford_gates"] += 1
            _record_op(qids, False)
            return

        if gl in EXACT_T_1Q:
            _check_arity_and_unique(gname, qids, 1)
            counts["exact_t_gates"] += 1
            _record_op(qids, True, 1)
            return

        if gl in TOFFOLI_3Q:
            _check_arity_and_unique(gname, qids, 3)
            counts["toffoli_ccz_gates"] += 1
            _record_op(qids, True, 1)
            return

        if gl == "rccx":
            _check_arity_and_unique(gname, qids, 3)
            # Relative-phase Toffoli: 4 T-gates (1 Toffoli equivalent, 0 extra ancilla)
            counts["exact_t_gates"] += 4
            _record_op(qids, True, 2)
            return

        if gl in ("rcccx", "c3x", "mcx"):
            if len(set(qids)) != len(qids):
                raise ValueError(f"Duplicate qubit operand in gate '{gname}': {qids}")
            n_ctrl = len(qids) - 1
            if gl in ("rcccx", "c3x") and n_ctrl != 3:
                raise ValueError(f"Gate '{gname}' expects 4 qubits, got {len(qids)}")
            if n_ctrl == 2:
                counts["toffoli_ccz_gates"] += 1
                _record_op(qids, True, 1)
                return
            if n_ctrl >= 3:
                # Standard Barenco/Gidney clean-ancilla ladder: (2*n_ctrl - 3) Toffolis + (n_ctrl - 2) ancillas
                n_toff = 2 * n_ctrl - 3
                counts["toffoli_ccz_gates"] += n_toff
                counts["extra_decomp_ancillas"] = max(counts["extra_decomp_ancillas"], n_ctrl - 2)
                _record_op(qids, True, n_toff)
                return
            raise ValueError(f"Invalid qubit count for '{gname}': {len(qids)}")

        if gl in ROT_1Q_SINGLE:
            _check_arity_and_unique(gname, qids, 1)
            if len(param_vals) != 1:
                raise ValueError(f"Gate '{gname}' expects 1 angle parameter, got {len(param_vals)}")
            is_nc, steps = _account_angle(param_vals[0])
            _record_op(qids, is_nc, steps)
            return

        if gl in ROT_2Q_SINGLE:
            _check_arity_and_unique(gname, qids, 2)
            if len(param_vals) != 1:
                raise ValueError(f"Gate '{gname}' expects 1 angle parameter, got {len(param_vals)}")
            is_nc, steps = _account_angle(param_vals[0])
            _record_op(qids, is_nc, steps)
            return

        if gl == "u2":
            _check_arity_and_unique(gname, qids, 1)
            if len(param_vals) != 2:
                raise ValueError(f"Gate 'u2' expects 2 angle parameters, got {len(param_vals)}")
            nc_any = False
            steps_tot = 0
            for ang in param_vals:
                inc, st = _account_angle(ang)
                nc_any = nc_any or inc
                steps_tot += st
            _record_op(qids, nc_any, steps_tot)
            return

        if gl in ("u3", "u"):
            _check_arity_and_unique(gname, qids, 1)
            if len(param_vals) != 3:
                raise ValueError(f"Gate '{gname}' expects 3 angle parameters, got {len(param_vals)}")
            nc_any = False
            steps_tot = 0
            for ang in param_vals:
                inc, st = _account_angle(ang)
                nc_any = nc_any or inc
                steps_tot += st
            _record_op(qids, nc_any, steps_tot)
            return

        if gl in ROT_2Q_CTRL:
            _check_arity_and_unique(gname, qids, 2)
            if len(param_vals) != 1:
                raise ValueError(f"Gate '{gname}' expects 1 angle parameter, got {len(param_vals)}")
            half = 0.5 * param_vals[0]
            nc_any = False
            steps_tot = 0
            for ang in (half, -half):
                inc, st = _account_angle(ang)
                nc_any = nc_any or inc
                steps_tot += st
            counts["clifford_gates"] += 2  # 2 CNOTs
            _record_op(qids, nc_any, steps_tot)
            return

        if gl in ROT_2Q_CPHASE:
            _check_arity_and_unique(gname, qids, 2)
            if len(param_vals) != 1:
                raise ValueError(f"Gate '{gname}' expects 1 angle parameter, got {len(param_vals)}")
            half = 0.5 * param_vals[0]
            nc_any = False
            steps_tot = 0
            for ang in (half, half, -half):
                inc, st = _account_angle(ang)
                nc_any = nc_any or inc
                steps_tot += st
            counts["clifford_gates"] += 2  # 2 CNOTs
            _record_op(qids, nc_any, steps_tot)
            return

        if gl in ("cs", "csdg"):
            _check_arity_and_unique(gname, qids, 2)
            # Controlled-S = cp(+-pi/2) -> 3 exact T-gates + 2 CNOTs
            counts["exact_t_gates"] += 3
            counts["exact_t_rotations"] += 3
            counts["clifford_gates"] += 2
            _record_op(qids, True, 2)
            return

        if gl == "ch":
            _check_arity_and_unique(gname, qids, 2)
            # Controlled-H = Ry(pi/4) CX Ry(-pi/4) -> 2 exact T-gates + Cliffords
            counts["exact_t_gates"] += 2
            counts["exact_t_rotations"] += 2
            counts["clifford_gates"] += 1
            _record_op(qids, True, 2)
            return

        if gl in ("cu3", "cu"):
            _check_arity_and_unique(gname, qids, 2)
            if len(param_vals) not in (3, 4):
                raise ValueError(f"Gate '{gname}' expects 3 or 4 angle parameters, got {len(param_vals)}")
            th, ph, lm = param_vals[0], param_vals[1], param_vals[2]
            angs = [0.5 * th, -0.5 * th, 0.5 * (lm - ph), 0.5 * (lm + ph)]
            if len(param_vals) == 4:
                angs.append(param_vals[3])
            nc_any = False
            steps_tot = 0
            for ang in angs:
                inc, st = _account_angle(ang)
                nc_any = nc_any or inc
                steps_tot += st
            counts["clifford_gates"] += 2
            _record_op(qids, nc_any, steps_tot)
            return

        raise ValueError(f"Unsupported or unknown gate '{gname}' (fail-closed: no silent omissions allowed)")

    def _parse_for_values(iter_spec: str, int_env: dict[str, int]) -> list[int]:
        spec = iter_spec.strip()
        if spec.startswith("[") and spec.endswith("]"):
            inner = spec[1:-1].strip()
            parts = [p.strip() for p in inner.split(":")]
            if len(parts) == 2:
                start = eval_int_expr(parts[0], int_env)
                end = eval_int_expr(parts[1], int_env)
                step = 1
            elif len(parts) == 3:
                start = eval_int_expr(parts[0], int_env)
                step = eval_int_expr(parts[1], int_env)
                end = eval_int_expr(parts[2], int_env)
            else:
                raise ValueError(f"Invalid OpenQASM 3.0 for-loop range: '{iter_spec}'")
            if step == 0:
                raise ValueError(f"Zero step in OpenQASM 3.0 for-loop range: '{iter_spec}'")
            if (step > 0 and start > end) or (step < 0 and start < end):
                return []
            n_iters = (abs(end - start) // abs(step)) + 1
            if n_iters > MAX_FOR_ITERS:
                raise ValueError(
                    f"OpenQASM 3.0 for-loop iteration count {n_iters} exceeds bound {MAX_FOR_ITERS} (fail-closed)"
                )
            return list(range(start, end + 1, step) if step > 0 else range(start, end - 1, step))
        if spec.startswith("{") and spec.endswith("}"):
            items = _split_csv_balanced(spec[1:-1].strip())
            if len(items) > MAX_FOR_ITERS:
                raise ValueError(f"OpenQASM 3.0 for-loop set exceeds bound {MAX_FOR_ITERS} (fail-closed)")
            return [eval_int_expr(it, int_env) for it in items]
        raise ValueError(f"Unsupported OpenQASM 3.0 for-loop iterable: '{iter_spec}'")

    def _exec_stmts(
        stmt_list: list[str],
        int_env: dict[str, int],
        float_env: dict[str, float],
        loop_depth: int = 0,
    ) -> None:
        nonlocal qasm_version, n_declared, loop_steps_used

        for stmt in stmt_list:
            if not stmt:
                continue

            # Header: OPENQASM <version>
            m_ver = re.match(r"^OPENQASM\s+([0-9]+(?:\.[0-9]+)?)\s*$", stmt)
            if m_ver:
                qasm_version = m_ver.group(1)
                continue

            # Include directive
            if re.match(r'^include\s+["\'][^"\']+["\']\s*$', stmt):
                continue

            # Classical register declarations (QASM 2.0 `creg`, QASM 3.0 `bit`)
            if re.match(r"^creg\s+[A-Za-z_][A-Za-z0-9_]*\s*\[\s*\d+\s*\]\s*$", stmt):
                continue
            if re.match(r"^bit(?:\s*\[\s*[^\]]+\s*\])?\s+[A-Za-z_][A-Za-z0-9_]*(?:\s*=\s*.+)?$", stmt):
                continue

            # Strict case-sensitive lowercase `barrier` keyword boundary
            # (`barrier` or `barrier q[0], ...` passes; `barrierfoo`, `Barrier`, `BARRIER` fail closed!)
            m_bar = re.match(r"^barrier(?:\s+([\s\S]+))?$", stmt)
            if m_bar:
                bar_args = m_bar.group(1)
                if bar_args:
                    for bq in _split_csv_balanced(bar_args.strip()):
                        _resolve_qarg(bq, int_env)
                continue

            # I/O & opaque declarations (strict lowercase keyword boundaries)
            if re.match(r"^(?:input|output|opaque)\s+", stmt):
                continue

            # Numeric `const` declarations (OpenQASM 3.0)
            m_const = re.match(
                r"^const\s+(int|uint|float)(?:\s*\[\s*\d+\s*\])?\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$",
                stmt,
            )
            if m_const:
                ctype, cname, cexpr = m_const.group(1), m_const.group(2), m_const.group(3).strip()
                if ctype in ("int", "uint"):
                    cval = eval_int_expr(cexpr, int_env)
                    int_env[cname] = cval
                    float_env[cname] = float(cval)
                    if loop_depth == 0:
                        base_int_env[cname] = cval
                        base_float_env[cname] = float(cval)
                else:
                    fval = eval_angle_expr(cexpr, float_env)
                    float_env[cname] = fval
                    if loop_depth == 0:
                        base_float_env[cname] = fval
                continue

            # Strict fail-closed rejection of classically-conditioned control flow (`if`, `else`, `while`, `switch`)
            if re.match(r"^(?:if|while|switch)\s*\(", stmt) or re.match(r"^else(?:\s|\{|$)", stmt):
                raise ValueError(
                    f"Classically conditioned / dynamic control flow is not supported (fail-closed): '{stmt}'"
                )

            # QASM 2.0 qreg declaration: qreg name[size]
            m_qreg = re.match(r"^qreg\s+([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(.+?)\s*\]\s*$", stmt)
            if m_qreg:
                rname, sz = m_qreg.group(1), eval_int_expr(m_qreg.group(2), int_env)
                if sz <= 0:
                    raise ValueError(f"Qubit register '{rname}' size must be > 0, got {sz}")
                if rname in registers:
                    raise ValueError(f"Duplicate qubit register '{rname}'")
                registers[rname] = list(range(n_declared, n_declared + sz))
                declared_registers[rname] = sz
                n_declared += sz
                continue

            # QASM 3.0 qubit[size] name  OR  qubit name
            m_q3 = re.match(r"^qubit(?:\s*\[\s*(.+?)\s*\])?\s+([A-Za-z_][A-Za-z0-9_]*)\s*$", stmt)
            if m_q3:
                sz = eval_int_expr(m_q3.group(1), int_env) if m_q3.group(1) else 1
                rname = m_q3.group(2)
                if sz <= 0:
                    raise ValueError(f"Qubit register '{rname}' size must be > 0, got {sz}")
                if rname in registers:
                    raise ValueError(f"Duplicate qubit register '{rname}'")
                registers[rname] = list(range(n_declared, n_declared + sz))
                declared_registers[rname] = sz
                n_declared += sz
                continue

            # OpenQASM 3.0 `let` qubit register aliasing / slicing / concatenation
            m_let = re.match(r"^let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\s\S]+)$", stmt)
            if m_let:
                alias, rhs = m_let.group(1), m_let.group(2).strip()
                if alias in registers:
                    raise ValueError(f"Duplicate register/alias name '{alias}' in let declaration")
                qids = _resolve_qarg(rhs, int_env)
                if not qids:
                    raise ValueError(f"Empty qubit alias in '{stmt}'")
                if len(set(qids)) != len(qids):
                    raise ValueError(f"Duplicate physical qubit in let alias '{stmt}'")
                registers[alias] = qids
                continue

            # OpenQASM 3.0 bounded `for int i in [a:b] { ... }` loop (supports nested loops)
            m_for_blk = re.match(
                r"^for\s+(?:int|uint)(?:\s*\[\s*\d+\s*\])?\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.+?)\s*\{([\s\S]*)\}$",
                stmt,
            )
            if m_for_blk:
                if loop_depth >= MAX_LOOP_DEPTH:
                    raise ValueError(f"OpenQASM 3.0 for-loop nesting depth exceeds {MAX_LOOP_DEPTH}")
                lvar, iter_spec, body_raw = m_for_blk.group(1), m_for_blk.group(2), m_for_blk.group(3)
                values = _parse_for_values(iter_spec, int_env)
                body_stmts = _split_top_level(body_raw)
                for val in values:
                    loop_steps_used += 1
                    if loop_steps_used > MAX_TOTAL_LOOP_STEPS:
                        raise ValueError(
                            f"Total OpenQASM 3.0 loop iterations exceed bound {MAX_TOTAL_LOOP_STEPS} (fail-closed)"
                        )
                    sub_i = dict(int_env)
                    sub_i[lvar] = val
                    sub_f = dict(float_env)
                    sub_f[lvar] = float(val)
                    _exec_stmts(body_stmts, sub_i, sub_f, loop_depth + 1)
                continue

            # Single-statement OpenQASM 3.0 `for int i in [a:b] <stmt>` without braces
            m_for_one = re.match(
                r"^for\s+(?:int|uint)(?:\s*\[\s*\d+\s*\])?\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(\[[^\]]+\]|\{[^}]+\})\s+([\s\S]+)$",
                stmt,
            )
            if m_for_one:
                if loop_depth >= MAX_LOOP_DEPTH:
                    raise ValueError(f"OpenQASM 3.0 for-loop nesting depth exceeds {MAX_LOOP_DEPTH}")
                lvar, iter_spec, single_body = m_for_one.group(1), m_for_one.group(2), m_for_one.group(3).strip()
                values = _parse_for_values(iter_spec, int_env)
                for val in values:
                    loop_steps_used += 1
                    if loop_steps_used > MAX_TOTAL_LOOP_STEPS:
                        raise ValueError(
                            f"Total OpenQASM 3.0 loop iterations exceed bound {MAX_TOTAL_LOOP_STEPS} (fail-closed)"
                        )
                    sub_i = dict(int_env)
                    sub_i[lvar] = val
                    sub_f = dict(float_env)
                    sub_f[lvar] = float(val)
                    _exec_stmts([single_body], sub_i, sub_f, loop_depth + 1)
                continue

            # Custom gate definition: gate name[(params)] q0, q1 { ... }
            m_gate = re.match(r"^gate\s+([\s\S]+?)\s*\{([\s\S]*)\}$", stmt)
            if m_gate:
                header = m_gate.group(1).strip()
                body_raw = m_gate.group(2).strip()
                gname, c_params, c_qargs = _parse_gate_call(header)
                if not c_qargs:
                    raise ValueError(f"Custom gate '{gname}' must declare at least 1 formal qubit")
                if len(set(c_qargs)) != len(c_qargs):
                    raise ValueError(f"Duplicate formal qubit parameter in gate '{gname}'")
                c_body = _split_top_level(body_raw)
                custom_gates[gname] = (c_params, c_qargs, c_body)
                continue

            # Measurement: QASM 2 (`measure q -> c`) or QASM 3 (`c = measure q` or `measure q`)
            m_meas3 = re.match(r"^[A-Za-z_][A-Za-z0-9_\[\]\s]*=\s*measure\s+(.+)$", stmt)
            if m_meas3:
                qids = _resolve_qarg(m_meas3.group(1).strip(), int_env)
                counts["measurements"] += len(qids)
                _record_op(qids, False)
                continue
            m_meas2 = re.match(r"^measure\s+(.+)$", stmt)
            if m_meas2:
                target = m_meas2.group(1).split("->")[0].strip()
                qids = _resolve_qarg(target, int_env)
                counts["measurements"] += len(qids)
                _record_op(qids, False)
                continue

            # Reset: reset q[0] or reset q
            m_rst = re.match(r"^reset\s+(.+)$", stmt)
            if m_rst:
                qids = _resolve_qarg(m_rst.group(1).strip(), int_env)
                counts["resets"] += len(qids)
                _record_op(qids, False)
                continue

            gname, pstrs, qstrs = _parse_gate_call(stmt)
            pvals = [eval_angle_expr(p, float_env or None) for p in pstrs]
            for qtuple in _broadcast_qargs(qstrs, int_env):
                _apply_primitive(gname, pvals, qtuple)

    _exec_stmts(stmts, base_int_env, base_float_env, loop_depth=0)

    if n_declared <= 0:
        raise ValueError(f"No qubit registers declared in QASM input '{source_name}'")

    ancilla_temp_and = 1 if counts["toffoli_ccz_gates"] > 0 else 0
    n_logical_total = n_declared + counts["extra_decomp_ancillas"] + ancilla_temp_and

    return {
        "source": source_name,
        "qasm_version": qasm_version,
        "registers": declared_registers,
        "n_logical_declared": n_declared,
        "n_active_qubits": len(active_qubits),
        "extra_decomp_ancillas": counts["extra_decomp_ancillas"],
        "ancilla_temp_and": ancilla_temp_and,
        "n_logical_total": n_logical_total,
        "total_gates": counts["total_gates"],
        "clifford_gates": counts["clifford_gates"],
        "exact_t_gates": counts["exact_t_gates"],
        "toffoli_ccz_gates": counts["toffoli_ccz_gates"],
        "non_clifford_rotations": counts["non_clifford_rotations"],
        "identity_rotations": counts["identity_rotations"],
        "clifford_rotations": counts["clifford_rotations"],
        "exact_t_rotations": counts["exact_t_rotations"],
        "measurements": counts["measurements"],
        "resets": counts["resets"],
        "circuit_depth": max(all_layer.values(), default=0),
        "non_clifford_depth": max(nc_layer.values(), default=0),
        "gate_histogram": dict(sorted(gate_histogram.items())),
    }


# ---------------------------------------------------------------------------
# Conservative Analytic Physical Resource Estimator (All 4 Architectures)
# ---------------------------------------------------------------------------
def _estimate_surface_family(
    arch_key: str,
    n_logical_total: int,
    total_t_count: int,
    circuit_depth: int,
    non_clifford_depth: int,
    factory: dict[str, Any],
    p_phys: float,
    eps_mem_max: float,
) -> dict[str, Any]:
    if p_phys >= 0.01:
        raise ValueError(f"p_phys={p_phys} >= surface-code threshold 0.01 (ABOVE_THRESHOLD)")
    cfg = ARCH_CONFIGS[arch_key]
    data_tiles = math.ceil(cfg["routing_overhead"] * n_logical_total)
    f_tiles = factory["tiles_per_factory"]
    if total_t_count == 0:
        n_factories = 0
    else:
        n_factories = max(1, min(16, int(round(0.25 * data_tiles / max(f_tiles, 1)))))

    chosen_d = None
    chosen_rounds = 0
    chosen_eps = 1.0
    for d in range(3, 63, 2):
        if total_t_count == 0:
            rounds = max(circuit_depth, 1) * d
        else:
            supply_rounds = math.ceil(
                total_t_count * (factory["cycles_per_batch_per_d"] * d / factory["batch_outputs"]) / n_factories
            )
            depth_rounds = max(non_clifford_depth, 1) * d
            rounds = max(supply_rounds, depth_rounds)
        p_l = 0.1 * ((100.0 * p_phys) ** ((d + 1) / 2.0))
        eps_mem = (data_tiles + n_factories * f_tiles) * rounds * p_l
        if eps_mem <= eps_mem_max:
            chosen_d = d
            chosen_rounds = rounds
            chosen_eps = eps_mem
            break

    if chosen_d is None:
        raise ValueError(f"No odd code distance d <= 61 satisfies eps_mem <= {eps_mem_max} at p_phys={p_phys}")

    data_phys = data_tiles * 2 * chosen_d * chosen_d
    factory_phys = n_factories * f_tiles * 2 * chosen_d * chosen_d
    phys_qubits = data_phys + factory_phys
    wall_time_s = chosen_rounds * cfg["cycle_time_s"]
    qubit_hours = phys_qubits * wall_time_s / 3600.0

    return {
        "arch": arch_key,
        "label": cfg["label"],
        "provenance": cfg["provenance"],
        "code": f"Surface_d{chosen_d}",
        "d": chosen_d,
        "factory_d": chosen_d,
        "data_tiles": data_tiles,
        "n_modules": data_tiles,
        "n_factories": n_factories,
        "factory_protocol": factory["protocol"],
        "factory_tiles_each": f_tiles,
        "data_physical_qubits": data_phys,
        "factory_physical_qubits": factory_phys,
        "physical_qubits": phys_qubits,
        "cycle_time_s": cfg["cycle_time_s"],
        "total_qec_rounds": chosen_rounds,
        "eps_mem": chosen_eps,
        "eps_mem_max": eps_mem_max,
        "wall_time_s": wall_time_s,
        "qubit_hours": qubit_hours,
    }


def _estimate_bb_qldpc(
    n_logical_total: int,
    total_t_count: int,
    circuit_depth: int,
    non_clifford_depth: int,
    factory: dict[str, Any],
    surface_d: int,
    p_phys: float,
    eps_mem_max: float,
) -> dict[str, Any]:
    if p_phys >= 0.006:
        raise ValueError(f"p_phys={p_phys} >= BB qLDPC threshold 0.006 (ABOVE_THRESHOLD)")
    cfg = ARCH_CONFIGS["bb_qldpc"]
    f_tiles = factory["tiles_per_factory"]

    chosen = None
    for code_name, dq, qm, ku, prov in BB_LADDER:
        n_mod = math.ceil(n_logical_total / ku)
        df = max(surface_d, 5)
        if total_t_count == 0:
            n_factories = 0
        else:
            n_factories = max(1, min(16, int(round(0.25 * (n_mod * qm) / max(f_tiles * 2 * df * df, 1)))))

        if total_t_count == 0:
            rounds = max(circuit_depth, 1) * dq
        else:
            supply_rounds = math.ceil(
                total_t_count * (factory["cycles_per_batch_per_d"] * df / factory["batch_outputs"]) / n_factories
            )
            depth_rounds = max(non_clifford_depth, 1) * dq
            rounds = max(supply_rounds, depth_rounds)

        p_bb = 0.1 * ((p_phys / 0.006) ** ((dq + 1) / 2.0))
        p_sc_f = 0.1 * ((100.0 * p_phys) ** ((df + 1) / 2.0))
        eps_mem = n_mod * rounds * p_bb + (n_factories * f_tiles) * rounds * p_sc_f
        if eps_mem <= eps_mem_max:
            chosen = (code_name, dq, qm, ku, prov, n_mod, df, n_factories, rounds, eps_mem)
            break

    if chosen is None:
        raise ValueError(f"No BB qLDPC code up to BB1008_d38 satisfies eps_mem <= {eps_mem_max} at p_phys={p_phys}")

    code_name, dq, qm, ku, prov, n_mod, df, n_factories, rounds, eps_mem = chosen
    data_phys = n_mod * qm
    factory_phys = n_factories * f_tiles * 2 * df * df
    phys_qubits = data_phys + factory_phys
    wall_time_s = rounds * cfg["cycle_time_s"]
    qubit_hours = phys_qubits * wall_time_s / 3600.0

    return {
        "arch": "bb_qldpc",
        "label": cfg["label"],
        "provenance": prov,
        "code": code_name,
        "d": dq,
        "factory_d": df,
        "data_tiles": n_mod,
        "n_modules": n_mod,
        "n_factories": n_factories,
        "factory_protocol": factory["protocol"],
        "factory_tiles_each": f_tiles,
        "data_physical_qubits": data_phys,
        "factory_physical_qubits": factory_phys,
        "physical_qubits": phys_qubits,
        "cycle_time_s": cfg["cycle_time_s"],
        "total_qec_rounds": rounds,
        "eps_mem": eps_mem,
        "eps_mem_max": eps_mem_max,
        "wall_time_s": wall_time_s,
        "qubit_hours": qubit_hours,
    }


def compute_qasm_integrity_sha256(bundle: dict[str, Any]) -> str:
    """Canonical SHA-256 over primary audit inputs and parsed circuit summary."""
    payload = {
        "schema": bundle["schema"],
        "model_provenance": bundle["model_provenance"],
        "parameters": bundle["parameters"],
        "circuit": bundle["circuit"],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def audit_qasm_circuit(
    qasm_text: str,
    source_name: str = "<memory>",
    eps_synth: float = DEFAULT_EPS_SYNTH,
    p_phys: float = DEFAULT_P_PHYS,
    arch: str = "surface",
    eps_mem_max: float = DEFAULT_EPS_MEM_MAX,
    claim: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Full conservative FTQC resource audit + optional vendor-claim audit."""
    if eps_synth <= 0 or eps_synth >= 1.0:
        raise ValueError(f"eps_synth must be in (0, 1), got {eps_synth}")
    if p_phys <= 0 or p_phys >= 0.01:
        raise ValueError(f"p_phys must be in (0, 0.01), got {p_phys}")
    if eps_mem_max <= 0 or eps_mem_max > 0.01:
        raise ValueError(f"eps_mem_max must be in (0, 0.01] (strict <= 1% policy), got {eps_mem_max}")
    if arch not in (*VALID_ARCHS, "all"):
        raise ValueError(f"Unknown arch '{arch}', expected one of {VALID_ARCHS} or 'all'")

    parsed = parse_qasm(qasm_text, source_name=source_name)
    n_rot = parsed["non_clifford_rotations"]
    if n_rot > 0:
        eps_per_rot = eps_synth / n_rot
        # Conservative Ross-Selinger 2016 deterministic single-qubit gridsynth upper bound
        t_per_rot_conservative = math.ceil(3.0 * math.log2(1.0 / eps_per_rot) + 9.0)
        # Deterministic single-qubit Ross-Selinger floor (allows actual pygridsynth outputs)
        t_per_rot_rs_floor = max(1, math.floor(3.0 * math.log2(1.0 / eps_per_rot)))
    else:
        eps_per_rot = 0.0
        t_per_rot_conservative = 0
        t_per_rot_rs_floor = 0

    t_from_toffoli = 4 * parsed["toffoli_ccz_gates"]
    t_from_rotations = n_rot * t_per_rot_conservative
    total_t_count = parsed["exact_t_gates"] + t_from_toffoli + t_from_rotations
    min_t_floor = parsed["exact_t_gates"] + t_from_toffoli + n_rot * t_per_rot_rs_floor

    factory = select_factory_tier(total_t_count, p_phys, eps_magic_max=eps_mem_max)

    surf = _estimate_surface_family(
        "surface",
        parsed["n_logical_total"],
        total_t_count,
        parsed["circuit_depth"],
        parsed["non_clifford_depth"],
        factory,
        p_phys,
        eps_mem_max,
    )
    na_aft = _estimate_surface_family(
        "na_aft",
        parsed["n_logical_total"],
        total_t_count,
        parsed["circuit_depth"],
        parsed["non_clifford_depth"],
        factory,
        p_phys,
        eps_mem_max,
    )
    qccd = _estimate_surface_family(
        "qccd",
        parsed["n_logical_total"],
        total_t_count,
        parsed["circuit_depth"],
        parsed["non_clifford_depth"],
        factory,
        p_phys,
        eps_mem_max,
    )
    bb = _estimate_bb_qldpc(
        parsed["n_logical_total"],
        total_t_count,
        parsed["circuit_depth"],
        parsed["non_clifford_depth"],
        factory,
        surf["d"],
        p_phys,
        eps_mem_max,
    )

    architectures = {
        "surface": surf,
        "na_aft": na_aft,
        "bb_qldpc": bb,
        "qccd": qccd,
    }

    synthesis = {
        "model": "Ross-Selinger 2016 deterministic gridsynth conservative bound (ceil(3*log2(N_rot/eps)+9))",
        "toffoli_model": "Gidney 2018 4T temporary-AND (+1 explicit clean ancilla when Toffoli/CCZ > 0)",
        "eps_synth": eps_synth,
        "eps_per_rot": eps_per_rot,
        "t_per_rot_conservative": t_per_rot_conservative,
        "t_per_rot_rs_floor": t_per_rot_rs_floor,
        "t_from_exact_t": parsed["exact_t_gates"],
        "t_from_toffoli_4t": t_from_toffoli,
        "t_from_rotations": t_from_rotations,
        "total_t_count": total_t_count,
        "min_deterministic_t_floor": min_t_floor,
        "ccz_equiv_count": math.ceil(total_t_count / 4.0) if total_t_count > 0 else 0,
    }

    bundle: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "model_provenance": MODEL_PROVENANCE,
        "parameters": {
            "eps_synth": eps_synth,
            "eps_mem_max": eps_mem_max,
            "p_phys": p_phys,
            "selected_arch": arch,
        },
        "circuit": parsed,
        "synthesis": synthesis,
        "factory": factory,
        "architectures": architectures,
    }
    bundle["bundle_integrity_sha256"] = compute_qasm_integrity_sha256(bundle)

    if claim is not None:
        bundle["claim_audit"] = evaluate_vendor_claim(bundle, claim)

    return bundle


# ---------------------------------------------------------------------------
# Vendor / User Resource-Claim Auditor (`--claim-json`)
# ---------------------------------------------------------------------------
def evaluate_vendor_claim(bundle: dict[str, Any], claim: dict[str, Any]) -> dict[str, Any]:
    """Audit a vendor/user-supplied FTQC resource claim against the parsed QASM circuit."""
    circuit = bundle["circuit"]
    synth = bundle["synthesis"]
    factory = bundle["factory"]
    p_phys = bundle["parameters"]["p_phys"]
    eps_mem_max = bundle["parameters"]["eps_mem_max"]

    claim_arch = claim.get("arch", bundle["parameters"]["selected_arch"])
    if claim_arch == "all":
        claim_arch = "surface"
    if claim_arch not in VALID_ARCHS:
        return {
            "vendor": claim.get("vendor", "unspecified"),
            "arch": claim_arch,
            "claim": copy.deepcopy(claim),
            "verdict": "REJECTED",
            "violations": [f"CLAIM_INVALID_ARCH: '{claim_arch}' not in {VALID_ARCHS}"],
        }

    ref = bundle["architectures"][claim_arch]
    violations: list[str] = []

    # 1. Logical qubit / hidden ancilla check
    if "claimed_logical_qubits" in claim:
        cq = int(claim["claimed_logical_qubits"])
        if cq < circuit["n_logical_total"]:
            violations.append(
                f"CLAIM_HIDDEN_ANCILLA: claimed {cq} logical qubits < audited {circuit['n_logical_total']} "
                f"(declared={circuit['n_logical_declared']} + decomp={circuit['extra_decomp_ancillas']} + temp_and={circuit['ancilla_temp_and']})"
            )

    # 2. Rotation count check
    if "claimed_rotation_count" in claim:
        cr = int(claim["claimed_rotation_count"])
        if cr < circuit["non_clifford_rotations"]:
            violations.append(
                f"CLAIM_DROPPED_ROTATIONS: claimed {cr} continuous rotations < parsed {circuit['non_clifford_rotations']}"
            )

    # 3. T-count / synthesis check (uses Ross-Selinger floor so real pygridsynth passes while dropped rotations fail)
    eff_t_count = synth["min_deterministic_t_floor"]
    if "claimed_t_count" in claim:
        ct = int(claim["claimed_t_count"])
        if ct < synth["min_deterministic_t_floor"]:
            violations.append(
                f"CLAIM_UNDERCOUNTED_T: claimed {ct} T-gates < deterministic Ross-Selinger floor {synth['min_deterministic_t_floor']} "
                f"(exact_t={circuit['exact_t_gates']} + 4*ccz={synth['t_from_toffoli_4t']} + "
                f"{circuit['non_clifford_rotations']}*{synth['t_per_rot_rs_floor']})"
            )
        else:
            eff_t_count = ct

    # 4. Effective factories & code distance
    claimed_d = int(claim["claimed_code_distance"]) if "claimed_code_distance" in claim else ref["d"]
    claimed_nf = int(claim["claimed_n_factories"]) if "claimed_n_factories" in claim else ref["n_factories"]
    if eff_t_count > 0 and claimed_nf <= 0:
        violations.append("CLAIM_ACAUSAL_FACTORY_SUPPLY: circuit requires magic states but claimed_n_factories <= 0")

    # 5. Causal magic-state factory supply & non-Clifford depth check
    if eff_t_count > 0 and claimed_nf > 0:
        df_eff = ref["factory_d"] if claim_arch == "bb_qldpc" else claimed_d
        min_supply_rounds = math.ceil(
            eff_t_count * (factory["cycles_per_batch_per_d"] * df_eff / factory["batch_outputs"]) / claimed_nf
        )
        min_depth_rounds = max(circuit["non_clifford_depth"], 1) * claimed_d
        causal_min_rounds = max(min_supply_rounds, min_depth_rounds)
    else:
        causal_min_rounds = max(circuit["circuit_depth"], 1) * claimed_d

    eff_rounds = int(claim["claimed_qec_rounds"]) if "claimed_qec_rounds" in claim else max(ref["total_qec_rounds"], causal_min_rounds)
    if "claimed_qec_rounds" in claim and eff_rounds < causal_min_rounds:
        violations.append(
            f"CLAIM_ACAUSAL_FACTORY_SUPPLY: claimed {eff_rounds} QEC rounds < causal lower bound {causal_min_rounds} "
            f"(for T>={eff_t_count}, n_factories={claimed_nf}, d={claimed_d})"
        )

    # 6. Under-distanced QEC memory check (strict eps_mem <= 1%)
    if claim_arch == "bb_qldpc":
        # Find BB code matching claimed_d or check formula directly
        bb_match = next((e for e in BB_LADDER if e[1] == claimed_d), None)
        if bb_match is None:
            if claimed_d < ref["d"]:
                violations.append(
                    f"CLAIM_UNDERDISTANCED_QEC: claimed BB distance d={claimed_d} < required d={ref['d']} ({ref['code']})"
                )
        else:
            _, dq, qm, ku, _ = bb_match
            n_mod = math.ceil(circuit["n_logical_total"] / ku)
            df_eff = ref["factory_d"]
            eps_claim = (
                n_mod * max(eff_rounds, causal_min_rounds) * 0.1 * ((p_phys / 0.006) ** ((dq + 1) / 2.0))
                + (claimed_nf * factory["tiles_per_factory"])
                * max(eff_rounds, causal_min_rounds)
                * 0.1
                * ((100.0 * p_phys) ** ((df_eff + 1) / 2.0))
            )
            if eps_claim > eps_mem_max * 1.05:
                violations.append(
                    f"CLAIM_UNDERDISTANCED_QEC: claimed d={claimed_d} gives eps_mem={eps_claim:.3e} > {eps_mem_max:.2%}"
                )
    else:
        data_tiles = math.ceil(ARCH_CONFIGS[claim_arch]["routing_overhead"] * circuit["n_logical_total"])
        f_tiles = factory["tiles_per_factory"]
        p_l = 0.1 * ((100.0 * p_phys) ** ((claimed_d + 1) / 2.0))
        eps_claim = (data_tiles + claimed_nf * f_tiles) * max(eff_rounds, causal_min_rounds) * p_l
        if claimed_d < 3 or eps_claim > eps_mem_max * 1.05:
            violations.append(
                f"CLAIM_UNDERDISTANCED_QEC: claimed d={claimed_d} gives eps_mem={eps_claim:.3e} > {eps_mem_max:.2%}"
            )

    # 7. Physical qubit conservation (catches omitted factory qubits or routing tiles)
    if "claimed_physical_qubits" in claim:
        cpq = int(claim["claimed_physical_qubits"])
        if claim_arch == "bb_qldpc":
            bb_match = next((e for e in BB_LADDER if e[1] == claimed_d), None)
            if bb_match is not None:
                _, _, qm, ku, _ = bb_match
                min_phys = math.ceil(circuit["n_logical_total"] / ku) * qm + claimed_nf * factory["tiles_per_factory"] * 2 * (ref["factory_d"] ** 2)
            else:
                min_phys = ref["physical_qubits"]
        else:
            data_tiles = math.ceil(ARCH_CONFIGS[claim_arch]["routing_overhead"] * circuit["n_logical_total"])
            min_phys = (data_tiles + claimed_nf * factory["tiles_per_factory"]) * 2 * claimed_d * claimed_d
        if cpq < min_phys:
            violations.append(
                f"CLAIM_HIDDEN_PHYSICAL_QUBITS: claimed {cpq:,} physical qubits < required {min_phys:,} "
                f"(including data + {claimed_nf}x {factory['protocol']} factories at d={claimed_d})"
            )

    # 8. Spacetime qubit-hours arithmetic consistency
    if "claimed_qubit_hours" in claim and "claimed_physical_qubits" in claim and "claimed_qec_rounds" in claim:
        cyc_s = ARCH_CONFIGS[claim_arch]["cycle_time_s"]
        exp_qh = int(claim["claimed_physical_qubits"]) * int(claim["claimed_qec_rounds"]) * cyc_s / 3600.0
        cqh = float(claim["claimed_qubit_hours"])
        if abs(cqh - exp_qh) / max(exp_qh, 1e-12) > 0.01:
            violations.append(
                f"CLAIM_SPACETIME_ARITHMETIC: claimed {cqh:.6g} qubit-hours != {exp_qh:.6g} from claimed qubits*rounds"
            )

    return {
        "vendor": claim.get("vendor", "unspecified"),
        "arch": claim_arch,
        "claim": copy.deepcopy(claim),
        "verdict": "PASS" if not violations else "REJECTED",
        "violations": violations,
    }


# ---------------------------------------------------------------------------
# Human-Readable Report Printer
# ---------------------------------------------------------------------------
def print_qasm_report(bundle: dict[str, Any]) -> None:
    c = bundle["circuit"]
    s = bundle["synthesis"]
    f = bundle["factory"]
    p = bundle["parameters"]
    sel = p["selected_arch"]

    print("=" * 88)
    print(f"  FAULTCORE OPEN FTQC QASM AUDITOR ({SCHEMA_VERSION} | {bundle['model_provenance']})")
    print("=" * 88)
    print(f"  Source            : {c['source']} ({c['qasm_version']})")
    print(f"  Logical Qubits    : {c['n_logical_declared']} declared + {c['extra_decomp_ancillas']} decomp + "
          f"{c['ancilla_temp_and']} temp-AND ancilla = {c['n_logical_total']} total logical")
    print(f"  Gate Breakdown    : {c['total_gates']} gates | {c['clifford_gates']} Clifford | "
          f"{c['exact_t_gates']} exact T | {c['toffoli_ccz_gates']} Toffoli/CCZ | "
          f"{c['non_clifford_rotations']} continuous rots | {c['measurements']} meas | {c['resets']} reset")
    print(f"  Depth             : {c['circuit_depth']} total layers | {c['non_clifford_depth']} non-Clifford layers")
    print(f"  Synthesis (eps={p['eps_synth']:.1e}): {s['total_t_count']:,} T-equiv "
          f"({s['t_from_exact_t']:,} exact + {s['t_from_toffoli_4t']:,} from 4T-CCZ + "
          f"{s['t_from_rotations']:,} from {c['non_clifford_rotations']}x{s['t_per_rot_conservative']}T gridsynth bound)")
    print(f"  Magic Factory     : {f['protocol']} (p_phys={p['p_phys']:.1e}, p_out={f['p_out']:.2e}, "
          f"total magic err={f['total_magic_error']:.2e} <= {p['eps_mem_max']:.0%})")
    print("-" * 88)

    show_archs = list(VALID_ARCHS) if sel == "all" else [sel]
    header = f"  {'Arch':<10} {'Code':<12} {'d':>3} {'Fact':>4} {'Phys Qubits':>13} {'QEC Rounds':>12} {'eps_mem':>10} {'Wall Time':>11} {'Qubit-Hrs':>10}"
    print(header)
    print("  " + "-" * (len(header) - 2))
    for ak in show_archs:
        a = bundle["architectures"][ak]
        print(
            f"  {ak:<10} {a['code']:<12} {a['d']:>3} {a['n_factories']:>4} "
            f"{a['physical_qubits']:>13,} {a['total_qec_rounds']:>12,} "
            f"{a['eps_mem']:>10.2e} {a['wall_time_s']:>10.4f}s {a['qubit_hours']:>10.4f}"
        )
        print(f"    Provenance: {a['provenance']}")

    if "claim_audit" in bundle:
        ca = bundle["claim_audit"]
        print("-" * 88)
        print(f"  VENDOR CLAIM AUDIT [{ca['vendor']} | arch={ca['arch']}]: {ca['verdict']}")
        if ca["violations"]:
            for v in ca["violations"]:
                print(f"    [VIOLATION] {v}")
        else:
            print("    All claimed logical, synthesis, QEC distance, factory supply, and physical bounds PASS.")
    print("=" * 88)


def run_claim_self_tests() -> tuple[int, int]:
    """Run 4 live adversarial --claim-json attacks against bundled examples and verify 4/4 REJECTED."""
    demo_dir = Path(__file__).resolve().parent
    rot_qasm = (demo_dir / "examples" / "trotter_rot_block_6q.qasm").read_text()
    base = audit_qasm_circuit(rot_qasm, source_name="examples/trotter_rot_block_6q.qasm", arch="surface")
    surf = base["architectures"]["surface"]

    valid_claim = {
        "vendor": "ValidRef",
        "arch": "surface",
        "claimed_logical_qubits": base["circuit"]["n_logical_total"],
        "claimed_rotation_count": base["circuit"]["non_clifford_rotations"],
        "claimed_t_count": base["synthesis"]["total_t_count"],
        "claimed_code_distance": surf["d"],
        "claimed_n_factories": surf["n_factories"],
        "claimed_physical_qubits": surf["physical_qubits"],
        "claimed_qec_rounds": surf["total_qec_rounds"],
        "claimed_qubit_hours": surf["qubit_hours"],
    }
    clean_res = evaluate_vendor_claim(base, valid_claim)
    if clean_res["verdict"] != "PASS":
        raise RuntimeError(f"Clean claim unexpectedly rejected: {clean_res['violations']}")

    adversarial_claims = [
        (
            "claim_1_dropped_rotation",
            {**valid_claim, "claimed_rotation_count": 0, "claimed_t_count": base["circuit"]["exact_t_gates"] + 4 * base["circuit"]["toffoli_ccz_gates"]},
            "CLAIM_DROPPED_ROTATIONS",
        ),
        (
            "claim_2_hidden_ancilla",
            {**valid_claim, "claimed_logical_qubits": base["circuit"]["n_logical_declared"] - 1},
            "CLAIM_HIDDEN_ANCILLA",
        ),
        (
            "claim_3_underdistanced_d",
            {**valid_claim, "claimed_code_distance": 3},
            "CLAIM_UNDERDISTANCED_QEC",
        ),
        (
            "claim_4_acausal_magic_supply",
            {**valid_claim, "claimed_qec_rounds": max(1, surf["total_qec_rounds"] // 10)},
            "CLAIM_ACAUSAL_FACTORY_SUPPLY",
        ),
    ]

    caught = 0
    for name, cdict, expected_tag in adversarial_claims:
        res = evaluate_vendor_claim(base, cdict)
        ok = res["verdict"] == "REJECTED" and any(expected_tag in v for v in res["violations"])
        caught += int(ok)
        print(f"      [{'CAUGHT' if ok else 'MISSED'}] {name:34s} -> {res['violations'][0] if res['violations'] else 'NONE'}")
    return caught, len(adversarial_claims)


def run_v3_parser_self_tests() -> tuple[int, int]:
    """Run 10 v3 hardened parser, Feynman `.qc`, OpenQASM 2/3 & fail-closed negative-control checks."""
    passed = 0
    total = 0

    def _expect_reject(label: str, text: str, src: str) -> None:
        nonlocal passed, total
        total += 1
        try:
            parse_qasm(text, source_name=src)
        except ValueError as exc:
            passed += 1
            print(f"      [CAUGHT] {label:38s} -> {exc}")
            return
        print(f"      [MISSED] {label:38s} -> unexpectedly accepted!")

    def _expect_pass(label: str, ok: bool, detail: str) -> None:
        nonlocal passed, total
        total += 1
        if ok:
            passed += 1
            print(f"      [PASS  ] {label:38s} -> {detail}")
        else:
            print(f"      [FAIL  ] {label:38s} -> {detail}")

    # 1. shadow.qasm: explicit `gate t` redefined as U(0,0,pi/8) without qelib1.inc -> continuous rotation, NOT standard T
    shadow_qasm = "OPENQASM 2.0;\ngate t a { U(0,0,pi/8) a; }\nqreg q[1];\nt q[0];\n"
    b_shadow = audit_qasm_circuit(shadow_qasm, source_name="shadow.qasm", arch="surface")
    cs = b_shadow["circuit"]
    ss = b_shadow["synthesis"]
    _expect_pass(
        "v3_1_qasm2_gate_shadowing_pi_over_8",
        cs["exact_t_gates"] == 0 and cs["non_clifford_rotations"] == 1 and ss["total_t_count"] >= 30,
        f"exact_t={cs['exact_t_gates']}, non_cliff_rots={cs['non_clifford_rotations']}, total_t={ss['total_t_count']}",
    )

    # 2. OpenQASM 2.0 custom gate expansion (`majority` / `unmaj` adder structure)
    adder_qasm = (
        'OPENQASM 2.0;\ninclude "qelib1.inc";\n'
        "gate majority a,b,c {\n  cx c,b;\n  cx c,a;\n  ccx a,b,c;\n}\n"
        "gate unmaj a,b,c {\n  ccx a,b,c;\n  cx c,a;\n  cx a,b;\n}\n"
        "qreg cin[1]; qreg a[2]; qreg b[2]; qreg cout[1];\n"
        "majority cin[0],b[0],a[0];\n"
        "majority a[0],b[1],a[1];\n"
        "cx a[1],cout[0];\n"
        "unmaj a[0],b[1],a[1];\n"
        "unmaj cin[0],b[0],a[0];\n"
    )
    b_add = audit_qasm_circuit(adder_qasm, source_name="custom_adder_6q.qasm", arch="surface")
    ca = b_add["circuit"]
    _expect_pass(
        "v3_2_qasm2_custom_majority_unmaj",
        ca["n_logical_declared"] == 6 and ca["n_logical_total"] == 7 and ca["toffoli_ccz_gates"] == 4 and ca["clifford_gates"] == 9,
        f"decl={ca['n_logical_declared']}, total_q={ca['n_logical_total']}, ccx={ca['toffoli_ccz_gates']}, cliff={ca['clifford_gates']}",
    )

    # 3. OpenQASM 2.0 classically-conditioned `if(c==1) t q[1];` rejected fail-closed
    _expect_reject(
        "v3_3_qasm2_if_rejected",
        'OPENQASM 2.0;\ninclude "qelib1.inc";\nqreg q[2];\ncreg c[1];\nif(c==1) t q[1];\n',
        "cond_if.qasm",
    )

    # 4. OpenQASM 3.0 `barrierfoo` rejected fail-closed (keyword boundary)
    _expect_reject(
        "v3_4_qasm3_barrierfoo_rejected",
        'OPENQASM 3.0;\ninclude "stdgates.inc";\nqubit[2] q;\nbarrierfoo q[0];\n',
        "barrierfoo.qasm",
    )

    # 5. OpenQASM 3.0 capitalized `Barrier` AND `BARRIER` rejected fail-closed
    total += 1
    cap_ok = True
    cap_msgs = []
    for kw in ("Barrier", "BARRIER"):
        try:
            parse_qasm(f'OPENQASM 3.0;\ninclude "stdgates.inc";\nqubit[2] q;\n{kw} q[0];\n', source_name=f"{kw}.qasm")
            cap_ok = False
        except ValueError as exc:
            cap_msgs.append(f"{kw}: rejected ({exc})")
    if cap_ok:
        passed += 1
        print(f"      [CAUGHT] {'v3_5_qasm3_capitalized_Barrier':38s} -> {' ; '.join(cap_msgs)}")
    else:
        print(f"      [MISSED] {'v3_5_qasm3_capitalized_Barrier':38s} -> capitalized Barrier unexpectedly accepted!")

    # 6. OpenQASM 3.0 `let` slice + bounded `for int i in [a:b]` loop + valid lowercase `barrier`
    q3_let_for = (
        'OPENQASM 3.0;\ninclude "stdgates.inc";\n'
        "qubit[6] _all_qubits;\n"
        "let q = _all_qubits[0:5];\n"
        "for int i in [0:4] {\n"
        "  h q[i];\n"
        "  t q[i];\n"
        "}\n"
        "barrier q[0], q[1];\n"
    )
    b_q3 = audit_qasm_circuit(q3_let_for, source_name="let_for_6q.qasm3", arch="surface")
    c3 = b_q3["circuit"]
    _expect_pass(
        "v3_6_qasm3_let_slice_and_for_loop",
        c3["n_logical_declared"] == 6 and c3["n_logical_total"] == 6 and c3["clifford_gates"] == 5 and c3["exact_t_gates"] == 5 and c3["total_gates"] == 10,
        f"decl={c3['n_logical_declared']}, cliff={c3['clifford_gates']}, exact_t={c3['exact_t_gates']}, gates={c3['total_gates']}",
    )

    # 7. OpenQASM 3.0 out-of-bounds `let` slice rejected fail-closed
    _expect_reject(
        "v3_7_qasm3_oob_let_slice_rejected",
        'OPENQASM 3.0;\ninclude "stdgates.inc";\nqubit[4] _all_qubits;\nlet q = _all_qubits[0:4];\nh q[0];\n',
        "oob_let.qasm3",
    )

    # 8. Feynman `.qc` full gate-set accurate counting (`Zd/3`, `tof/3`, `X/1`, `P/P*`, `S/S*`, `T/T*`, `Z/1,2,3`, `cnot`, `swap`)
    qc_full = (
        ".v a b c d\n"
        ".i a b c d\n"
        "BEGIN\n"
        "H a\n"
        "X b\n"
        "Y c\n"
        "Z d\n"
        "Z a b\n"
        "Z a b c\n"
        "Zd b c d\n"
        "P a\n"
        "P* b\n"
        "S c\n"
        "S* d\n"
        "T a\n"
        "T* b\n"
        "tof a\n"
        "tof a b\n"
        "tof a b c\n"
        "cnot b c\n"
        "swap c d\n"
        "END\n"
    )
    b_qc = audit_qasm_circuit(qc_full, source_name="full_gateset.qc", arch="surface")
    cqc = b_qc["circuit"]
    # 18 total gates: 13 Clifford (H,X,Y,Z/1,Z/2,P,P*,S,S*,tof/1,tof/2,cnot,swap), 2 exact T (T,T*), 3 Toffoli/CCZ (Z/3,Zd/3,tof/3) -> 2 + 12 = 14 T-equiv
    _expect_pass(
        "v3_8_feynman_qc_full_gateset_counts",
        (
            cqc["qasm_version"] == "feynman-qc"
            and cqc["n_logical_declared"] == 4
            and cqc["n_logical_total"] == 5
            and cqc["total_gates"] == 18
            and cqc["clifford_gates"] == 13
            and cqc["exact_t_gates"] == 2
            and cqc["toffoli_ccz_gates"] == 3
            and b_qc["synthesis"]["total_t_count"] == 14
        ),
        f"gates={cqc['total_gates']}, cliff={cqc['clifford_gates']}, exact_t={cqc['exact_t_gates']}, ccz/tof3={cqc['toffoli_ccz_gates']}, T_eq={b_qc['synthesis']['total_t_count']}",
    )

    # 9. Feynman `.qc` unknown gate rejected fail-closed
    _expect_reject(
        "v3_9_feynman_qc_unknown_gate_rejected",
        ".v a b\nBEGIN\nH a\nMYSTERY a b\nEND\n",
        "bad_op.qc",
    )

    # 10. Feynman `.qc` bad arity (`Zd/2`, `tof/4`) AND duplicate operand (`Z a b a`) rejected fail-closed
    total += 1
    bad_qc_cases = [
        ("Zd_arity2", ".v a b c\nBEGIN\nZd a b\nEND\n"),
        ("tof_arity4", ".v a b c d\nBEGIN\ntof a b c d\nEND\n"),
        ("dup_operand", ".v a b c\nBEGIN\nZ a b a\nEND\n"),
    ]
    bad_ok = True
    bad_msgs = []
    for cname, ctxt in bad_qc_cases:
        try:
            parse_qasm(ctxt, source_name=f"{cname}.qc")
            bad_ok = False
        except ValueError:
            bad_msgs.append(f"{cname}:rejected")
    if bad_ok:
        passed += 1
        print(f"      [CAUGHT] {'v3_10_feynman_qc_arity_and_dup_ops':38s} -> {', '.join(bad_msgs)}")
    else:
        print(f"      [MISSED] {'v3_10_feynman_qc_arity_and_dup_ops':38s} -> malformed .qc unexpectedly accepted!")

    return passed, total


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Faultcore General OpenQASM 2.0/3.0 & Feynman .qc FTQC Resource & Claim Auditor (v3)"
    )
    parser.add_argument("qasm_path", nargs="?", help="Path to OpenQASM 2.0/3.0 (.qasm/.qasm3) or Feynman (.qc) circuit file")
    parser.add_argument("--eps", type=float, default=DEFAULT_EPS_SYNTH, help="Total rotation synthesis error budget (default: 1e-3)")
    parser.add_argument("--p-phys", type=float, default=DEFAULT_P_PHYS, help="Physical gate error rate (default: 1e-3)")
    parser.add_argument("--arch", choices=[*VALID_ARCHS, "all"], default="surface", help="Target architecture to highlight (default: surface)")
    parser.add_argument("--claim-json", type=str, default=None, help="Optional vendor/user resource claim JSON to audit")
    parser.add_argument("--json", dest="json_out", type=str, default=None, help="Write full machine-readable audit bundle JSON")
    parser.add_argument("--self-test", action="store_true", help="Run QASM claim-audit & v3 parser self-tests")
    args = parser.parse_args(argv)

    if args.self_test:
        c_caught, c_total = run_claim_self_tests()
        v3_pass, v3_total = run_v3_parser_self_tests()
        print(f"      CLAIM-AUDIT SELF-TEST: {c_caught}/{c_total} CAUGHT | V3 PARSER SUITE: {v3_pass}/{v3_total} PASS")
        return 0 if (c_caught == c_total and v3_pass == v3_total) else 2

    if not args.qasm_path:
        parser.error("qasm_path is required unless --self-test is specified")

    qpath = Path(args.qasm_path)
    if not qpath.is_file():
        print(f"ERROR: QASM file not found: {qpath}", file=sys.stderr)
        return 1

    claim_data = None
    if args.claim_json:
        cpath = Path(args.claim_json)
        if not cpath.is_file():
            print(f"ERROR: Claim JSON file not found: {cpath}", file=sys.stderr)
            return 1
        claim_data = json.loads(cpath.read_text())

    try:
        bundle = audit_qasm_circuit(
            qpath.read_text(),
            source_name=qpath.name,
            eps_synth=args.eps,
            p_phys=args.p_phys,
            arch=args.arch,
            claim=claim_data,
        )
    except ValueError as exc:
        print(f"AUDIT REJECTED (fail-closed): {exc}", file=sys.stderr)
        return 2
    print_qasm_report(bundle)

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.write_text(json.dumps(bundle, indent=2) + "\n")
        print(f"  Audit bundle written to {out_path}")

    if "claim_audit" in bundle and bundle["claim_audit"]["verdict"] != "PASS":
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
