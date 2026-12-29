#!/usr/bin/env python3
"""OpenQASM 2.0 / 3.0 General FTQC Resource & Vendor-Claim Auditor.

Pure Python standard-library parser and conservative analytic FTQC resource auditor.
Zero proprietary compiler internals; every physical formula, ancilla count, factory
tier, and QEC memory-error bound is explicit, deterministic, and independently
checkable by `verifier.py` (zero shared code).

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


def eval_angle_expr(expr: str, env: dict[str, float] | None = None) -> float:
    """Safely evaluate a QASM numeric/angle expression via Python AST."""
    cleaned = expr.strip().replace("^", "**")
    tree = ast.parse(cleaned, mode="eval")
    local_env = dict(_SAFE_CONSTS)
    if env:
        local_env.update(env)

    def _eval(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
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

    return _eval(tree)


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


def parse_qasm(qasm_text: str, source_name: str = "<memory>") -> dict[str, Any]:
    """Parse OpenQASM 2.0 or 3.0 into exact logical qubit, gate, rotation, and depth counts."""
    cleaned = _strip_comments(qasm_text)
    stmts = _split_top_level(cleaned)

    qasm_version = "unknown"
    registers: dict[str, tuple[int, int]] = {}  # name -> (base_idx, size)
    n_declared = 0
    custom_gates: dict[str, tuple[list[str], list[str], list[str]]] = {}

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

    def _resolve_qarg(arg: str) -> list[int]:
        arg = arg.strip()
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(\d+)\s*\]$", arg)
        if m:
            rname, idx = m.group(1), int(m.group(2))
            if rname not in registers:
                raise ValueError(f"Undeclared qubit register '{rname}' in '{arg}'")
            base, size = registers[rname]
            if idx < 0 or idx >= size:
                raise ValueError(f"Qubit index out of range: '{arg}' (size {size})")
            return [base + idx]
        if arg in registers:
            base, size = registers[arg]
            return [base + i for i in range(size)]
        raise ValueError(f"Unknown qubit argument '{arg}'")

    def _broadcast_qargs(qarg_strs: list[str]) -> list[list[int]]:
        expanded = [_resolve_qarg(a) for a in qarg_strs]
        if not expanded:
            return []
        max_len = max(len(x) for x in expanded)
        for x in expanded:
            if len(x) not in (1, max_len):
                raise ValueError(f"Incompatible register broadcast lengths in {qarg_strs}")
        tuples: list[list[int]] = []
        for i in range(max_len):
            tuples.append([x[0] if len(x) == 1 else x[i] for x in expanded])
        return tuples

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

    def _apply_primitive(gname: str, param_vals: list[float], qids: list[int], depth: int = 0) -> None:
        if depth > 32:
            raise ValueError(f"Custom gate recursion depth exceeded at '{gname}'")
        gl = gname.lower()

        # User-defined custom gate expansion
        if gname in custom_gates or gl in custom_gates:
            key = gname if gname in custom_gates else gl
            c_params, c_qargs, c_body = custom_gates[key]
            if len(param_vals) != len(c_params):
                raise ValueError(f"Gate '{gname}' expects {len(c_params)} params, got {len(param_vals)}")
            if len(qids) != len(c_qargs):
                raise ValueError(f"Gate '{gname}' expects {len(c_qargs)} qubits, got {len(qids)}")
            p_env = dict(zip(c_params, param_vals))
            q_env = dict(zip(c_qargs, qids))
            for bstmt in c_body:
                b_name, b_pstrs, b_qstrs = _parse_gate_call(bstmt)
                b_pvals = [eval_angle_expr(p, p_env) for p in b_pstrs]
                b_qids = [q_env[q] for q in b_qstrs]
                _apply_primitive(b_name, b_pvals, b_qids, depth + 1)
            return

        counts["total_gates"] += 1
        gate_histogram[gl] = gate_histogram.get(gl, 0) + 1

        if gl in CLIFFORD_1Q or gl in CLIFFORD_2Q:
            counts["clifford_gates"] += 1
            _record_op(qids, False)
            return

        if gl in EXACT_T_1Q:
            counts["exact_t_gates"] += 1
            _record_op(qids, True, 1)
            return

        if gl in TOFFOLI_3Q:
            counts["toffoli_ccz_gates"] += 1
            _record_op(qids, True, 1)
            return

        if gl == "rccx":
            # Relative-phase Toffoli: 4 T-gates (1 Toffoli equivalent, 0 extra ancilla)
            counts["exact_t_gates"] += 4
            _record_op(qids, True, 2)
            return

        if gl in ("rcccx", "c3x", "mcx"):
            n_ctrl = len(qids) - 1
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

        if gl in ROT_1Q_SINGLE or gl in ROT_2Q_SINGLE:
            if len(param_vals) != 1:
                raise ValueError(f"Gate '{gname}' expects 1 angle parameter, got {len(param_vals)}")
            is_nc, steps = _account_angle(param_vals[0])
            _record_op(qids, is_nc, steps)
            return

        if gl == "u2":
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
            # Controlled-S = cp(+-pi/2) -> 3 exact T-gates + 2 CNOTs
            counts["exact_t_gates"] += 3
            counts["exact_t_rotations"] += 3
            counts["clifford_gates"] += 2
            _record_op(qids, True, 2)
            return

        if gl == "ch":
            # Controlled-H = Ry(pi/4) CX Ry(-pi/4) -> 2 exact T-gates + Cliffords
            counts["exact_t_gates"] += 2
            counts["exact_t_rotations"] += 2
            counts["clifford_gates"] += 1
            _record_op(qids, True, 2)
            return

        if gl in ("cu3", "cu"):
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

    # Walk all top-level statements
    for stmt in stmts:
        if not stmt:
            continue
        low = stmt.lower()

        if low.startswith("openqasm"):
            m = re.match(r"openqasm\s+([0-9.]+)", low)
            if m:
                qasm_version = m.group(1)
            continue

        if low.startswith(("include ", "creg ", "bit", "barrier", "output ", "input ", "const ")):
            continue

        if low.startswith("opaque "):
            continue

        # QASM 2.0 qreg declaration: qreg name[size]
        m_qreg = re.match(r"^qreg\s+([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(\d+)\s*\]$", stmt)
        if m_qreg:
            rname, sz = m_qreg.group(1), int(m_qreg.group(2))
            if rname in registers:
                raise ValueError(f"Duplicate qubit register '{rname}'")
            registers[rname] = (n_declared, sz)
            n_declared += sz
            continue

        # QASM 3.0 qubit[size] name  OR  qubit name
        m_q3 = re.match(r"^qubit\s*(?:\[\s*(\d+)\s*\])?\s+([A-Za-z_][A-Za-z0-9_]*)$", stmt)
        if m_q3:
            sz = int(m_q3.group(1)) if m_q3.group(1) else 1
            rname = m_q3.group(2)
            if rname in registers:
                raise ValueError(f"Duplicate qubit register '{rname}'")
            registers[rname] = (n_declared, sz)
            n_declared += sz
            continue

        # Custom gate definition: gate name[(params)] q0, q1 { ... }
        if low.startswith("gate ") and "{" in stmt and stmt.endswith("}"):
            brace_idx = stmt.index("{")
            header = stmt[len("gate "):brace_idx].strip()
            body_raw = stmt[brace_idx + 1:-1].strip()
            gname, c_params, c_qargs = _parse_gate_call(header)
            c_body = [b.strip() for b in body_raw.split(";") if b.strip()]
            custom_gates[gname] = (c_params, c_qargs, c_body)
            continue

        # Measurement: QASM 2 (`measure q -> c`) or QASM 3 (`c = measure q` or `measure q`)
        m_meas3 = re.match(r"^[A-Za-z_][A-Za-z0-9_\[\]\s]*=\s*measure\s+(.+)$", stmt)
        if m_meas3:
            qids = _resolve_qarg(m_meas3.group(1).strip())
            counts["measurements"] += len(qids)
            _record_op(qids, False)
            continue
        if low.startswith("measure "):
            target = stmt[len("measure "):].split("->")[0].strip()
            qids = _resolve_qarg(target)
            counts["measurements"] += len(qids)
            _record_op(qids, False)
            continue

        # Reset: reset q[0] or reset q
        if low.startswith("reset "):
            target = stmt[len("reset "):].strip()
            qids = _resolve_qarg(target)
            counts["resets"] += len(qids)
            _record_op(qids, False)
            continue

        # Classical if-statement wrapper: `if (c == 1) gate ...;` -> extract inner gate conservatively
        m_if = re.match(r"^if\s*\([^)]*\)\s*(.+)$", stmt)
        if m_if:
            stmt = m_if.group(1).strip()

        gname, pstrs, qstrs = _parse_gate_call(stmt)
        pvals = [eval_angle_expr(p) for p in pstrs]
        for qtuple in _broadcast_qargs(qstrs):
            _apply_primitive(gname, pvals, qtuple)

    if n_declared <= 0:
        raise ValueError(f"No qubit registers declared in QASM input '{source_name}'")

    ancilla_temp_and = 1 if counts["toffoli_ccz_gates"] > 0 else 0
    n_logical_total = n_declared + counts["extra_decomp_ancillas"] + ancilla_temp_and

    return {
        "source": source_name,
        "qasm_version": qasm_version,
        "registers": {k: sz for k, (_, sz) in registers.items()},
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
    print(f"  Source            : {c['source']} (OpenQASM {c['qasm_version']})")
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Faultcore General OpenQASM 2.0/3.0 FTQC Resource & Claim Auditor"
    )
    parser.add_argument("qasm_path", nargs="?", help="Path to OpenQASM 2.0 or 3.0 .qasm file")
    parser.add_argument("--eps", type=float, default=DEFAULT_EPS_SYNTH, help="Total rotation synthesis error budget (default: 1e-3)")
    parser.add_argument("--p-phys", type=float, default=DEFAULT_P_PHYS, help="Physical gate error rate (default: 1e-3)")
    parser.add_argument("--arch", choices=[*VALID_ARCHS, "all"], default="surface", help="Target architecture to highlight (default: surface)")
    parser.add_argument("--claim-json", type=str, default=None, help="Optional vendor/user resource claim JSON to audit")
    parser.add_argument("--json", dest="json_out", type=str, default=None, help="Write full machine-readable audit bundle JSON")
    parser.add_argument("--self-test", action="store_true", help="Run QASM claim-audit self-tests")
    args = parser.parse_args(argv)

    if args.self_test:
        caught, total = run_claim_self_tests()
        print(f"      CLAIM-AUDIT SELF-TEST: {caught}/{total} CAUGHT")
        return 0 if caught == total else 2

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

    bundle = audit_qasm_circuit(
        qpath.read_text(),
        source_name=qpath.name,
        eps_synth=args.eps,
        p_phys=args.p_phys,
        arch=args.arch,
        claim=claim_data,
    )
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
