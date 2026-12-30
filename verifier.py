#!/usr/bin/env python3
"""Zero-Shared-Code Independent Verifier + Adversarial Tamper Suite.

Imports NOTHING from `demo_audit.py`, `audit_qasm.py`, `faultcore_audit.py`, or `qualtran`.
Supports BOTH:
  1. Qualtran 0.7.0 Qubitization audit bundles (`v1`): 13 conservation, physics & integrity laws
     + 10 tamper attacks + full numeric-field tamper sweep.
  2. General OpenQASM 2/3 & Feynman `.qc` FTQC audit bundles (`faultcore_qasm_audit_v2`):
     9 conservation, exact-recomputation, physics & integrity laws + 6 tamper attacks
     + full 102-field numeric tamper sweep + optional `--source <circuit>` independent re-parse.

Usage:
  python3 verifier.py <bundle.json>                                # Verify + tamper suite
  python3 verifier.py <bundle.json> --no-tamper                    # Fail-closed verify only
  python3 verifier.py <bundle.json> --source <circuit> --no-tamper # Verify + independent disk re-parse
  python3 verifier.py <bundle.json> --full-numeric-sweep           # Verify + sweep ALL numeric fields
"""
from __future__ import annotations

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

BB_LADDER_ORDER: list[tuple[str, int, int, int]] = [
    ("BB144_d12", 12, 378, 11),
    ("BB288_d18", 18, 756, 11),
    ("BB360_d24", 24, 960, 11),
    ("BB756_d34", 34, 1960, 15),
    ("BB1008_d38", 38, 2520, 15),
]

BB_SPECS: dict[str, tuple[int, int, int]] = {
    name: (d, qm, ku) for name, d, qm, ku in BB_LADDER_ORDER
}

QASM_ARCH_META: dict[str, tuple[float, float]] = {
    # arch -> (routing_overhead, cycle_time_s)
    "surface": (1.5, 1.1e-6),
    "na_aft": (1.0, 1.0e-3),
    "qccd": (1.0, 2.0e-3),
}

QASM_FACTORY_META: dict[str, tuple[int, int, float]] = {
    # protocol -> (tiles_per_factory, batch_outputs, cycles_per_batch_per_d)
    "NONE_CLIFFORD_ONLY": (0, 1, 0.0),
    "15-to-1": (15, 1, 6.0),
    "116-to-12": (44, 12, 11.0),
    "15-to-1_x_116-to-12": (132, 12, 15.0),
}

QASM_VALID_ARCHS = ("surface", "na_aft", "bb_qldpc", "qccd")


# ---------------------------------------------------------------------------
# Strict Numeric & Integrity Helpers (Zero Shared Code)
# ---------------------------------------------------------------------------
def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_strict_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _ieq(actual: Any, expected: int) -> bool:
    return _is_strict_int(actual) and actual == expected


def _fclose(actual: Any, expected: float, rel_tol: float = 1e-12, abs_tol: float = 1e-18) -> bool:
    if not _is_strict_num(actual):
        return False
    return math.isclose(float(actual), float(expected), rel_tol=rel_tol, abs_tol=abs_tol)


def _compute_qasm_integrity_sha256(bundle: dict[str, Any]) -> str:
    payload = {
        "schema": bundle["schema"],
        "model_provenance": bundle["model_provenance"],
        "parameters": bundle["parameters"],
        "circuit": bundle["circuit"],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _compute_qualtran_integrity_sha256(bundle: dict[str, Any]) -> str:
    sv = bundle["statevector_proof"]
    thc = bundle["thc_select_audit"]
    payload = {
        "source": bundle["source"],
        "statevector_primary": {
            "N": sv["N"],
            "b": sv["b"],
            "n_dirty": sv["n_dirty"],
            "classic_lam": sv["classic_lam"],
            "classic_l2_err": sv["classic_l2_err"],
            "dense_P": sv["dense_P"],
            "dense_lam_p": sv["dense_lam_p"],
            "dense_l2_err_entangled_dirty": sv["dense_l2_err_entangled_dirty"],
            "dense_l2_err_zero_basis_dirty": sv["dense_l2_err_zero_basis_dirty"],
        },
        "benchmarks_primary": [
            {
                "benchmark": bm["benchmark"],
                "qualtran_reported_qubits": bm["qualtran_reported_qubits"],
                "non_qroam_toff_per_step": bm["non_qroam_toff_per_step"],
                "dirty_borrow_qubits": bm["dirty_borrow_qubits"],
                "lam_ham_ha": bm["physical_qualtran_true"]["lam_ham_ha"],
                "eps_qpe_ha": bm["physical_qualtran_true"]["eps_qpe_ha"],
                "qualtran_ccz_per_step": bm["physical_qualtran_true"]["ccz_per_step"],
                "dense_ccz_per_step": bm["physical_dense_selectcopy"]["ccz_per_step"],
                "qroam_nodes": [
                    {
                        "path": nd["path"],
                        "N": nd["N"],
                        "b": nd["b"],
                        "is_adjoint": nd["is_adjoint"],
                        "mult": nd["mult"],
                        "qualtran_lam": nd["qualtran_lam"],
                        "qualtran_toff": nd["qualtran_toff"],
                    }
                    for nd in bm["qroam_nodes"]
                ],
            }
            for bm in bundle["benchmarks"]
        ],
        "thc_primary": {
            "benchmark": thc["benchmark"],
            "bloq": thc["bloq"],
            "qualtran_issues": thc["qualtran_issues"],
            "num_mu": thc["num_mu"],
            "num_spin_orb": thc["num_spin_orb"],
            "num_bits_theta": thc["num_bits_theta"],
            "keep_bitsize": thc["keep_bitsize"],
            "kr1": thc["kr1"],
            "kr2": thc["kr2"],
            "signature_qubits": thc["signature_qubits"],
            "allocated_angle_pg_qubits": thc["allocated_angle_pg_qubits"],
            "qualtran_reported_qubits": thc["qualtran_reported_qubits"],
            "ctrl_z_toffoli": thc["ctrl_z_toffoli"],
            "thc_rotation_nodes": [
                {
                    "two_body_only": nd["two_body_only"],
                    "is_adjoint": nd["is_adjoint"],
                    "mult": nd["mult"],
                }
                for nd in thc["thc_rotation_nodes"]
            ],
        },
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------------------
# 1. Qualtran 0.7.0 Qubitization Bundle Verifier (13 Laws + 10 Tampers)
# ---------------------------------------------------------------------------
def audit_bundle(bundle: dict[str, Any], p_phys: float = 1e-3) -> list[str]:
    errs: list[str] = []

    # Law 1: Exact statevector QROM unitary & gate-count conservation
    sv = bundle.get("statevector_proof")
    if not isinstance(sv, dict):
        return ["LAW1_SV_MISSING: statevector_proof missing"]

    for req_int in ("N", "b", "n_dirty", "n_qubits_sim", "classic_lam", "classic_toff", "dense_P", "dense_lam_p", "dense_toff"):
        if not _is_strict_int(sv.get(req_int)):
            errs.append(f"LAW1_SV_TYPE: statevector_proof.{req_int} must be strict int")
    if errs:
        return errs

    N, b, M = sv["N"], sv["b"], sv["n_dirty"]
    if N <= 0 or b <= 0 or M <= 0 or sv["classic_lam"] <= 0 or sv["dense_P"] <= 0 or sv["dense_lam_p"] <= 0:
        errs.append("LAW1_SV_BOUNDS: statevector dimensions must be positive")
        return errs
    exp_n_sim = math.ceil(math.log2(N)) + b + M
    if not _ieq(sv["n_qubits_sim"], exp_n_sim):
        errs.append(f"LAW1_SV_QUBITS: n_qubits_sim={sv['n_qubits_sim']} != {exp_n_sim}")
    exp_c = 2 * max(math.ceil(N / sv["classic_lam"]) - 1, 0) + 4 * b * (sv["classic_lam"] - 1)
    if not _ieq(sv["classic_toff"], exp_c):
        errs.append(f"LAW1_CLASSIC_TOFF: {sv['classic_toff']} != {exp_c}")
    P, lam_p = sv["dense_P"], sv["dense_lam_p"]
    if b % (2 * P) != 0:
        errs.append(f"LAW1_DENSE_PACKETS: b={b} not divisible by 2*P={2 * P}")
    w_p = b // (2 * P)
    exp_d = (P + 1) * max(math.ceil(N / lam_p) - 1, 0) + 2 * (P + 1) * w_p * (lam_p - 1)
    if not _ieq(sv["dense_toff"], exp_d):
        errs.append(f"LAW1_DENSE_TOFF: {sv['dense_toff']} != {exp_d}")
    exp_speedup = round(exp_c / exp_d, 3) if exp_d > 0 else 0.0
    if not _fclose(sv.get("dense_speedup_vs_classic"), exp_speedup):
        errs.append(f"LAW1_SPEEDUP: {sv.get('dense_speedup_vs_classic')} != {exp_speedup}")
    for err_key in ("classic_l2_err", "dense_l2_err_entangled_dirty", "dense_l2_err_zero_basis_dirty"):
        ev = sv.get(err_key)
        if not _is_strict_num(ev) or float(ev) < 0.0 or float(ev) > 1e-12:
            errs.append(f"LAW1_UNITARY_ERROR: {err_key}={ev} out of [0, 1e-12]")

    benchmarks = bundle.get("benchmarks")
    if not isinstance(benchmarks, list) or not benchmarks:
        errs.append("LAW2_BENCHMARKS_MISSING: benchmarks missing or empty")
        return errs

    for bm in benchmarks:
        name = bm["benchmark"]
        q_rep = bm.get("qualtran_reported_qubits")
        M_borrow = bm.get("dirty_borrow_qubits")
        non_qroam = bm.get("non_qroam_toff_per_step")
        if not (_is_strict_int(q_rep) and _is_strict_int(M_borrow) and _is_strict_int(non_qroam)):
            errs.append(f"LAW2_BM_TYPES[{name}]: integer fields invalid")
            continue

        # Law 3: Dirty-qubit borrowing safety
        if M_borrow < 0 or M_borrow > q_rep - 64:
            errs.append(f"LAW3_OVERBORROW[{name}]: {M_borrow} not in [0, {q_rep - 64}]")

        peak_hidden, sum_q, sum_d = 0, 0, 0
        for nd in bm["qroam_nodes"]:
            for k_int in ("N", "b", "mult", "qualtran_lam", "qualtran_toff", "implicit_clean_ancillas", "dense_toff"):
                if not _is_strict_int(nd.get(k_int)) or nd[k_int] < 0:
                    errs.append(f"LAW2_NODE_TYPE[{name}]: {k_int} must be non-negative int")
            if errs and errs[-1].startswith(f"LAW2_NODE_TYPE[{name}]"):
                continue
            exp_anc = (nd["qualtran_lam"] - 1) * (1 if nd["is_adjoint"] else nd["b"])
            if not _ieq(nd["implicit_clean_ancillas"], exp_anc):
                errs.append(f"LAW2_NODE_ANC[{name}]: {nd['implicit_clean_ancillas']} != {exp_anc}")
            peak_hidden = max(peak_hidden, exp_anc)
            sum_q += nd["qualtran_toff"] * nd["mult"]

            # Law 4: Independent Dense-SelectCopy QROM gate conservation
            if nd["is_adjoint"]:
                if not _ieq(nd["dense_toff"], nd["qualtran_toff"]):
                    errs.append(f"LAW4_ADJ[{name}]: mismatch")
            else:
                cfg = nd.get("dense_cfg")
                if not isinstance(cfg, dict):
                    errs.append(f"LAW4_CFG_MISSING[{name}]: dense_cfg missing")
                    continue
                for ck in ("toff", "P", "w_p", "lam_p"):
                    if not _is_strict_int(cfg.get(ck)) or cfg[ck] < 0:
                        errs.append(f"LAW4_CFG_TYPE[{name}]: {ck} invalid")
                if cfg.get("mode") == "unary_fallback":
                    exp_t = max(nd["N"] - 1, 0)
                    if not (_ieq(cfg["P"], 0) and _ieq(cfg["w_p"], 0) and _ieq(cfg["lam_p"], 1)):
                        errs.append(f"LAW4_UNARY_CFG[{name}]: unary_fallback must have P=0, w_p=0, lam_p=1")
                elif cfg.get("mode") == "dense_selectcopy":
                    p_i, wp_i, lp_i = cfg["P"], cfg["w_p"], cfg["lam_p"]
                    if (
                        p_i <= 0
                        or wp_i <= 0
                        or lp_i <= 0
                        or (lp_i & (lp_i - 1)) != 0
                        or 2 * p_i * wp_i < nd["b"]
                        or wp_i * lp_i > M_borrow
                    ):
                        errs.append(f"LAW4_BUDGET[{name}]: invalid packet/dirty allocation or non-power-of-2 lam_p={lp_i}")
                        exp_t = -1
                    else:
                        exp_t = (p_i + 1) * max(math.ceil(nd["N"] / lp_i) - 1, 0) + 2 * (p_i + 1) * wp_i * (lp_i - 1)
                else:
                    errs.append(f"LAW4_MODE[{name}]: unknown dense_cfg mode '{cfg.get('mode')}'")
                    exp_t = -1
                if exp_t >= 0:
                    if not _ieq(nd["dense_toff"], exp_t):
                        errs.append(f"LAW4_DENSE_TOFF[{name}]: {nd['dense_toff']} != {exp_t}")
                    if not _ieq(cfg["toff"], exp_t):
                        errs.append(f"LAW4_CFG_TOFF[{name}]: dense_cfg.toff={cfg['toff']} != {exp_t}")
            sum_d += nd["dense_toff"] * nd["mult"]

        # Law 2: Hidden Qualtran QROAM clean ancillas MUST be counted!
        if not _ieq(bm.get("qualtran_hidden_qroam_clean_ancillas"), peak_hidden):
            errs.append(f"LAW2_HIDDEN[{name}]: {bm.get('qualtran_hidden_qroam_clean_ancillas')} != {peak_hidden}")
        exp_true_q = q_rep + peak_hidden
        if not _ieq(bm.get("qualtran_true_logical_qubits"), exp_true_q):
            errs.append(f"LAW2_TRUE_QUBITS[{name}]: {bm.get('qualtran_true_logical_qubits')} != reported+hidden")
        exp_q_toff = non_qroam + sum_q
        exp_d_toff = non_qroam + sum_d
        if not _ieq(bm.get("qualtran_toff_per_step"), exp_q_toff):
            errs.append(f"LAW4_Q_SUM[{name}]: sum mismatch")
        if not _ieq(bm.get("dense_selectcopy_toff_per_step"), exp_d_toff):
            errs.append(f"LAW4_D_SUM[{name}]: sum mismatch")

        pqt = bm["physical_qualtran_true"]
        pds = bm["physical_dense_selectcopy"]
        if not _fclose(pqt.get("lam_ham_ha"), float(pds.get("lam_ham_ha", -1.0))):
            errs.append(f"LAW5_LAM_MISMATCH[{name}]: schedule lam_ham_ha mismatch")
        if not _fclose(pqt.get("eps_qpe_ha"), float(pds.get("eps_qpe_ha", -1.0))):
            errs.append(f"LAW5_EPS_MISMATCH[{name}]: schedule eps_qpe_ha mismatch")

        # Laws 5-10: Exact physical QPE schedule recomputation
        sched_pairs = [
            (pqt, exp_true_q, exp_q_toff),
            (pds, q_rep, exp_d_toff),
        ]
        for sched, exp_n_log, exp_toff_step in sched_pairs:
            sn = sched["name"]
            if not _ieq(sched.get("n_logical"), exp_n_log):
                errs.append(f"LAW5_N_LOGICAL[{sn}]: {sched.get('n_logical')} != {exp_n_log}")
            if not _ieq(sched.get("toff_per_step"), exp_toff_step):
                errs.append(f"LAW5_TOFF_STEP[{sn}]: {sched.get('toff_per_step')} != {exp_toff_step}")
            if not (_is_strict_num(sched.get("lam_ham_ha")) and _is_strict_num(sched.get("eps_qpe_ha"))):
                errs.append(f"LAW5_PARAMS[{sn}]: invalid lam_ham_ha/eps_qpe_ha")
                continue
            lam_ha = float(sched["lam_ham_ha"])
            eps_qpe = float(sched["eps_qpe_ha"])
            if lam_ha <= 0.0 or eps_qpe <= 0.0:
                errs.append(f"LAW5_PARAMS_BOUNDS[{sn}]: non-positive lam_ham_ha or eps_qpe_ha")
                continue

            exp_K = math.ceil(math.pi * lam_ha / (2.0 * eps_qpe))
            if not _ieq(sched.get("K_qpe_steps"), exp_K):
                errs.append(f"LAW5_QPE_STEPS[{sn}]: {sched.get('K_qpe_steps')} != {exp_K}")
            if not _is_strict_int(sched.get("ccz_per_step")) or sched["ccz_per_step"] < exp_toff_step:
                errs.append(f"LAW5_CCZ_STEP[{sn}]: ccz_per_step={sched.get('ccz_per_step')} < {exp_toff_step}")
                continue
            exp_tot_ccz = exp_K * sched["ccz_per_step"]
            if not _ieq(sched.get("total_ccz_qpe"), exp_tot_ccz):
                errs.append(f"LAW5_CCZ_TOTAL[{sn}]: total_ccz mismatch")

            # Surface code exact fixed-point recomputation
            sc = sched["surface_code_sc"]
            if not (_is_strict_int(sc.get("d")) and _is_strict_int(sc.get("n_factories"))
                    and _is_strict_int(sc.get("physical_qubits")) and _is_strict_int(sc.get("total_qec_rounds"))):
                errs.append(f"LAW6_SC_TYPES[{sn}]: invalid surface_code_sc integer field")
                continue
            dsc, nf = sc["d"], sc["n_factories"]
            cells = math.ceil(1.5 * exp_n_log)
            if sc["physical_qubits"] != cells * 2 * dsc * dsc + nf * 14 * dsc * dsc:
                errs.append(f"LAW6_SC_QUBITS[{sn}]: qubit conservation failed")
            if nf <= 0 or sc["total_qec_rounds"] < math.floor(exp_tot_ccz * max(5.5 * dsc / nf, 1.0)) - 1:
                errs.append(f"LAW9_SC_FACTORY[{sn}]: exceeds |CCZ> factory throughput limit")
            eps_sc = (cells + nf * 7) * sc["total_qec_rounds"] * 0.1 * (100.0 * p_phys) ** ((dsc + 1) / 2.0)
            if dsc < 5 or dsc % 2 == 0 or eps_sc > 0.0105:
                errs.append(f"LAW6_SC_ERR[{sn}]: eps_sc={eps_sc:.3e} > 0.01 (under-distanced d={dsc})")
            exp_qh_from_rep = sc["physical_qubits"] * sc["total_qec_rounds"] * 1.1e-6 / 3600.0
            if not _fclose(sc.get("qubit_hours"), round(exp_qh_from_rep, 1), rel_tol=1e-9, abs_tol=0.051):
                errs.append(f"LAW10_SC_QH[{sn}]: reported {sc.get('qubit_hours')} != {exp_qh_from_rep:.1f}")

            # Exact fixed-point recomputation of (d, nf, phys_sc, cycs_sc, qh_sc)
            d_ref = 21
            exp_nf = max(1, min(16, int(round(0.20 * cells * 2 / 14))))
            sc_infeasible = False
            for _ in range(6):
                cycs_iter = exp_tot_ccz * max(5.5 * d_ref / exp_nf, 1.0)
                d_new = next(
                    (
                        dd for dd in range(5, 61, 2)
                        if (cells + exp_nf * 7) * cycs_iter * 0.1 * (100.0 * p_phys) ** ((dd + 1) / 2.0) <= 0.01
                    ),
                    None,
                )
                if d_new is None:
                    errs.append(f"LAW6_SC_INFEASIBLE[{sn}]: no odd d <= 59 satisfies eps_sc <= 0.01")
                    sc_infeasible = True
                    break
                if d_new == d_ref:
                    break
                d_ref = d_new
            if sc_infeasible:
                continue
            exp_phys_sc = cells * 2 * d_ref * d_ref + exp_nf * 14 * d_ref * d_ref
            exp_cycs_sc = int(round(exp_tot_ccz * max(5.5 * d_ref / exp_nf, 1.0)))
            exp_qh_sc = round(exp_phys_sc * exp_cycs_sc * 1.1e-6 / 3600.0, 1)
            if not _ieq(sc["d"], d_ref):
                errs.append(f"LAW6_SC_EXACT_D[{sn}]: d={sc['d']} != recomputed {d_ref}")
            if not _ieq(sc["n_factories"], exp_nf):
                errs.append(f"LAW6_SC_EXACT_NF[{sn}]: n_factories={sc['n_factories']} != {exp_nf}")
            if not _ieq(sc["physical_qubits"], exp_phys_sc):
                errs.append(f"LAW6_SC_EXACT_Q[{sn}]: physical_qubits={sc['physical_qubits']} != {exp_phys_sc}")
            if not _ieq(sc["total_qec_rounds"], exp_cycs_sc):
                errs.append(f"LAW9_SC_EXACT_ROUNDS[{sn}]: total_qec_rounds={sc['total_qec_rounds']} != {exp_cycs_sc}")
            if not _fclose(sc.get("qubit_hours"), exp_qh_sc):
                errs.append(f"LAW10_SC_EXACT_QH[{sn}]: qubit_hours={sc.get('qubit_hours')} != {exp_qh_sc}")

            # BB qLDPC exact ladder recomputation
            ql = sched["qldpc_bb"]
            if ql.get("code") not in BB_SPECS:
                errs.append(f"LAW8_QLDPC_CODE[{sn}]: unknown code '{ql.get('code')}'")
                continue
            for qk in ("d", "n_modules", "n_factories", "factory_d", "physical_qubits", "total_qec_rounds"):
                if not _is_strict_int(ql.get(qk)):
                    errs.append(f"LAW8_QLDPC_TYPE[{sn}]: {qk} must be strict int")
            if errs and errs[-1].startswith(f"LAW8_QLDPC_TYPE[{sn}]"):
                continue

            dq_rep, qm_rep, ku_rep = BB_SPECS[ql["code"]]
            exp_m_rep = math.ceil(exp_n_log / ku_rep)
            if ql["n_modules"] != exp_m_rep or ql["physical_qubits"] != exp_m_rep * qm_rep + ql["n_factories"] * 14 * ql["factory_d"] ** 2:
                errs.append(f"LAW8_QLDPC_QUBITS[{sn}]: qLDPC conservation failed")
            eps_bb_rep = exp_m_rep * ql["total_qec_rounds"] * 0.1 * (p_phys / 0.006) ** ((dq_rep + 1) / 2.0)
            if eps_bb_rep > 0.0105:
                errs.append(f"LAW8_QLDPC_UNDERDISTANCED[{sn}]: {ql['code']} eps_bb={eps_bb_rep:.3e} > 0.01")

            # Exact ladder selection
            chosen_bb = BB_LADDER_ORDER[-1]
            for entry in BB_LADDER_ORDER:
                cn, dq_c, qm_c, ku_c = entry
                nm_c = math.ceil(exp_n_log / ku_c)
                df_c = max(dq_c, d_ref - 2)
                nfb_c = max(1, min(16, int(round(0.25 * (nm_c * qm_c) / max(14 * df_c * df_c, 1)))))
                cb_c = exp_tot_ccz * max(2.5 * dq_c / nfb_c, 1.0)
                if nm_c * cb_c * 0.1 * (p_phys / 0.006) ** ((dq_c + 1) / 2.0) <= 0.01:
                    chosen_bb = entry
                    break
            cn_exp, dq_exp, qm_exp, ku_exp = chosen_bb
            nm_exp = math.ceil(exp_n_log / ku_exp)
            df_exp = max(dq_exp, d_ref - 2)
            nfb_exp = max(1, min(16, int(round(0.25 * (nm_exp * qm_exp) / max(14 * df_exp * df_exp, 1)))))
            phys_ql_exp = nm_exp * qm_exp + nfb_exp * 14 * df_exp * df_exp
            cycs_ql_exp = int(round(exp_tot_ccz * max(2.5 * dq_exp / nfb_exp, 1.0)))
            qh_ql_exp = round(phys_ql_exp * cycs_ql_exp * 1.1e-6 / 3600.0, 1)

            if ql["code"] != cn_exp:
                errs.append(f"LAW8_QLDPC_EXACT_CODE[{sn}]: {ql['code']} != {cn_exp}")
            if not _ieq(ql["d"], dq_exp):
                errs.append(f"LAW8_QLDPC_EXACT_D[{sn}]: d={ql['d']} != {dq_exp}")
            if not _ieq(ql["n_modules"], nm_exp):
                errs.append(f"LAW8_QLDPC_EXACT_MOD[{sn}]: n_modules={ql['n_modules']} != {nm_exp}")
            if not _ieq(ql["factory_d"], df_exp):
                errs.append(f"LAW8_QLDPC_EXACT_FD[{sn}]: factory_d={ql['factory_d']} != {df_exp}")
            if not _ieq(ql["n_factories"], nfb_exp):
                errs.append(f"LAW8_QLDPC_EXACT_NF[{sn}]: n_factories={ql['n_factories']} != {nfb_exp}")
            if not _ieq(ql["physical_qubits"], phys_ql_exp):
                errs.append(f"LAW8_QLDPC_EXACT_Q[{sn}]: physical_qubits={ql['physical_qubits']} != {phys_ql_exp}")
            if not _ieq(ql["total_qec_rounds"], cycs_ql_exp):
                errs.append(f"LAW8_QLDPC_EXACT_ROUNDS[{sn}]: total_qec_rounds={ql['total_qec_rounds']} != {cycs_ql_exp}")
            if not _fclose(ql.get("qubit_hours_sc_clock"), qh_ql_exp):
                errs.append(f"LAW10_QLDPC_QH[{sn}]: qubit_hours_sc_clock={ql.get('qubit_hours_sc_clock')} != {qh_ql_exp}")

    # Law 11: THC SelectTHC angle-register & phase-gradient ancilla accounting (Issues #386 & #370)
    thc = bundle.get("thc_select_audit")
    if not isinstance(thc, dict):
        errs.append("LAW11_THC_MISSING: thc_select_audit missing from bundle")
        return errs

    tname = thc["benchmark"]
    for tk in (
        "num_mu", "num_spin_orb", "n_orb", "num_bits_theta", "keep_bitsize",
        "kr1", "kr2", "signature_qubits", "allocated_angle_pg_qubits",
        "required_angle_qubits", "required_phase_gradient_qubits",
        "required_angle_pg_qubits", "omitted_logical_ancillas",
        "qualtran_reported_qubits", "qualtran_true_qubits",
        "thc_rotations_givens_toffoli", "thc_rotations_qrom_toffoli",
        "ctrl_z_toffoli", "qualtran_toffoli", "qualtran_cswap", "qualtran_toff_equiv",
    ):
        if not _is_strict_int(thc.get(tk)):
            errs.append(f"LAW11_THC_TYPE[{tname}]: {tk} must be strict int")
    if errs and errs[-1].startswith(f"LAW11_THC_TYPE[{tname}]"):
        return errs

    n_spin = thc["num_spin_orb"]
    n_orb = n_spin // 2
    beta = thc["num_bits_theta"]
    m_thc = thc["num_mu"]
    kr1, kr2 = thc["kr1"], thc["kr2"]
    if n_spin <= 0 or n_spin % 2 != 0 or not _ieq(thc["n_orb"], n_orb):
        errs.append(f"LAW11_THC_NORB[{tname}]: n_orb={thc['n_orb']} != {n_spin}//2")
    if kr1 <= 0 or kr2 <= 0 or m_thc <= 0 or beta < 2 or thc["keep_bitsize"] <= 0:
        errs.append(f"LAW11_THC_BOUNDS[{tname}]: invalid THC parameters")
        return errs
    exp_angle_q = n_orb * beta
    exp_pg_q = beta
    exp_req_q = exp_angle_q + exp_pg_q
    alloc_q = thc["allocated_angle_pg_qubits"]
    exp_omitted_q = max(0, exp_req_q - alloc_q)
    if not _ieq(thc["required_angle_qubits"], exp_angle_q):
        errs.append(f"LAW11_THC_ANGLE_Q[{tname}]: {thc['required_angle_qubits']} != {exp_angle_q}")
    if not _ieq(thc["required_phase_gradient_qubits"], exp_pg_q):
        errs.append(f"LAW11_THC_PG_Q[{tname}]: {thc['required_phase_gradient_qubits']} != {exp_pg_q}")
    if not _ieq(thc["required_angle_pg_qubits"], exp_req_q):
        errs.append(f"LAW11_THC_REQ_Q[{tname}]: {thc['required_angle_pg_qubits']} != {exp_req_q}")
    if alloc_q < 0 or thc["qualtran_reported_qubits"] < thc["signature_qubits"] + alloc_q:
        errs.append(f"LAW11_THC_ALLOC_INV[{tname}]: reported={thc['qualtran_reported_qubits']} < sig+alloc")
    if not _ieq(thc["omitted_logical_ancillas"], exp_omitted_q):
        errs.append(f"LAW11_THC_OMITTED_ANC[{tname}]: {thc['omitted_logical_ancillas']} != {exp_omitted_q}")
    exp_true_thc_q = thc["qualtran_reported_qubits"] + exp_omitted_q
    if not _ieq(thc["qualtran_true_qubits"], exp_true_thc_q):
        errs.append(f"LAW11_THC_TRUE_QUBITS[{tname}]: {thc['qualtran_true_qubits']} != {exp_true_thc_q}")
    exp_ratio = round(exp_true_thc_q / thc["qualtran_reported_qubits"], 2) if thc["qualtran_reported_qubits"] > 0 else 0.0
    if not _fclose(thc.get("undercount_ratio"), exp_ratio):
        errs.append(f"LAW11_THC_RATIO[{tname}]: undercount_ratio={thc.get('undercount_ratio')} != {exp_ratio}")

    # Law 12: Independent first-principles SelectTHC gate-count conservation
    nodes = thc["thc_rotation_nodes"]
    seen_passes: set[tuple[bool, bool]] = set()
    sum_rot, sum_qrom, sum_rot_tot = 0, 0, 0
    for nd in nodes:
        for nk in ("mult", "data_bits_declared", "rot_toff", "qrom_toff", "toffoli"):
            if not _is_strict_int(nd.get(nk)):
                errs.append(f"LAW12_THC_NODE_TYPE[{tname}]: {nk} must be strict int")
        if errs and errs[-1].startswith(f"LAW12_THC_NODE_TYPE[{tname}]"):
            continue
        tb, adj, mult = bool(nd["two_body_only"]), bool(nd["is_adjoint"]), nd["mult"]
        seen_passes.add((tb, adj))
        if not _ieq(nd["data_bits_declared"], beta):
            errs.append(f"LAW12_THC_DATA_BITS[{tname}]: {nd['data_bits_declared']} != {beta}")
        exp_rot = n_spin * (beta - 2)
        if adj:
            if tb:
                exp_qrom = math.ceil(m_thc / kr1) + math.ceil(n_spin / (2 * kr1)) + kr1
            else:
                exp_qrom = math.ceil(m_thc / kr2) + kr2
        else:
            exp_qrom = (m_thc + n_orb) - 2 - (n_orb if tb else 0)
        exp_node_toff = exp_rot + exp_qrom
        if not (_ieq(nd["rot_toff"], exp_rot) and _ieq(nd["qrom_toff"], exp_qrom) and _ieq(nd["toffoli"], exp_node_toff)):
            errs.append(f"LAW12_THC_NODE_TOFF[{tname}](tb={tb},adj={adj}): {nd['toffoli']} != {exp_node_toff}")
        sum_rot += exp_rot * mult
        sum_qrom += exp_qrom * mult
        sum_rot_tot += exp_node_toff * mult

    required_passes = {(False, False), (False, True), (True, False), (True, True)}
    if len(nodes) != 4 or seen_passes != required_passes:
        errs.append(f"LAW12_THC_PASSES[{tname}]: expected all 4 THCRotations passes, got {sorted(seen_passes)}")
    if not (_ieq(thc["thc_rotations_givens_toffoli"], sum_rot) and _ieq(thc["thc_rotations_qrom_toffoli"], sum_qrom)):
        errs.append(f"LAW12_THC_SPLIT[{tname}]: Givens/QROM split mismatch")
    if thc["ctrl_z_toffoli"] < 1:
        errs.append(f"LAW12_THC_CTRLZ[{tname}]: missing 2-control ApplyControlledZs Toffoli")
    exp_thc_toff = sum_rot_tot + thc["ctrl_z_toffoli"]
    if not _ieq(thc["qualtran_toffoli"], exp_thc_toff):
        errs.append(f"LAW12_THC_TOFF_SUM[{tname}]: {thc['qualtran_toffoli']} != {exp_thc_toff}")
    exp_cswap = 4 * n_orb + 1 + m_thc.bit_length()
    if not _ieq(thc["qualtran_cswap"], exp_cswap):
        errs.append(f"LAW12_THC_CSWAP[{tname}]: {thc['qualtran_cswap']} != {exp_cswap}")
    if not _ieq(thc["qualtran_toff_equiv"], exp_thc_toff + exp_cswap):
        errs.append(f"LAW12_THC_TOFF_EQUIV[{tname}]: {thc['qualtran_toff_equiv']} != {exp_thc_toff + exp_cswap}")

    # Law 13: Canonical primary-input SHA-256 integrity binding
    stored_sha = bundle.get("bundle_integrity_sha256")
    if not isinstance(stored_sha, str) or len(stored_sha) != 64:
        errs.append("LAW13_INTEGRITY_MISSING: bundle_integrity_sha256 missing or malformed")
    else:
        exp_sha = _compute_qualtran_integrity_sha256(bundle)
        if stored_sha != exp_sha:
            errs.append(f"LAW13_INTEGRITY_SHA256: primary-input digest mismatch ({stored_sha[:12]} != {exp_sha[:12]})")

    return errs


# ---------------------------------------------------------------------------
# 2. General OpenQASM / Feynman .qc Audit Bundle Verifier (9 Laws + 6 Tampers)
# ---------------------------------------------------------------------------
def _select_expected_factory(total_t_count: int, p_phys: float, eps_magic_max: float) -> tuple[str, int, int, float, float, float] | None:
    if total_t_count <= 0:
        return ("NONE_CLIFFORD_ONLY", 0, 1, 0.0, 0.0, 0.0)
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
            return (name, tiles, outputs, cyc_per_d, p_out, tot_err)
    return None


def audit_qasm_bundle(bundle: dict[str, Any]) -> list[str]:
    """Independently verify all 9 conservation, exact-recomputation, physics & integrity laws on a QASM/.qc bundle."""
    errs: list[str] = []
    if bundle.get("schema") != "faultcore_qasm_audit_v2":
        errs.append(f"QASM_SCHEMA: unexpected schema '{bundle.get('schema')}'")
        return errs

    params = bundle.get("parameters")
    c = bundle.get("circuit")
    s = bundle.get("synthesis")
    f = bundle.get("factory")
    archs = bundle.get("architectures")
    if not all(isinstance(x, dict) for x in (params, c, s, f, archs)):
        errs.append("QASM_SCHEMA_STRUCTURE: missing required top-level section")
        return errs

    # Validate primary numeric parameters
    for pk in ("eps_synth", "eps_mem_max", "p_phys"):
        if not _is_strict_num(params.get(pk)):
            errs.append(f"QASM_PARAM_TYPE: parameters.{pk} must be finite number")
            return errs
    eps_synth = float(params["eps_synth"])
    eps_mem_max = float(params["eps_mem_max"])
    p_phys = float(params["p_phys"])
    if eps_synth <= 0.0 or eps_synth >= 1.0:
        errs.append(f"QASM_LAW2_EPS_SYNTH: parameters.eps_synth={eps_synth} not in (0, 1)")
    if eps_mem_max <= 0.0 or eps_mem_max > 0.01:
        errs.append(f"QASM_LAW6_POLICY: eps_mem_max={eps_mem_max} violates strict (0, 0.01] policy")
    if p_phys <= 0.0 or p_phys >= 0.006:
        errs.append(f"QASM_LAW6_P_PHYS: parameters.p_phys={p_phys} not in (0, 0.006)")
    if params.get("selected_arch") not in (*QASM_VALID_ARCHS, "all"):
        errs.append(f"QASM_PARAM_ARCH: invalid selected_arch '{params.get('selected_arch')}'")

    # Law 1: Strict circuit structural, register, gate-histogram & ancilla conservation
    circuit_int_keys = (
        "n_logical_declared", "n_active_qubits", "extra_decomp_ancillas",
        "ancilla_temp_and", "n_logical_total", "total_gates",
        "clifford_gates", "exact_t_gates", "toffoli_ccz_gates",
        "non_clifford_rotations", "identity_rotations", "clifford_rotations",
        "exact_t_rotations", "measurements", "resets",
        "circuit_depth", "non_clifford_depth",
    )
    for ck in circuit_int_keys:
        if not _is_strict_int(c.get(ck)) or c[ck] < 0:
            errs.append(f"QASM_LAW1_CIRCUIT_TYPE: circuit.{ck} must be non-negative int")
    if errs and any(e.startswith("QASM_LAW1_CIRCUIT_TYPE") for e in errs):
        return errs

    regs = c.get("registers")
    if not isinstance(regs, dict) or not regs:
        errs.append("QASM_LAW1_REGISTERS: circuit.registers must be non-empty dict")
    else:
        reg_sum = 0
        reg_ok = True
        for rname, rsz in regs.items():
            if not isinstance(rname, str) or not _is_strict_int(rsz) or rsz <= 0:
                errs.append(f"QASM_LAW1_REGISTERS: invalid register entry '{rname}': {rsz}")
                reg_ok = False
            else:
                reg_sum += rsz
        if reg_ok and reg_sum != c["n_logical_declared"]:
            errs.append(f"QASM_LAW1_REGISTERS: sum(registers)={reg_sum} != n_logical_declared={c['n_logical_declared']}")

    if c["n_logical_declared"] <= 0:
        errs.append("QASM_LAW1_DECLARED: n_logical_declared must be > 0")
        return errs
    if c["n_active_qubits"] > c["n_logical_declared"]:
        errs.append(f"QASM_LAW1_ACTIVE_QUBITS: {c['n_active_qubits']} > {c['n_logical_declared']}")

    exp_temp_and = 1 if c["toffoli_ccz_gates"] > 0 else 0
    if not _ieq(c["ancilla_temp_and"], exp_temp_and):
        errs.append(f"QASM_LAW1_TEMP_AND_ANCILLA: {c['ancilla_temp_and']} != {exp_temp_and}")
    exp_n_log = c["n_logical_declared"] + c["extra_decomp_ancillas"] + exp_temp_and
    if not _ieq(c["n_logical_total"], exp_n_log):
        errs.append(f"QASM_LAW1_HIDDEN_ANCILLA: n_logical_total={c['n_logical_total']} != {exp_n_log}")

    hist = c.get("gate_histogram")
    if not isinstance(hist, dict):
        errs.append("QASM_LAW1_HISTOGRAM: gate_histogram must be a dict")
    else:
        hist_sum = 0
        hist_ok = True
        for gname, gcnt in hist.items():
            if not isinstance(gname, str) or not _is_strict_int(gcnt) or gcnt < 0:
                errs.append(f"QASM_LAW1_HISTOGRAM: invalid count '{gname}': {gcnt}")
                hist_ok = False
            else:
                hist_sum += gcnt
        if hist_ok and hist_sum != c["total_gates"]:
            errs.append(f"QASM_LAW1_TOTAL_GATES: total_gates={c['total_gates']} != sum(gate_histogram)={hist_sum}")

    if c["non_clifford_depth"] > c["circuit_depth"]:
        errs.append(f"QASM_LAW1_DEPTH_BOUNDS: non_clifford_depth={c['non_clifford_depth']} > circuit_depth={c['circuit_depth']}")
    if c["exact_t_rotations"] > c["exact_t_gates"]:
        errs.append(f"QASM_LAW1_ROT_BOUNDS: exact_t_rotations={c['exact_t_rotations']} > exact_t_gates={c['exact_t_gates']}")
    if c["clifford_rotations"] > c["clifford_gates"]:
        errs.append(f"QASM_LAW1_ROT_BOUNDS: clifford_rotations={c['clifford_rotations']} > clifford_gates={c['clifford_gates']}")

    if eps_synth <= 0.0 or eps_synth >= 1.0 or p_phys <= 0.0 or p_phys >= 0.006 or eps_mem_max <= 0.0:
        return errs

    # Law 2: Exact rotation synthesis & Toffoli/T conservation (EVERY synthesis field bound)
    n_rot = c["non_clifford_rotations"]
    if n_rot > 0:
        exp_eps_per_rot = eps_synth / n_rot
        exp_t_rot = math.ceil(3.0 * math.log2(1.0 / exp_eps_per_rot) + 9.0)
        exp_t_floor = max(1, math.floor(3.0 * math.log2(1.0 / exp_eps_per_rot)))
    else:
        exp_eps_per_rot = 0.0
        exp_t_rot = 0
        exp_t_floor = 0

    if not _fclose(s.get("eps_synth"), eps_synth):
        errs.append(f"QASM_LAW2_EPS_SYNTH: synthesis.eps_synth={s.get('eps_synth')} != {eps_synth}")
    if not _fclose(s.get("eps_per_rot"), exp_eps_per_rot):
        errs.append(f"QASM_LAW2_EPS_PER_ROT: synthesis.eps_per_rot={s.get('eps_per_rot')} != {exp_eps_per_rot}")
    if not _ieq(s.get("t_per_rot_conservative"), exp_t_rot):
        errs.append(f"QASM_LAW2_ROT_SYNTH: t_per_rot_conservative={s.get('t_per_rot_conservative')} != {exp_t_rot}")
    if not _ieq(s.get("t_per_rot_rs_floor"), exp_t_floor):
        errs.append(f"QASM_LAW2_ROT_FLOOR: t_per_rot_rs_floor={s.get('t_per_rot_rs_floor')} != {exp_t_floor}")
    if not _ieq(s.get("t_from_exact_t"), c["exact_t_gates"]):
        errs.append(f"QASM_LAW2_EXACT_T: t_from_exact_t={s.get('t_from_exact_t')} != {c['exact_t_gates']}")
    exp_t_toff = 4 * c["toffoli_ccz_gates"]
    if not _ieq(s.get("t_from_toffoli_4t"), exp_t_toff):
        errs.append(f"QASM_LAW2_TOFFOLI_4T: {s.get('t_from_toffoli_4t')} != {exp_t_toff}")
    exp_t_from_rot = n_rot * exp_t_rot
    if not _ieq(s.get("t_from_rotations"), exp_t_from_rot):
        errs.append(f"QASM_LAW2_DROPPED_ROTATION: t_from_rotations={s.get('t_from_rotations')} != {exp_t_from_rot}")
    exp_tot_t = c["exact_t_gates"] + exp_t_toff + exp_t_from_rot
    if not _ieq(s.get("total_t_count"), exp_tot_t):
        errs.append(f"QASM_LAW2_TOTAL_T: total_t_count={s.get('total_t_count')} != {exp_tot_t}")
    exp_min_floor = c["exact_t_gates"] + exp_t_toff + n_rot * exp_t_floor
    if not _ieq(s.get("min_deterministic_t_floor"), exp_min_floor):
        errs.append(f"QASM_LAW2_T_FLOOR: {s.get('min_deterministic_t_floor')} != {exp_min_floor}")
    exp_ccz_eq = math.ceil(exp_tot_t / 4.0) if exp_tot_t > 0 else 0
    if not _ieq(s.get("ccz_equiv_count"), exp_ccz_eq):
        errs.append(f"QASM_LAW2_CCZ_EQUIV: ccz_equiv_count={s.get('ccz_equiv_count')} != {exp_ccz_eq}")

    # Law 3: Exact magic-state distillation factory tier selection & error recomputation
    exp_fac = _select_expected_factory(exp_tot_t, p_phys, eps_mem_max)
    if exp_fac is None:
        errs.append(f"QASM_LAW3_INFEASIBLE_FACTORY: no factory tier satisfies eps_magic <= {eps_mem_max}")
        return errs
    exp_proto, f_tiles, f_out, f_cyc_d, exp_p_out, exp_tot_magic_err = exp_fac

    proto = f.get("protocol")
    if proto not in QASM_FACTORY_META:
        errs.append(f"QASM_LAW3_FACTORY_PROTO: unknown protocol '{proto}'")
        return errs
    if proto != exp_proto:
        errs.append(f"QASM_LAW3_FACTORY_TIER: protocol='{proto}' != expected '{exp_proto}'")
    if not _ieq(f.get("tiles_per_factory"), f_tiles) or not _ieq(f.get("batch_outputs"), f_out):
        errs.append(f"QASM_LAW3_FACTORY_SPEC: spec mismatch for {exp_proto}")
    if not _fclose(f.get("cycles_per_batch_per_d"), f_cyc_d):
        errs.append(f"QASM_LAW3_FACTORY_CYCLES: cycles_per_batch_per_d={f.get('cycles_per_batch_per_d')} != {f_cyc_d}")
    if not _fclose(f.get("p_out"), exp_p_out):
        errs.append(f"QASM_LAW3_FACTORY_POUT: p_out={f.get('p_out')} != {exp_p_out}")
    if not _fclose(f.get("total_magic_error"), exp_tot_magic_err):
        errs.append(f"QASM_LAW3_MAGIC_ERR: total_magic_error={f.get('total_magic_error')} != {exp_tot_magic_err}")
    if exp_tot_magic_err > eps_mem_max * 1.000001:
        errs.append(f"QASM_LAW3_MAGIC_ERR_BOUND: total_magic_error={exp_tot_magic_err:.3e} > {eps_mem_max}")

    # Laws 4-7: Exact per-architecture recomputation across surface, na_aft, qccd
    exp_surface_d: int | None = None
    for ak in ("surface", "na_aft", "qccd"):
        if ak not in archs or not isinstance(archs[ak], dict):
            errs.append(f"QASM_LAW4_MISSING_ARCH: '{ak}' missing")
            continue
        a = archs[ak]
        routing, cyc_s = QASM_ARCH_META[ak]
        exp_tiles = math.ceil(routing * exp_n_log)
        exp_nf = 0 if exp_tot_t == 0 else max(1, min(16, int(round(0.25 * exp_tiles / max(f_tiles, 1)))))

        # Independently find minimal odd d <= 61 satisfying eps_mem <= eps_mem_max
        exp_d = None
        exp_rounds = 0
        exp_eps_mem = 1.0
        for cand_d in range(3, 63, 2):
            if exp_tot_t == 0:
                cand_rounds = max(c["circuit_depth"], 1) * cand_d
            else:
                cand_supply = math.ceil(exp_tot_t * (f_cyc_d * cand_d / f_out) / exp_nf)
                cand_depth = max(c["non_clifford_depth"], 1) * cand_d
                cand_rounds = max(cand_supply, cand_depth)
            p_l = 0.1 * ((100.0 * p_phys) ** ((cand_d + 1) / 2.0))
            cand_eps = (exp_tiles + exp_nf * f_tiles) * cand_rounds * p_l
            if cand_eps <= eps_mem_max:
                exp_d = cand_d
                exp_rounds = cand_rounds
                exp_eps_mem = cand_eps
                break
        if exp_d is None:
            errs.append(f"QASM_LAW6_INFEASIBLE[{ak}]: no odd d <= 61 satisfies eps_mem <= {eps_mem_max}")
            continue
        if ak == "surface":
            exp_surface_d = exp_d

        if not all(_is_strict_int(a.get(k)) for k in (
            "d", "factory_d", "data_tiles", "n_modules", "n_factories",
            "factory_tiles_each", "data_physical_qubits", "factory_physical_qubits",
            "physical_qubits", "total_qec_rounds",
        )):
            errs.append(f"QASM_LAW4_INT_TYPE[{ak}]: integer architecture field invalid")
            continue

        d_rep = a["d"]
        nf_rep = a["n_factories"]
        rounds_rep = a["total_qec_rounds"]

        # First check physical conservation, causality & distance threshold (clear root-cause diagnostics)
        if d_rep < 3 or d_rep % 2 == 0:
            errs.append(f"QASM_LAW6_INVALID_D[{ak}]: d={d_rep} must be odd >= 3")
        rep_data_phys = exp_tiles * 2 * d_rep * d_rep
        rep_fact_phys = nf_rep * f_tiles * 2 * d_rep * d_rep
        rep_phys = rep_data_phys + rep_fact_phys
        if a["data_tiles"] != exp_tiles or a["data_physical_qubits"] != rep_data_phys:
            errs.append(f"QASM_LAW4_DATA_QUBITS[{ak}]: data qubit conservation failed")
        if a["factory_physical_qubits"] != rep_fact_phys:
            errs.append(f"QASM_LAW4_FACTORY_QUBITS[{ak}]: factory qubit conservation failed")
        if a["physical_qubits"] != rep_phys:
            errs.append(f"QASM_LAW4_TOTAL_QUBITS[{ak}]: {a['physical_qubits']} != {rep_phys}")
        if exp_tot_t > 0:
            if nf_rep <= 0:
                errs.append(f"QASM_LAW5_NO_FACTORY[{ak}]: T={exp_tot_t} > 0 with n_factories={nf_rep}")
                min_rounds = 1
            else:
                min_supply = math.ceil(exp_tot_t * (f_cyc_d * d_rep / f_out) / nf_rep)
                min_depth = max(c["non_clifford_depth"], 1) * d_rep
                min_rounds = max(min_supply, min_depth)
        else:
            min_rounds = max(c["circuit_depth"], 1) * d_rep
        if rounds_rep < min_rounds:
            errs.append(f"QASM_LAW5_ACAUSAL_SUPPLY[{ak}]: rounds={rounds_rep} < causal bound {min_rounds}")
        eps_rep_calc = (exp_tiles + nf_rep * f_tiles) * rounds_rep * 0.1 * ((100.0 * p_phys) ** ((d_rep + 1) / 2.0))
        if eps_rep_calc > eps_mem_max * 1.000001:
            errs.append(f"QASM_LAW6_UNDERDISTANCED[{ak}]: d={d_rep} yields eps_mem={eps_rep_calc:.3e} > {eps_mem_max}")

        # Now enforce exact recomputed equality for EVERY field of this architecture
        exp_data_phys = exp_tiles * 2 * exp_d * exp_d
        exp_fact_phys = exp_nf * f_tiles * 2 * exp_d * exp_d
        exp_phys = exp_data_phys + exp_fact_phys
        exp_wall = exp_rounds * cyc_s
        exp_qh = exp_phys * exp_wall / 3600.0

        if a.get("arch") != ak:
            errs.append(f"QASM_LAW4_ARCH_KEY[{ak}]: arch='{a.get('arch')}' != '{ak}'")
        if a.get("code") != f"Surface_d{exp_d}":
            errs.append(f"QASM_LAW6_CODE[{ak}]: code='{a.get('code')}' != 'Surface_d{exp_d}'")
        if not _ieq(a["d"], exp_d):
            errs.append(f"QASM_LAW6_EXACT_D[{ak}]: d={a['d']} != recomputed {exp_d}")
        if not _ieq(a["factory_d"], exp_d):
            errs.append(f"QASM_LAW4_FACTORY_D[{ak}]: factory_d={a['factory_d']} != {exp_d}")
        if not _ieq(a["n_modules"], exp_tiles):
            errs.append(f"QASM_LAW4_N_MODULES[{ak}]: n_modules={a['n_modules']} != {exp_tiles}")
        if not _ieq(a["n_factories"], exp_nf):
            errs.append(f"QASM_LAW4_N_FACTORIES[{ak}]: n_factories={a['n_factories']} != {exp_nf}")
        if a.get("factory_protocol") != exp_proto:
            errs.append(f"QASM_LAW3_ARCH_FACTORY_PROTO[{ak}]: '{a.get('factory_protocol')}' != '{exp_proto}'")
        if not _ieq(a["factory_tiles_each"], f_tiles):
            errs.append(f"QASM_LAW4_FACTORY_TILES[{ak}]: factory_tiles_each={a['factory_tiles_each']} != {f_tiles}")
        if not _ieq(a["data_physical_qubits"], exp_data_phys):
            errs.append(f"QASM_LAW4_EXACT_DATA_Q[{ak}]: {a['data_physical_qubits']} != {exp_data_phys}")
        if not _ieq(a["factory_physical_qubits"], exp_fact_phys):
            errs.append(f"QASM_LAW4_EXACT_FACT_Q[{ak}]: {a['factory_physical_qubits']} != {exp_fact_phys}")
        if not _ieq(a["physical_qubits"], exp_phys):
            errs.append(f"QASM_LAW4_EXACT_PHYS_Q[{ak}]: {a['physical_qubits']} != {exp_phys}")
        if not _fclose(a.get("cycle_time_s"), cyc_s):
            errs.append(f"QASM_LAW7_CYCLE_TIME[{ak}]: cycle_time_s={a.get('cycle_time_s')} != {cyc_s}")
        if not _ieq(a["total_qec_rounds"], exp_rounds):
            errs.append(f"QASM_LAW5_EXACT_ROUNDS[{ak}]: total_qec_rounds={a['total_qec_rounds']} != {exp_rounds}")
        if not _fclose(a.get("eps_mem"), exp_eps_mem):
            errs.append(f"QASM_LAW6_EPS_MEM[{ak}]: eps_mem={a.get('eps_mem')} != {exp_eps_mem}")
        if not _fclose(a.get("eps_mem_max"), eps_mem_max):
            errs.append(f"QASM_LAW6_EPS_MEM_MAX[{ak}]: eps_mem_max={a.get('eps_mem_max')} != {eps_mem_max}")
        if not _fclose(a.get("wall_time_s"), exp_wall):
            errs.append(f"QASM_LAW7_WALL_TIME[{ak}]: wall_time_s={a.get('wall_time_s')} != {exp_wall}")
        if not _fclose(a.get("qubit_hours"), exp_qh):
            errs.append(f"QASM_LAW7_QUBIT_HOURS[{ak}]: qubit_hours={a.get('qubit_hours')} != {exp_qh}")

    # BB qLDPC exact ladder recomputation
    if "bb_qldpc" not in archs or not isinstance(archs["bb_qldpc"], dict):
        errs.append("QASM_LAW4_MISSING_ARCH: 'bb_qldpc' missing")
    elif exp_surface_d is not None:
        b = archs["bb_qldpc"]
        bb_cyc_s = 1.1e-6
        chosen_bb = None
        for code_name, dq, qm, ku in BB_LADDER_ORDER:
            n_mod = math.ceil(exp_n_log / ku)
            df = max(exp_surface_d, 5)
            n_fac = 0 if exp_tot_t == 0 else max(1, min(16, int(round(0.25 * (n_mod * qm) / max(f_tiles * 2 * df * df, 1)))))
            if exp_tot_t == 0:
                rds = max(c["circuit_depth"], 1) * dq
            else:
                sup = math.ceil(exp_tot_t * (f_cyc_d * df / f_out) / n_fac)
                dep = max(c["non_clifford_depth"], 1) * dq
                rds = max(sup, dep)
            p_bb = 0.1 * ((p_phys / 0.006) ** ((dq + 1) / 2.0))
            p_sc_f = 0.1 * ((100.0 * p_phys) ** ((df + 1) / 2.0))
            eps_bb = n_mod * rds * p_bb + (n_fac * f_tiles) * rds * p_sc_f
            if eps_bb <= eps_mem_max:
                chosen_bb = (code_name, dq, qm, ku, n_mod, df, n_fac, rds, eps_bb)
                break

        if chosen_bb is None:
            errs.append(f"QASM_LAW6_INFEASIBLE[bb_qldpc]: no BB code up to BB1008_d38 satisfies eps_mem <= {eps_mem_max}")
        elif not all(_is_strict_int(b.get(k)) for k in (
            "d", "factory_d", "data_tiles", "n_modules", "n_factories",
            "factory_tiles_each", "data_physical_qubits", "factory_physical_qubits",
            "physical_qubits", "total_qec_rounds",
        )):
            errs.append("QASM_LAW4_INT_TYPE[bb_qldpc]: integer architecture field invalid")
        else:
            exp_code, exp_dq, exp_qm, _, exp_mod, exp_df, exp_nf, exp_rounds, exp_eps_bb = chosen_bb
            exp_data_phys = exp_mod * exp_qm
            exp_fact_phys = exp_nf * f_tiles * 2 * exp_df * exp_df
            exp_phys = exp_data_phys + exp_fact_phys
            exp_wall = exp_rounds * bb_cyc_s
            exp_qh = exp_phys * exp_wall / 3600.0

            code_rep = b.get("code")
            if code_rep not in BB_SPECS:
                errs.append(f"QASM_LAW4_BB_CODE: unknown BB code '{code_rep}'")
            else:
                dq_r, qm_r, ku_r = BB_SPECS[code_rep]
                mod_r = math.ceil(exp_n_log / ku_r)
                eps_r = (
                    mod_r * b["total_qec_rounds"] * 0.1 * ((p_phys / 0.006) ** ((dq_r + 1) / 2.0))
                    + (b["n_factories"] * f_tiles) * b["total_qec_rounds"] * 0.1 * ((100.0 * p_phys) ** ((b["factory_d"] + 1) / 2.0))
                )
                if eps_r > eps_mem_max * 1.000001:
                    errs.append(f"QASM_LAW6_UNDERDISTANCED[bb_qldpc]: {code_rep} yields eps_mem={eps_r:.3e} > {eps_mem_max}")

            if b.get("arch") != "bb_qldpc":
                errs.append(f"QASM_LAW4_ARCH_KEY[bb_qldpc]: arch='{b.get('arch')}' != 'bb_qldpc'")
            if code_rep != exp_code:
                errs.append(f"QASM_LAW6_BB_EXACT_CODE[bb_qldpc]: code='{code_rep}' != '{exp_code}'")
            if not _ieq(b["d"], exp_dq):
                errs.append(f"QASM_LAW4_BB_D[bb_qldpc]: d={b['d']} != {exp_dq}")
            if not _ieq(b["factory_d"], exp_df):
                errs.append(f"QASM_LAW4_BB_FACTORY_D[bb_qldpc]: factory_d={b['factory_d']} != {exp_df}")
            if not _ieq(b["data_tiles"], exp_mod):
                errs.append(f"QASM_LAW4_BB_DATA_TILES[bb_qldpc]: data_tiles={b['data_tiles']} != {exp_mod}")
            if not _ieq(b["n_modules"], exp_mod):
                errs.append(f"QASM_LAW4_BB_MOD[bb_qldpc]: n_modules={b['n_modules']} != {exp_mod}")
            if not _ieq(b["n_factories"], exp_nf):
                errs.append(f"QASM_LAW4_BB_FACTORIES[bb_qldpc]: n_factories={b['n_factories']} != {exp_nf}")
            if b.get("factory_protocol") != exp_proto:
                errs.append(f"QASM_LAW3_ARCH_FACTORY_PROTO[bb_qldpc]: '{b.get('factory_protocol')}' != '{exp_proto}'")
            if not _ieq(b["factory_tiles_each"], f_tiles):
                errs.append(f"QASM_LAW4_BB_FACTORY_TILES[bb_qldpc]: factory_tiles_each={b['factory_tiles_each']} != {f_tiles}")
            if not _ieq(b["data_physical_qubits"], exp_data_phys):
                errs.append(f"QASM_LAW4_BB_DATA_Q[bb_qldpc]: {b['data_physical_qubits']} != {exp_data_phys}")
            if not _ieq(b["factory_physical_qubits"], exp_fact_phys):
                errs.append(f"QASM_LAW4_BB_FACT_Q[bb_qldpc]: {b['factory_physical_qubits']} != {exp_fact_phys}")
            if not _ieq(b["physical_qubits"], exp_phys):
                errs.append(f"QASM_LAW4_BB_QUBITS[bb_qldpc]: {b['physical_qubits']} != {exp_phys}")
            if not _fclose(b.get("cycle_time_s"), bb_cyc_s):
                errs.append(f"QASM_LAW7_CYCLE_TIME[bb_qldpc]: cycle_time_s={b.get('cycle_time_s')} != {bb_cyc_s}")
            if not _ieq(b["total_qec_rounds"], exp_rounds):
                errs.append(f"QASM_LAW5_EXACT_ROUNDS[bb_qldpc]: total_qec_rounds={b['total_qec_rounds']} != {exp_rounds}")
            if not _fclose(b.get("eps_mem"), exp_eps_bb):
                errs.append(f"QASM_LAW6_EPS_MEM[bb_qldpc]: eps_mem={b.get('eps_mem')} != {exp_eps_bb}")
            if not _fclose(b.get("eps_mem_max"), eps_mem_max):
                errs.append(f"QASM_LAW6_EPS_MEM_MAX[bb_qldpc]: eps_mem_max={b.get('eps_mem_max')} != {eps_mem_max}")
            if not _fclose(b.get("wall_time_s"), exp_wall):
                errs.append(f"QASM_LAW7_WALL_TIME[bb_qldpc]: wall_time_s={b.get('wall_time_s')} != {exp_wall}")
            if not _fclose(b.get("qubit_hours"), exp_qh):
                errs.append(f"QASM_LAW7_QUBIT_HOURS[bb_qldpc]: qubit_hours={b.get('qubit_hours')} != {exp_qh}")

    # Law 8: Claim-audit verdict consistency (cannot forge a failing claim to PASS)
    if "claim_audit" in bundle:
        ca = bundle["claim_audit"]
        if ca.get("verdict") == "PASS":
            cl = ca.get("claim", {})
            c_arch = ca.get("arch", "surface")
            if "claimed_logical_qubits" in cl and int(cl["claimed_logical_qubits"]) < exp_n_log:
                errs.append("QASM_LAW8_FORGED_CLAIM_PASS: hidden ancilla claim marked PASS")
            if "claimed_rotation_count" in cl and int(cl["claimed_rotation_count"]) < n_rot:
                errs.append("QASM_LAW8_FORGED_CLAIM_PASS: dropped rotation claim marked PASS")
            if "claimed_t_count" in cl and int(cl["claimed_t_count"]) < exp_min_floor:
                errs.append("QASM_LAW8_FORGED_CLAIM_PASS: undercounted T claim marked PASS")
            if c_arch in QASM_ARCH_META and "claimed_code_distance" in cl:
                cd = int(cl["claimed_code_distance"])
                cn_f = int(cl.get("claimed_n_factories", archs[c_arch]["n_factories"]))
                c_rds = int(cl.get("claimed_qec_rounds", archs[c_arch]["total_qec_rounds"]))
                r_ov, _ = QASM_ARCH_META[c_arch]
                c_tiles = math.ceil(r_ov * exp_n_log)
                c_eps = (c_tiles + cn_f * f_tiles) * c_rds * 0.1 * ((100.0 * p_phys) ** ((cd + 1) / 2.0))
                if cd < 3 or c_eps > eps_mem_max * 1.05:
                    errs.append("QASM_LAW8_FORGED_CLAIM_PASS: under-distanced claim marked PASS")

    # Law 9: Canonical primary-input & circuit-summary SHA-256 integrity binding
    stored_sha = bundle.get("bundle_integrity_sha256")
    if not isinstance(stored_sha, str) or len(stored_sha) != 64:
        errs.append("QASM_LAW9_INTEGRITY_MISSING: bundle_integrity_sha256 missing or malformed")
    else:
        exp_sha = _compute_qasm_integrity_sha256(bundle)
        if stored_sha != exp_sha:
            errs.append(f"QASM_LAW9_INTEGRITY_SHA256: primary-input digest mismatch ({stored_sha[:12]} != {exp_sha[:12]})")

    return errs


# ---------------------------------------------------------------------------
# 3. Independent Zero-Shared-Code Source Circuit Re-Parser (`--source`)
# ---------------------------------------------------------------------------
_REF_BINOPS = {
    ast.Add: operator.add, ast.Sub: operator.sub,
    ast.Mult: operator.mul, ast.Div: operator.truediv, ast.Pow: operator.pow,
}
_REF_INT_BINOPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Pow: operator.pow,
}
_REF_UNOPS = {ast.UAdd: operator.pos, ast.USub: operator.neg}
_REF_FUNCS = {
    "sin": math.sin, "cos": math.cos, "tan": math.tan,
    "asin": math.asin, "acos": math.acos, "atan": math.atan,
    "sqrt": math.sqrt, "exp": math.exp, "ln": math.log, "log": math.log, "abs": abs,
}
_REF_CONSTS = {"pi": math.pi, "tau": math.tau, "e": math.e}
_REF_CLIFF_1Q = {"id", "i", "x", "y", "z", "h", "s", "sdg", "sx", "sxdg", "sy", "sydg"}
_REF_CLIFF_2Q = {"cx", "cnot", "cy", "cz", "swap", "iswap", "ecr", "dcx"}
_REF_EXACT_T = {"t", "tdg"}
_REF_TOFF_3Q = {"ccx", "toffoli", "ccz", "cswap", "fredkin"}
_REF_ROT_1Q = {"rz", "rx", "ry", "p", "phase", "u1"}
_REF_ROT_2Q = {"rxx", "ryy", "rzz", "rzx"}
_REF_ROT_CTRL = {"crz", "crx", "cry"}
_REF_ROT_CPHASE = {"cp", "cu1", "cphase"}


def _ref_eval_int(expr: str, env: dict[str, int]) -> int:
    s = expr.strip().replace("^", "**")
    tree = ast.parse(s, mode="eval")

    def _ev(node: ast.AST) -> int:
        if isinstance(node, ast.Expression):
            return _ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return int(node.value)
        if isinstance(node, ast.Name) and node.id in env:
            return int(env[node.id])
        if isinstance(node, ast.BinOp) and type(node.op) in _REF_INT_BINOPS:
            lv, rv = _ev(node.left), _ev(node.right)
            if isinstance(node.op, ast.Pow) and rv < 0:
                raise ValueError(f"Negative exponent in '{expr}'")
            return int(_REF_INT_BINOPS[type(node.op)](lv, rv))
        if isinstance(node, ast.UnaryOp) and type(node.op) in _REF_UNOPS:
            return int(_REF_UNOPS[type(node.op)](_ev(node.operand)))
        raise ValueError(f"Unsupported integer expr: '{expr}'")

    return _ev(tree)


def _ref_eval_angle(expr: str, env: dict[str, float]) -> float:
    s = expr.strip().replace("^", "**")
    tree = ast.parse(s, mode="eval")
    loc = dict(_REF_CONSTS)
    loc.update(env)

    def _ev(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return _ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return float(node.value)
        if isinstance(node, ast.Name) and node.id in loc:
            return float(loc[node.id])
        if isinstance(node, ast.BinOp) and type(node.op) in _REF_BINOPS:
            return float(_REF_BINOPS[type(node.op)](_ev(node.left), _ev(node.right)))
        if isinstance(node, ast.UnaryOp) and type(node.op) in _REF_UNOPS:
            return float(_REF_UNOPS[type(node.op)](_ev(node.operand)))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _REF_FUNCS:
            return float(_REF_FUNCS[node.func.id](*(_ev(a) for a in node.args)))
        raise ValueError(f"Unsupported angle expr: '{expr}'")

    return _ev(tree)


def _ref_split_stmts(text: str) -> list[str]:
    stmts: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in text:
        buf.append(ch)
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                raise ValueError("Unbalanced '}'")
            if depth == 0:
                st = "".join(buf).strip()
                if st:
                    stmts.append(st)
                buf = []
        elif ch == ";" and depth == 0:
            st = "".join(buf[:-1]).strip()
            if st:
                stmts.append(st)
            buf = []
    rem = "".join(buf).strip()
    if rem:
        stmts.append(rem)
    if depth != 0:
        raise ValueError("Unbalanced '{'")
    return stmts


def _ref_split_csv(s: str) -> list[str]:
    out: list[str] = []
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
            tok = "".join(buf).strip()
            if tok:
                out.append(tok)
            buf = []
        else:
            buf.append(ch)
    rem = "".join(buf).strip()
    if rem:
        out.append(rem)
    return out


def _ref_parse_call(stmt: str) -> tuple[str, list[str], list[str]]:
    s = stmt.strip()
    m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*", s)
    if not m:
        raise ValueError(f"Malformed statement: '{stmt}'")
    name = m.group(1)
    rest = s[m.end():].strip()
    params: list[str] = []
    if rest.startswith("("):
        depth = 0
        end_i = -1
        for i, ch in enumerate(rest):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    end_i = i
                    break
        if end_i < 0:
            raise ValueError(f"Unbalanced '(' in '{stmt}'")
        params = _ref_split_csv(rest[1:end_i])
        rest = rest[end_i + 1:].strip()
    return name, params, _ref_split_csv(rest)


def _ref_is_qc(text: str, source_name: str) -> bool:
    if source_name.lower().endswith(".qc"):
        return True
    has_v = False
    for raw in text.splitlines():
        ln = raw.split("#", 1)[0].strip()
        if not ln:
            continue
        if ln.startswith("OPENQASM"):
            return False
        if ln.startswith(".v "):
            has_v = True
        elif ln.upper() == "BEGIN" and has_v:
            return True
    return False


def _ref_parse_qc(text: str) -> dict[str, Any]:
    wire_map: dict[str, int] = {}
    wires: list[str] = []
    state = "HEADER"
    c = {
        "total_gates": 0, "clifford_gates": 0, "exact_t_gates": 0, "toffoli_ccz_gates": 0,
        "non_clifford_rotations": 0, "identity_rotations": 0, "clifford_rotations": 0,
        "exact_t_rotations": 0, "measurements": 0, "resets": 0, "extra_decomp_ancillas": 0,
    }
    hist: dict[str, int] = {}
    active: set[int] = set()
    l_all: dict[int, int] = {}
    l_nc: dict[int, int] = {}

    def _rec(qids: list[int], is_nc: bool) -> None:
        for q in qids:
            active.add(q)
        pa = max((l_all.get(q, 0) for q in qids), default=0) + 1
        pn = max((l_nc.get(q, 0) for q in qids), default=0) + (1 if is_nc else 0)
        for q in qids:
            l_all[q] = pa
            l_nc[q] = pn

    for raw in text.splitlines():
        ln = raw.split("#", 1)[0].strip()
        if not ln:
            continue
        if state == "HEADER":
            if ln in ("BEGIN", "begin"):
                if not wires:
                    raise ValueError("Missing .v before BEGIN")
                state = "BODY"
                continue
            toks = ln.split()
            if toks[0] == ".v":
                for w in toks[1:]:
                    if w in wire_map:
                        raise ValueError(f"Duplicate wire '{w}'")
                    wire_map[w] = len(wires)
                    wires.append(w)
            elif toks[0] not in (".i", ".o", ".c", ".ol"):
                raise ValueError(f"Unknown .qc directive '{ln}'")
        elif state == "BODY":
            if ln in ("END", "end"):
                state = "DONE"
                continue
            toks = ln.split()
            op, args = toks[0], toks[1:]
            if not args or len(set(args)) != len(args) or any(w not in wire_map for w in args):
                raise ValueError(f"Invalid .qc operands in '{ln}'")
            qids = [wire_map[w] for w in args]
            ar = len(qids)
            c["total_gates"] += 1
            if op in ("H", "h") and ar == 1:
                c["clifford_gates"] += 1; hist["h"] = hist.get("h", 0) + 1; _rec(qids, False)
            elif op in ("X", "x") and ar == 1:
                c["clifford_gates"] += 1; hist["x"] = hist.get("x", 0) + 1; _rec(qids, False)
            elif op in ("Y", "y") and ar == 1:
                c["clifford_gates"] += 1; hist["y"] = hist.get("y", 0) + 1; _rec(qids, False)
            elif op in ("Z", "z") and ar == 1:
                c["clifford_gates"] += 1; hist["z"] = hist.get("z", 0) + 1; _rec(qids, False)
            elif op in ("Z", "z") and ar == 2:
                c["clifford_gates"] += 1; hist["cz"] = hist.get("cz", 0) + 1; _rec(qids, False)
            elif op in ("Z", "z") and ar == 3:
                c["toffoli_ccz_gates"] += 1; hist["ccz"] = hist.get("ccz", 0) + 1; _rec(qids, True)
            elif op in ("Zd", "zd") and ar == 3:
                c["toffoli_ccz_gates"] += 1; hist["ccz_dg"] = hist.get("ccz_dg", 0) + 1; _rec(qids, True)
            elif op in ("S", "s", "P", "p") and ar == 1:
                c["clifford_gates"] += 1; hist["s"] = hist.get("s", 0) + 1; _rec(qids, False)
            elif op in ("S*", "s*", "P*", "p*") and ar == 1:
                c["clifford_gates"] += 1; hist["sdg"] = hist.get("sdg", 0) + 1; _rec(qids, False)
            elif op in ("T", "t") and ar == 1:
                c["exact_t_gates"] += 1; hist["t"] = hist.get("t", 0) + 1; _rec(qids, True)
            elif op in ("T*", "t*") and ar == 1:
                c["exact_t_gates"] += 1; hist["tdg"] = hist.get("tdg", 0) + 1; _rec(qids, True)
            elif op in ("tof", "TOF") and ar == 1:
                c["clifford_gates"] += 1; hist["x"] = hist.get("x", 0) + 1; _rec(qids, False)
            elif op in ("tof", "TOF") and ar == 2:
                c["clifford_gates"] += 1; hist["cx"] = hist.get("cx", 0) + 1; _rec(qids, False)
            elif op in ("tof", "TOF") and ar == 3:
                c["toffoli_ccz_gates"] += 1; hist["ccx"] = hist.get("ccx", 0) + 1; _rec(qids, True)
            elif op in ("cnot", "CNOT") and ar == 2:
                c["clifford_gates"] += 1; hist["cx"] = hist.get("cx", 0) + 1; _rec(qids, False)
            elif op in ("swap", "SWAP") and ar == 2:
                c["clifford_gates"] += 1; hist["swap"] = hist.get("swap", 0) + 1; _rec(qids, False)
            else:
                raise ValueError(f"Unsupported .qc gate '{ln}'")
        else:
            raise ValueError(f"Trailing content after END: '{ln}'")

    if state != "DONE" or not wires:
        raise ValueError("Incomplete .qc file")
    n_decl = len(wires)
    anc_t = 1 if c["toffoli_ccz_gates"] > 0 else 0
    return {
        "qasm_version": "feynman-qc", "registers": {"qc_wires": n_decl},
        "n_logical_declared": n_decl, "n_active_qubits": len(active),
        "extra_decomp_ancillas": 0, "ancilla_temp_and": anc_t, "n_logical_total": n_decl + anc_t,
        "total_gates": c["total_gates"], "clifford_gates": c["clifford_gates"],
        "exact_t_gates": c["exact_t_gates"], "toffoli_ccz_gates": c["toffoli_ccz_gates"],
        "non_clifford_rotations": 0, "identity_rotations": 0, "clifford_rotations": 0,
        "exact_t_rotations": 0, "measurements": 0, "resets": 0,
        "circuit_depth": max(l_all.values(), default=0),
        "non_clifford_depth": max(l_nc.values(), default=0),
        "gate_histogram": dict(sorted(hist.items())),
    }


def _ref_parse_circuit(text: str, source_name: str) -> dict[str, Any]:
    """Completely independent zero-shared-code reference parser for OpenQASM 2/3 & Feynman `.qc`."""
    if _ref_is_qc(text, source_name):
        return _ref_parse_qc(text)

    cleaned = re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL))
    stmts = _ref_split_stmts(cleaned)

    qver = "unknown"
    regs: dict[str, list[int]] = {}
    decl_regs: dict[str, int] = {}
    n_decl = 0
    custom: dict[str, tuple[list[str], list[str], list[str]]] = {}
    base_i: dict[str, int] = {}
    base_f: dict[str, float] = {}
    loop_steps = 0

    c = {
        "total_gates": 0, "clifford_gates": 0, "exact_t_gates": 0, "toffoli_ccz_gates": 0,
        "non_clifford_rotations": 0, "identity_rotations": 0, "clifford_rotations": 0,
        "exact_t_rotations": 0, "measurements": 0, "resets": 0, "extra_decomp_ancillas": 0,
    }
    hist: dict[str, int] = {}
    active: set[int] = set()
    l_all: dict[int, int] = {}
    l_nc: dict[int, int] = {}

    def _resolve_q(arg: str, ienv: dict[str, int]) -> list[int]:
        arg = arg.strip()
        if "++" in arg:
            res: list[int] = []
            for p in arg.split("++"):
                res.extend(_resolve_q(p, ienv))
            return res
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(.+)\s*\]$", arg)
        if m:
            rn, inner = m.group(1), m.group(2).strip()
            if rn not in regs:
                raise ValueError(f"Undeclared register '{rn}'")
            reg = regs[rn]
            if ":" in inner:
                parts = [p.strip() for p in inner.split(":")]
                if len(parts) == 2:
                    s_s, e_s, step = parts[0], parts[1], 1
                elif len(parts) == 3:
                    s_s, e_s, step = parts[0], parts[2], _ref_eval_int(parts[1], ienv)
                else:
                    raise ValueError(f"Bad slice '{arg}'")
                if step == 0:
                    raise ValueError("Zero slice step")
                st = (0 if step > 0 else len(reg) - 1) if s_s == "" else _ref_eval_int(s_s, ienv)
                en = (len(reg) - 1 if step > 0 else 0) if e_s == "" else _ref_eval_int(e_s, ienv)
                if st < 0 or st >= len(reg) or en < 0 or en >= len(reg) or (step > 0 and st > en) or (step < 0 and st < en):
                    raise ValueError(f"OOB/empty slice '{arg}'")
                rng = range(st, en + 1, step) if step > 0 else range(st, en - 1, step)
                return [reg[k] for k in rng]
            idx = _ref_eval_int(inner, ienv)
            if idx < 0 or idx >= len(reg):
                raise ValueError(f"OOB index '{arg}'")
            return [reg[idx]]
        if arg in regs:
            return list(regs[arg])
        raise ValueError(f"Unknown qubit arg '{arg}'")

    def _rec(qids: list[int], is_nc: bool, steps: int = 1) -> None:
        if not qids:
            return
        for q in qids:
            active.add(q)
        pa = max((l_all.get(q, 0) for q in qids), default=0) + 1
        pn = max((l_nc.get(q, 0) for q in qids), default=0) + (steps if is_nc else 0)
        for q in qids:
            l_all[q] = pa
            l_nc[q] = pn

    def _acct_ang(theta: float) -> tuple[bool, int]:
        kr = theta / (math.pi / 4.0)
        k = round(kr)
        if abs(kr - k) <= 1e-10:
            m8 = k % 8
            if m8 == 0:
                c["identity_rotations"] += 1
                return False, 0
            if m8 % 2 == 0:
                c["clifford_gates"] += 1
                c["clifford_rotations"] += 1
                return False, 0
            c["exact_t_gates"] += 1
            c["exact_t_rotations"] += 1
            return True, 1
        c["non_clifford_rotations"] += 1
        return True, 1

    def _apply(gname: str, pvals: list[float], qids: list[int], depth: int = 0) -> None:
        if depth > 32:
            raise ValueError("Gate recursion limit")
        if gname in custom:
            cp, cq, cb = custom[gname]
            if len(pvals) != len(cp) or len(qids) != len(cq) or len(set(qids)) != len(qids):
                raise ValueError(f"Bad custom gate call '{gname}'")
            pe = dict(base_f); pe.update(zip(cp, pvals))
            qe = dict(zip(cq, qids))
            for bs in cb:
                if re.match(r"^barrier(?:\s+|$)", bs):
                    continue
                if re.match(r"^(?:if|while|switch)\s*\(", bs):
                    raise ValueError(f"Dynamic control flow in '{gname}'")
                bn, bp, bq = _ref_parse_call(bs)
                _apply(bn, [_ref_eval_angle(p, pe) for p in bp], [qe[q] for q in bq], depth + 1)
            return

        if gname == "U":
            gl = "u"
        elif gname == "CX":
            gl = "cx"
        elif gname == gname.lower():
            gl = gname
        else:
            raise ValueError(f"Unsupported gate '{gname}'")

        if gl == "gphase":
            if len(pvals) != 1 or len(qids) != 0:
                raise ValueError("Bad gphase")
            return

        c["total_gates"] += 1
        hist[gl] = hist.get(gl, 0) + 1
        if len(set(qids)) != len(qids):
            raise ValueError(f"Duplicate qubit in '{gname}'")

        if gl in _REF_CLIFF_1Q and len(qids) == 1:
            c["clifford_gates"] += 1; _rec(qids, False)
        elif gl in _REF_CLIFF_2Q and len(qids) == 2:
            c["clifford_gates"] += 1; _rec(qids, False)
        elif gl in _REF_EXACT_T and len(qids) == 1:
            c["exact_t_gates"] += 1; _rec(qids, True, 1)
        elif gl in _REF_TOFF_3Q and len(qids) == 3:
            c["toffoli_ccz_gates"] += 1; _rec(qids, True, 1)
        elif gl == "rccx" and len(qids) == 3:
            c["exact_t_gates"] += 4; _rec(qids, True, 2)
        elif gl in ("rcccx", "c3x", "mcx"):
            nc = len(qids) - 1
            if gl in ("rcccx", "c3x") and nc != 3:
                raise ValueError(f"Bad arity for '{gname}'")
            if nc == 2:
                c["toffoli_ccz_gates"] += 1; _rec(qids, True, 1)
            elif nc >= 3:
                nt = 2 * nc - 3
                c["toffoli_ccz_gates"] += nt
                c["extra_decomp_ancillas"] = max(c["extra_decomp_ancillas"], nc - 2)
                _rec(qids, True, nt)
            else:
                raise ValueError(f"Bad arity for '{gname}'")
        elif gl in _REF_ROT_1Q and len(qids) == 1 and len(pvals) == 1:
            inc, st = _acct_ang(pvals[0]); _rec(qids, inc, st)
        elif gl in _REF_ROT_2Q and len(qids) == 2 and len(pvals) == 1:
            inc, st = _acct_ang(pvals[0]); _rec(qids, inc, st)
        elif gl == "u2" and len(qids) == 1 and len(pvals) == 2:
            res = [_acct_ang(a) for a in pvals]
            _rec(qids, any(r[0] for r in res), sum(r[1] for r in res))
        elif gl in ("u3", "u") and len(qids) == 1 and len(pvals) == 3:
            res = [_acct_ang(a) for a in pvals]
            _rec(qids, any(r[0] for r in res), sum(r[1] for r in res))
        elif gl in _REF_ROT_CTRL and len(qids) == 2 and len(pvals) == 1:
            h = 0.5 * pvals[0]
            res = [_acct_ang(h), _acct_ang(-h)]
            c["clifford_gates"] += 2
            _rec(qids, any(r[0] for r in res), sum(r[1] for r in res))
        elif gl in _REF_ROT_CPHASE and len(qids) == 2 and len(pvals) == 1:
            h = 0.5 * pvals[0]
            res = [_acct_ang(h), _acct_ang(h), _acct_ang(-h)]
            c["clifford_gates"] += 2
            _rec(qids, any(r[0] for r in res), sum(r[1] for r in res))
        elif gl in ("cs", "csdg") and len(qids) == 2:
            c["exact_t_gates"] += 3; c["exact_t_rotations"] += 3; c["clifford_gates"] += 2; _rec(qids, True, 2)
        elif gl == "ch" and len(qids) == 2:
            c["exact_t_gates"] += 2; c["exact_t_rotations"] += 2; c["clifford_gates"] += 1; _rec(qids, True, 2)
        elif gl in ("cu3", "cu") and len(qids) == 2 and len(pvals) in (3, 4):
            th, ph, lm = pvals[0], pvals[1], pvals[2]
            angs = [0.5 * th, -0.5 * th, 0.5 * (lm - ph), 0.5 * (lm + ph)]
            if len(pvals) == 4:
                angs.append(pvals[3])
            res = [_acct_ang(a) for a in angs]
            c["clifford_gates"] += 2
            _rec(qids, any(r[0] for r in res), sum(r[1] for r in res))
        else:
            raise ValueError(f"Unsupported gate/arity '{gname}'")

    def _for_vals(spec: str, ienv: dict[str, int]) -> list[int]:
        sp = spec.strip()
        if sp.startswith("[") and sp.endswith("]"):
            pts = [p.strip() for p in sp[1:-1].split(":")]
            if len(pts) == 2:
                st, en, step = _ref_eval_int(pts[0], ienv), _ref_eval_int(pts[1], ienv), 1
            elif len(pts) == 3:
                st, step, en = _ref_eval_int(pts[0], ienv), _ref_eval_int(pts[1], ienv), _ref_eval_int(pts[2], ienv)
            else:
                raise ValueError(f"Invalid for range '{spec}'")
            if step == 0:
                raise ValueError("Zero step")
            if (step > 0 and st > en) or (step < 0 and st < en):
                return []
            if (abs(en - st) // abs(step)) + 1 > 100_000:
                raise ValueError("For-loop bound exceeded")
            return list(range(st, en + 1, step) if step > 0 else range(st, en - 1, step))
        if sp.startswith("{") and sp.endswith("}"):
            return [_ref_eval_int(it, ienv) for it in _ref_split_csv(sp[1:-1])]
        raise ValueError(f"Invalid for iterable '{spec}'")

    def _exec(slist: list[str], ienv: dict[str, int], fenv: dict[str, float], ldepth: int = 0) -> None:
        nonlocal qver, n_decl, loop_steps
        for stmt in slist:
            if not stmt:
                continue
            m = re.match(r"^OPENQASM\s+([0-9]+(?:\.[0-9]+)?)\s*$", stmt)
            if m:
                qver = m.group(1); continue
            if re.match(r'^include\s+["\'][^"\']+["\']\s*$', stmt):
                continue
            if re.match(r"^creg\s+[A-Za-z_][A-Za-z0-9_]*\s*\[\s*\d+\s*\]\s*$", stmt):
                continue
            if re.match(r"^bit(?:\s*\[\s*[^\]]+\s*\])?\s+[A-Za-z_][A-Za-z0-9_]*(?:\s*=\s*.+)?$", stmt):
                continue
            mb = re.match(r"^barrier(?:\s+([\s\S]+))?$", stmt)
            if mb:
                if mb.group(1):
                    for bq in _ref_split_csv(mb.group(1).strip()):
                        _resolve_q(bq, ienv)
                continue
            if re.match(r"^(?:input|output|opaque)\s+", stmt):
                continue
            mc = re.match(r"^const\s+(int|uint|float)(?:\s*\[\s*\d+\s*\])?\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", stmt)
            if mc:
                ct, cn, ce = mc.group(1), mc.group(2), mc.group(3)
                if ct in ("int", "uint"):
                    iv = _ref_eval_int(ce, ienv)
                    ienv[cn] = iv; fenv[cn] = float(iv)
                    if ldepth == 0:
                        base_i[cn] = iv; base_f[cn] = float(iv)
                else:
                    fv = _ref_eval_angle(ce, fenv)
                    fenv[cn] = fv
                    if ldepth == 0:
                        base_f[cn] = fv
                continue
            if re.match(r"^(?:if|while|switch)\s*\(", stmt) or re.match(r"^else(?:\s|\{|$)", stmt):
                raise ValueError(f"Dynamic control flow rejected: '{stmt}'")
            mq2 = re.match(r"^qreg\s+([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(.+?)\s*\]\s*$", stmt)
            if mq2:
                rn, sz = mq2.group(1), _ref_eval_int(mq2.group(2), ienv)
                regs[rn] = list(range(n_decl, n_decl + sz)); decl_regs[rn] = sz; n_decl += sz; continue
            mq3 = re.match(r"^qubit(?:\s*\[\s*(.+?)\s*\])?\s+([A-Za-z_][A-Za-z0-9_]*)\s*$", stmt)
            if mq3:
                sz = _ref_eval_int(mq3.group(1), ienv) if mq3.group(1) else 1
                rn = mq3.group(2)
                regs[rn] = list(range(n_decl, n_decl + sz)); decl_regs[rn] = sz; n_decl += sz; continue
            ml = re.match(r"^let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\s\S]+)$", stmt)
            if ml:
                al, rhs = ml.group(1), ml.group(2).strip()
                qids = _resolve_q(rhs, ienv)
                if not qids or len(set(qids)) != len(qids):
                    raise ValueError(f"Invalid let alias '{stmt}'")
                regs[al] = qids; continue
            mfb = re.match(r"^for\s+(?:int|uint)(?:\s*\[\s*\d+\s*\])?\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.+?)\s*\{([\s\S]*)\}$", stmt)
            if mfb:
                lv, isp, bdy = mfb.group(1), mfb.group(2), _ref_split_stmts(mfb.group(3))
                for val in _for_vals(isp, ienv):
                    loop_steps += 1
                    if loop_steps > 500_000:
                        raise ValueError("Total loop steps exceeded")
                    si = dict(ienv); si[lv] = val; sf = dict(fenv); sf[lv] = float(val)
                    _exec(bdy, si, sf, ldepth + 1)
                continue
            mf1 = re.match(r"^for\s+(?:int|uint)(?:\s*\[\s*\d+\s*\])?\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(\[[^\]]+\]|\{[^}]+\})\s+([\s\S]+)$", stmt)
            if mf1:
                lv, isp, sb = mf1.group(1), mf1.group(2), mf1.group(3).strip()
                for val in _for_vals(isp, ienv):
                    loop_steps += 1
                    if loop_steps > 500_000:
                        raise ValueError("Total loop steps exceeded")
                    si = dict(ienv); si[lv] = val; sf = dict(fenv); sf[lv] = float(val)
                    _exec([sb], si, sf, ldepth + 1)
                continue
            mg = re.match(r"^gate\s+([\s\S]+?)\s*\{([\s\S]*)\}$", stmt)
            if mg:
                gn, cp, cq = _ref_parse_call(mg.group(1))
                custom[gn] = (cp, cq, _ref_split_stmts(mg.group(2)))
                continue
            mm3 = re.match(r"^[A-Za-z_][A-Za-z0-9_\[\]\s]*=\s*measure\s+(.+)$", stmt)
            if mm3:
                qs = _resolve_q(mm3.group(1).strip(), ienv); c["measurements"] += len(qs); _rec(qs, False); continue
            mm2 = re.match(r"^measure\s+(.+)$", stmt)
            if mm2:
                qs = _resolve_q(mm2.group(1).split("->")[0].strip(), ienv); c["measurements"] += len(qs); _rec(qs, False); continue
            mr = re.match(r"^reset\s+(.+)$", stmt)
            if mr:
                qs = _resolve_q(mr.group(1).strip(), ienv); c["resets"] += len(qs); _rec(qs, False); continue

            gn, pstrs, qstrs = _ref_parse_call(stmt)
            pvals = [_ref_eval_angle(p, fenv) for p in pstrs]
            exp_q = [_resolve_q(q, ienv) for q in qstrs]
            if not exp_q:
                _apply(gn, pvals, [])
            else:
                mlen = max(len(x) for x in exp_q)
                for x in exp_q:
                    if len(x) not in (1, mlen):
                        raise ValueError(f"Broadcast mismatch in '{stmt}'")
                for i in range(mlen):
                    _apply(gn, pvals, [x[0] if len(x) == 1 else x[i] for x in exp_q])

    _exec(stmts, base_i, base_f, 0)
    if n_decl <= 0:
        raise ValueError("No qubits declared")
    anc_t = 1 if c["toffoli_ccz_gates"] > 0 else 0
    return {
        "qasm_version": qver, "registers": decl_regs,
        "n_logical_declared": n_decl, "n_active_qubits": len(active),
        "extra_decomp_ancillas": c["extra_decomp_ancillas"], "ancilla_temp_and": anc_t,
        "n_logical_total": n_decl + c["extra_decomp_ancillas"] + anc_t,
        "total_gates": c["total_gates"], "clifford_gates": c["clifford_gates"],
        "exact_t_gates": c["exact_t_gates"], "toffoli_ccz_gates": c["toffoli_ccz_gates"],
        "non_clifford_rotations": c["non_clifford_rotations"],
        "identity_rotations": c["identity_rotations"],
        "clifford_rotations": c["clifford_rotations"],
        "exact_t_rotations": c["exact_t_rotations"],
        "measurements": c["measurements"], "resets": c["resets"],
        "circuit_depth": max(l_all.values(), default=0),
        "non_clifford_depth": max(l_nc.values(), default=0),
        "gate_histogram": dict(sorted(hist.items())),
    }


def verify_qasm_source(bundle: dict[str, Any], source_path: Path) -> list[str]:
    """Independently re-parse disk circuit `--source` and verify 0 drift on every circuit summary field."""
    errs: list[str] = []
    if not source_path.is_file():
        return [f"QASM_SOURCE_MISSING: source file not found: {source_path}"]
    try:
        reparsed = _ref_parse_circuit(source_path.read_text(), source_path.name)
    except Exception as exc:
        return [f"QASM_SOURCE_PARSE_ERROR: {exc}"]

    c = bundle.get("circuit", {})
    check_keys = (
        "qasm_version", "registers", "n_logical_declared", "n_active_qubits",
        "extra_decomp_ancillas", "ancilla_temp_and", "n_logical_total",
        "total_gates", "clifford_gates", "exact_t_gates", "toffoli_ccz_gates",
        "non_clifford_rotations", "identity_rotations", "clifford_rotations",
        "exact_t_rotations", "measurements", "resets",
        "circuit_depth", "non_clifford_depth", "gate_histogram",
    )
    for k in check_keys:
        if c.get(k) != reparsed[k]:
            errs.append(f"QASM_SOURCE_MISMATCH[{k}]: bundle={c.get(k)!r} != disk_source={reparsed[k]!r}")
    return errs


# ---------------------------------------------------------------------------
# 4. Tamper Suites & Full Numeric-Field Sweep
# ---------------------------------------------------------------------------
def _walk_nonzero_numeric_paths(obj: Any, prefix: tuple[Any, ...] = ()) -> list[tuple[tuple[Any, ...], int | float]]:
    out: list[tuple[tuple[Any, ...], int | float]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_walk_nonzero_numeric_paths(v, prefix + (k,)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(_walk_nonzero_numeric_paths(v, prefix + (i,)))
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool) and obj != 0:
        out.append((prefix, obj))
    return out


def _set_at_path(obj: Any, path: tuple[Any, ...], val: Any) -> None:
    cur = obj
    for k in path[:-1]:
        cur = cur[k]
    cur[path[-1]] = val


def run_full_numeric_tamper_sweep(bundle: dict[str, Any]) -> tuple[int, list[str], list[str], list[str]]:
    """Sweep EVERY non-zero numeric field in a QASM/.qc or Qualtran bundle across 3 edit modes:
      - small: +1 (int) / x1.5 (float)
      - up1000: x1000
      - down1000: //1000 (or v-1 if unchanged) for int, /1000 for float
    Returns (total_fields, accepted_small, accepted_up1000, accepted_down1000).
    """
    is_qasm = bundle.get("schema") == "faultcore_qasm_audit_v2"
    audit_fn = audit_qasm_bundle if is_qasm else audit_bundle
    paths = _walk_nonzero_numeric_paths(bundle)

    acc_small: list[str] = []
    acc_up1000: list[str] = []
    acc_down1000: list[str] = []

    for path, val in paths:
        key = ".".join(map(str, path))
        edits = [
            (val + 1 if isinstance(val, int) else val * 1.5, acc_small),
            (val * 1000, acc_up1000),
            ((val // 1000 if (val // 1000) != val else val - 1) if isinstance(val, int) else val / 1000.0, acc_down1000),
        ]
        for new_val, bucket in edits:
            mut = copy.deepcopy(bundle)
            _set_at_path(mut, path, new_val)
            if not audit_fn(mut):
                bucket.append(key)

    return len(paths), acc_small, acc_up1000, acc_down1000


def run_qualtran_tamper_suite(bundle: dict[str, Any]) -> tuple[int, int]:
    attacks = [
        ("1_hide_qualtran_2592_ancillas", lambda m: m["benchmarks"][0].__setitem__("qualtran_true_logical_qubits", m["benchmarks"][0]["qualtran_reported_qubits"])),
        ("2_fake_15pct_qrom_discount", lambda m: m["benchmarks"][0]["qroam_nodes"][2].__setitem__("dense_toff", int(m["benchmarks"][0]["qroam_nodes"][2]["dense_toff"] * 0.85))),
        ("3_overborrow_dirty_qubits", lambda m: m["benchmarks"][0].__setitem__("dirty_borrow_qubits", 1020)),
        ("4_underdistance_BB288_on_FeMoco", lambda m: m["benchmarks"][0]["physical_dense_selectcopy"]["qldpc_bb"].update({"code": "BB288_d18", "d": 18, "n_modules": math.ceil(1039 / 11), "physical_qubits": math.ceil(1039 / 11) * 756 + m["benchmarks"][0]["physical_dense_selectcopy"]["qldpc_bb"]["n_factories"] * 14 * m["benchmarks"][0]["physical_dense_selectcopy"]["qldpc_bb"]["factory_d"] ** 2})),
        ("5_undercount_qpe_steps", lambda m: m["benchmarks"][0]["physical_dense_selectcopy"].__setitem__("K_qpe_steps", int(m["benchmarks"][0]["physical_dense_selectcopy"]["K_qpe_steps"] * 0.90))),
        ("6_violate_factory_speed_limit", lambda m: m["benchmarks"][0]["physical_dense_selectcopy"]["surface_code_sc"].__setitem__("total_qec_rounds", m["benchmarks"][0]["physical_dense_selectcopy"]["surface_code_sc"]["total_qec_rounds"] // 2)),
        ("7_underdistance_surface_code", lambda m: m["benchmarks"][0]["physical_dense_selectcopy"]["surface_code_sc"].update({"d": m["benchmarks"][0]["physical_dense_selectcopy"]["surface_code_sc"]["d"] - 4, "physical_qubits": math.ceil(1.5 * 1039) * 2 * (m["benchmarks"][0]["physical_dense_selectcopy"]["surface_code_sc"]["d"] - 4) ** 2 + m["benchmarks"][0]["physical_dense_selectcopy"]["surface_code_sc"]["n_factories"] * 14 * (m["benchmarks"][0]["physical_dense_selectcopy"]["surface_code_sc"]["d"] - 4) ** 2})),
        ("8_fudge_reported_qubit_hours", lambda m: m["benchmarks"][0]["physical_dense_selectcopy"]["surface_code_sc"].__setitem__("qubit_hours", m["benchmarks"][0]["physical_dense_selectcopy"]["surface_code_sc"]["qubit_hours"] * 0.90)),
        ("9_thc_drop_864_angle_ancillas", lambda m: m["thc_select_audit"].update({"omitted_logical_ancillas": 0, "qualtran_true_qubits": m["thc_select_audit"]["qualtran_reported_qubits"]})),
        ("10_thc_undercount_select_toffolis", lambda m: m["thc_select_audit"].update({"qualtran_toffoli": m["thc_select_audit"]["qualtran_toffoli"] - 1512, "qualtran_toff_equiv": m["thc_select_audit"]["qualtran_toff_equiv"] - 1512})),
    ]
    caught = 0
    for aname, mutate in attacks:
        mut = copy.deepcopy(bundle)
        mutate(mut)
        e = audit_bundle(mut)
        ok = len(e) > 0
        caught += int(ok)
        print(f"      [{'CAUGHT' if ok else 'MISSED'}] {aname:34s} -> {e[0] if e else 'NONE'}")
    print(f"      TAMPER SUITE: {caught}/{len(attacks)} CAUGHT")
    return caught, len(attacks)


def run_qasm_tamper_suite(bundle: dict[str, Any]) -> tuple[int, int]:
    def _t_drop_rot(m: dict[str, Any]) -> None:
        if m["circuit"]["non_clifford_rotations"] > 0:
            dropped = m["synthesis"]["t_from_rotations"]
            m["synthesis"]["t_from_rotations"] = 0
            m["synthesis"]["total_t_count"] -= dropped
        else:
            m["circuit"]["non_clifford_rotations"] = 4

    def _t_hide_ancilla(m: dict[str, Any]) -> None:
        m["circuit"]["n_logical_total"] -= 1
        if m["circuit"]["ancilla_temp_and"] > 0:
            m["circuit"]["ancilla_temp_and"] = 0

    def _t_underdist_d(m: dict[str, Any]) -> None:
        s = m["architectures"]["surface"]
        d_bad = 3
        s["d"] = d_bad
        s["data_physical_qubits"] = s["data_tiles"] * 2 * d_bad * d_bad
        s["factory_physical_qubits"] = s["n_factories"] * s["factory_tiles_each"] * 2 * d_bad * d_bad
        s["physical_qubits"] = s["data_physical_qubits"] + s["factory_physical_qubits"]
        s["qubit_hours"] = s["physical_qubits"] * s["wall_time_s"] / 3600.0

    def _t_acausal_supply(m: dict[str, Any]) -> None:
        s = m["architectures"]["surface"]
        s["total_qec_rounds"] = max(1, s["total_qec_rounds"] // 10)
        s["wall_time_s"] = s["total_qec_rounds"] * s["cycle_time_s"]
        s["qubit_hours"] = s["physical_qubits"] * s["wall_time_s"] / 3600.0

    def _t_hide_factory_qubits(m: dict[str, Any]) -> None:
        s = m["architectures"]["surface"]
        s["factory_physical_qubits"] = 0
        s["physical_qubits"] = s["data_physical_qubits"]
        s["qubit_hours"] = s["physical_qubits"] * s["wall_time_s"] / 3600.0

    def _t_fudge_qh(m: dict[str, Any]) -> None:
        s = m["architectures"]["surface"]
        s["qubit_hours"] = s["qubit_hours"] * 0.50

    attacks = [
        ("qasm_1_dropped_rotation", _t_drop_rot),
        ("qasm_2_hidden_ancilla", _t_hide_ancilla),
        ("qasm_3_underdistanced_d", _t_underdist_d),
        ("qasm_4_acausal_magic_supply", _t_acausal_supply),
        ("qasm_5_hidden_factory_qubits", _t_hide_factory_qubits),
        ("qasm_6_fudged_qubit_hours", _t_fudge_qh),
    ]
    caught = 0
    for aname, mutate in attacks:
        mut = copy.deepcopy(bundle)
        mutate(mut)
        e = audit_qasm_bundle(mut)
        ok = len(e) > 0
        caught += int(ok)
        print(f"      [{'CAUGHT' if ok else 'MISSED'}] {aname:34s} -> {e[0] if e else 'NONE'}")
    print(f"      QASM TAMPER SUITE: {caught}/{len(attacks)} CAUGHT")
    return caught, len(attacks)


def main() -> None:
    args = sys.argv[1:]
    no_tamper = False
    full_sweep = False
    source_path: Path | None = None
    pos: list[str] = []

    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--no-tamper":
            no_tamper = True
            i += 1
        elif tok == "--full-numeric-sweep":
            full_sweep = True
            i += 1
        elif tok == "--source":
            if i + 1 >= len(args):
                print("ERROR: --source requires a circuit file path", file=sys.stderr)
                sys.exit(1)
            source_path = Path(args[i + 1])
            i += 2
        elif tok.startswith("--source="):
            source_path = Path(tok.split("=", 1)[1])
            i += 1
        elif tok.startswith("--"):
            print(f"ERROR: Unknown verifier option: {tok}", file=sys.stderr)
            sys.exit(1)
        else:
            pos.append(tok)
            i += 1

    if not pos:
        print(
            "Usage: python3 verifier.py <bundle.json> [--source <circuit>] [--no-tamper] [--full-numeric-sweep]",
            file=sys.stderr,
        )
        sys.exit(1)

    bundle = json.loads(Path(pos[0]).read_text())

    if bundle.get("schema") == "faultcore_qasm_audit_v2":
        clean_errs = audit_qasm_bundle(bundle)
        if source_path is not None:
            clean_errs.extend(verify_qasm_source(bundle, source_path))
        if clean_errs:
            print("      CLEAN QASM AUDIT: FAIL", clean_errs)
            sys.exit(1)
        src_note = f" + --source {source_path.name} (0 drift)" if source_path is not None else ""
        print(f"      CLEAN QASM AUDIT: PASS (0 errors across all 9 laws + exact recomputation + SHA-256{src_note})")
        if not no_tamper:
            caught, total = run_qasm_tamper_suite(bundle)
            if caught != total:
                sys.exit(2)
        if full_sweep:
            n_tot, a_sm, a_up, a_dn = run_full_numeric_tamper_sweep(bundle)
            print(
                f"      FULL NUMERIC TAMPER SWEEP ({n_tot} fields): "
                f"+1/x1.5={n_tot - len(a_sm)}/{n_tot} REJECTED | "
                f"x1000={n_tot - len(a_up)}/{n_tot} REJECTED | "
                f"/1000={n_tot - len(a_dn)}/{n_tot} REJECTED"
            )
            if a_sm or a_up or a_dn:
                print("      SWEEP FAILURES:", {"small": a_sm, "up1000": a_up, "down1000": a_dn}, file=sys.stderr)
                sys.exit(2)
        return

    if "statevector_proof" in bundle and "benchmarks" in bundle:
        if source_path is not None:
            print("ERROR: --source is only supported for OpenQASM / Feynman .qc bundles", file=sys.stderr)
            sys.exit(1)
        clean_errs = audit_bundle(bundle)
        if clean_errs:
            print("      CLEAN AUDIT: FAIL", clean_errs)
            sys.exit(1)
        print("      CLEAN AUDIT: PASS (0 errors across all 13 conservation, exact-recomputation & SHA-256 laws)")
        if not no_tamper:
            caught, total = run_qualtran_tamper_suite(bundle)
            if caught != total:
                sys.exit(2)
        if full_sweep:
            n_tot, a_sm, a_up, a_dn = run_full_numeric_tamper_sweep(bundle)
            print(
                f"      FULL QUALTRAN NUMERIC SWEEP ({n_tot} fields): "
                f"+1/x1.5={n_tot - len(a_sm)}/{n_tot} REJECTED | "
                f"x1000={n_tot - len(a_up)}/{n_tot} REJECTED | "
                f"/1000={n_tot - len(a_dn)}/{n_tot} REJECTED"
            )
            if a_sm or a_up or a_dn:
                print("      SWEEP FAILURES:", {"small": a_sm, "up1000": a_up, "down1000": a_dn}, file=sys.stderr)
                sys.exit(2)
        return

    print("      VERIFY ERROR: Unrecognized audit bundle schema", file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main()
