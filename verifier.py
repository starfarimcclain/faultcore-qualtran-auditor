#!/usr/bin/env python3
"""Zero-Shared-Code Independent Verifier + Adversarial Tamper Suite.

Imports NOTHING from `demo_audit.py`, `audit_qasm.py`, `faultcore_audit.py`, or `qualtran`.
Supports BOTH:
  1. Qualtran 0.7.0 Qubitization audit bundles (`v1`): 12 conservation & physics laws + 10 tamper attacks.
  2. General OpenQASM FTQC audit bundles (`faultcore_qasm_audit_v2`): 8 conservation & physics laws + 6 tamper attacks.

Usage:
  python3 verifier.py <bundle.json>              # Verify bundle + run tamper suite
  python3 verifier.py <bundle.json> --no-tamper  # Fail-closed bundle verification only
"""
from __future__ import annotations

import copy
import json
import math
import sys
from pathlib import Path
from typing import Any

BB_SPECS: dict[str, tuple[int, int, int]] = {
    "BB144_d12": (12, 378, 11),
    "BB288_d18": (18, 756, 11),
    "BB360_d24": (24, 960, 11),
    "BB756_d34": (34, 1960, 15),
    "BB1008_d38": (38, 2520, 15),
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


# ---------------------------------------------------------------------------
# 1. Qualtran 0.7.0 Qubitization Bundle Verifier (12 Laws + 10 Tampers)
# ---------------------------------------------------------------------------
def audit_bundle(bundle: dict[str, Any], p_phys: float = 1e-3) -> list[str]:
    errs: list[str] = []

    # Law 1: Exact statevector QROM unitary & gate-count conservation
    sv = bundle["statevector_proof"]
    N, b, M = sv["N"], sv["b"], sv["n_dirty"]
    exp_c = 2 * max(math.ceil(N / sv["classic_lam"]) - 1, 0) + 4 * b * (sv["classic_lam"] - 1)
    if sv["classic_toff"] != exp_c:
        errs.append(f"LAW1_CLASSIC_TOFF: {sv['classic_toff']} != {exp_c}")
    P, lam_p = sv["dense_P"], sv["dense_lam_p"]
    w_p = b // (2 * P)
    exp_d = (P + 1) * max(math.ceil(N / lam_p) - 1, 0) + 2 * (P + 1) * w_p * (lam_p - 1)
    if sv["dense_toff"] != exp_d:
        errs.append(f"LAW1_DENSE_TOFF: {sv['dense_toff']} != {exp_d}")
    if sv["dense_l2_err_entangled_dirty"] > 1e-12 or sv["dense_l2_err_zero_basis_dirty"] > 1e-12:
        errs.append("LAW1_UNITARY_ERROR: statevector L2 error > 1e-12")

    for bm in bundle["benchmarks"]:
        name = bm["benchmark"]
        M_borrow = bm["dirty_borrow_qubits"]
        # Law 3: Dirty-qubit borrowing safety
        if M_borrow > bm["qualtran_reported_qubits"] - 64:
            errs.append(f"LAW3_OVERBORROW[{name}]: {M_borrow} > {bm['qualtran_reported_qubits'] - 64}")

        peak_hidden, sum_q, sum_d = 0, 0, 0
        for nd in bm["qroam_nodes"]:
            exp_anc = (nd["qualtran_lam"] - 1) * (1 if nd["is_adjoint"] else nd["b"])
            if nd["implicit_clean_ancillas"] != exp_anc:
                errs.append(f"LAW2_NODE_ANC[{name}]: {nd['implicit_clean_ancillas']} != {exp_anc}")
            peak_hidden = max(peak_hidden, exp_anc)
            sum_q += nd["qualtran_toff"] * nd["mult"]

            # Law 4: Independent Dense-SelectCopy QROM gate conservation
            if nd["is_adjoint"]:
                if nd["dense_toff"] != nd["qualtran_toff"]:
                    errs.append(f"LAW4_ADJ[{name}]: mismatch")
            else:
                cfg = nd["dense_cfg"]
                if cfg["mode"] == "unary_fallback":
                    exp_t = max(nd["N"] - 1, 0)
                else:
                    p_i, wp_i, lp_i = cfg["P"], cfg["w_p"], cfg["lam_p"]
                    if 2 * p_i * wp_i < nd["b"] or wp_i * lp_i > M_borrow:
                        errs.append(f"LAW4_BUDGET[{name}]: invalid packet/dirty allocation")
                    exp_t = (p_i + 1) * max(math.ceil(nd["N"] / lp_i) - 1, 0) + 2 * (p_i + 1) * wp_i * (lp_i - 1)
                if nd["dense_toff"] != exp_t:
                    errs.append(f"LAW4_DENSE_TOFF[{name}]: {nd['dense_toff']} != {exp_t}")
            sum_d += nd["dense_toff"] * nd["mult"]

        # Law 2: Hidden Qualtran QROAM clean ancillas MUST be counted!
        if bm["qualtran_hidden_qroam_clean_ancillas"] != peak_hidden:
            errs.append(f"LAW2_HIDDEN[{name}]: {bm['qualtran_hidden_qroam_clean_ancillas']} != {peak_hidden}")
        if bm["qualtran_true_logical_qubits"] != bm["qualtran_reported_qubits"] + peak_hidden:
            errs.append(f"LAW2_TRUE_QUBITS[{name}]: {bm['qualtran_true_logical_qubits']} != reported+hidden")
        if bm["non_qroam_toff_per_step"] + sum_q != bm["qualtran_toff_per_step"]:
            errs.append(f"LAW4_Q_SUM[{name}]: sum mismatch")
        if bm["non_qroam_toff_per_step"] + sum_d != bm["dense_selectcopy_toff_per_step"]:
            errs.append(f"LAW4_D_SUM[{name}]: sum mismatch")

        # Laws 5-10: Physical QPE schedule checks
        for sched in (bm["physical_qualtran_true"], bm["physical_dense_selectcopy"]):
            sn = sched["name"]
            n_log = sched["n_logical"]
            exp_K = math.ceil(math.pi * sched["lam_ham_ha"] / (2.0 * sched["eps_qpe_ha"]))
            if sched["K_qpe_steps"] != exp_K:
                errs.append(f"LAW5_QPE_STEPS[{sn}]: {sched['K_qpe_steps']} != {exp_K}")
            if sched["total_ccz_qpe"] != sched["K_qpe_steps"] * sched["ccz_per_step"]:
                errs.append(f"LAW5_CCZ_TOTAL[{sn}]: total_ccz mismatch")
            tot_ccz = sched["total_ccz_qpe"]

            sc = sched["surface_code_sc"]
            dsc, nf = sc["d"], sc["n_factories"]
            cells = math.ceil(1.5 * n_log)
            if sc["physical_qubits"] != cells * 2 * dsc * dsc + nf * 14 * dsc * dsc:
                errs.append(f"LAW6_SC_QUBITS[{sn}]: qubit conservation failed")
            if sc["total_qec_rounds"] < math.floor(tot_ccz * max(5.5 * dsc / nf, 1.0)) - 1:
                errs.append(f"LAW9_SC_FACTORY[{sn}]: exceeds |CCZ> factory throughput limit")
            eps_sc = (cells + nf * 7) * sc["total_qec_rounds"] * 0.1 * (100 * p_phys) ** ((dsc + 1) / 2)
            if eps_sc > 0.0105:
                errs.append(f"LAW6_SC_ERR[{sn}]: eps_sc={eps_sc:.3e} > 0.01 (under-distanced d={dsc})")
            exp_qh = sc["physical_qubits"] * sc["total_qec_rounds"] * 1.1e-6 / 3600.0
            if abs(sc["qubit_hours"] - exp_qh) / max(exp_qh, 1.0) > 0.01:
                errs.append(f"LAW10_SC_QH[{sn}]: reported {sc['qubit_hours']} != {exp_qh:.1f}")

            ql = sched["qldpc_bb"]
            dq, qm, ku = BB_SPECS[ql["code"]]
            exp_m = math.ceil(n_log / ku)
            if ql["n_modules"] != exp_m or ql["physical_qubits"] != exp_m * qm + ql["n_factories"] * 14 * ql["factory_d"] ** 2:
                errs.append(f"LAW8_QLDPC_QUBITS[{sn}]: qLDPC conservation failed")
            eps_bb = exp_m * ql["total_qec_rounds"] * 0.1 * (p_phys / 0.006) ** ((dq + 1) / 2)
            if eps_bb > 0.0105:
                errs.append(f"LAW8_QLDPC_UNDERDISTANCED[{sn}]: {ql['code']} eps_bb={eps_bb:.3e} > 0.01")

    # Law 11: THC SelectTHC angle-register & phase-gradient ancilla accounting (Issues #386 & #370)
    thc = bundle.get("thc_select_audit")
    if not isinstance(thc, dict):
        errs.append("LAW11_THC_MISSING: thc_select_audit missing from bundle")
        return errs

    tname = thc["benchmark"]
    n_spin = thc["num_spin_orb"]
    n_orb = n_spin // 2
    beta = thc["num_bits_theta"]
    m_thc = thc["num_mu"]
    kr1, kr2 = thc["kr1"], thc["kr2"]
    if n_spin % 2 != 0 or thc["n_orb"] != n_orb:
        errs.append(f"LAW11_THC_NORB[{tname}]: n_orb={thc['n_orb']} != {n_spin}//2")
    exp_angle_q = n_orb * beta
    exp_pg_q = beta
    exp_req_q = exp_angle_q + exp_pg_q
    alloc_q = thc["allocated_angle_pg_qubits"]
    exp_omitted_q = max(0, exp_req_q - alloc_q)
    if thc["required_angle_qubits"] != exp_angle_q:
        errs.append(f"LAW11_THC_ANGLE_Q[{tname}]: {thc['required_angle_qubits']} != {exp_angle_q}")
    if thc["required_phase_gradient_qubits"] != exp_pg_q:
        errs.append(f"LAW11_THC_PG_Q[{tname}]: {thc['required_phase_gradient_qubits']} != {exp_pg_q}")
    if thc["required_angle_pg_qubits"] != exp_req_q:
        errs.append(f"LAW11_THC_REQ_Q[{tname}]: {thc['required_angle_pg_qubits']} != {exp_req_q}")
    if alloc_q < 0 or thc["qualtran_reported_qubits"] < thc["signature_qubits"] + alloc_q:
        errs.append(f"LAW11_THC_ALLOC_INV[{tname}]: reported={thc['qualtran_reported_qubits']} < sig+alloc")
    if thc["omitted_logical_ancillas"] != exp_omitted_q:
        errs.append(f"LAW11_THC_OMITTED_ANC[{tname}]: {thc['omitted_logical_ancillas']} != {exp_omitted_q}")
    exp_true_thc_q = thc["qualtran_reported_qubits"] + exp_omitted_q
    if thc["qualtran_true_qubits"] != exp_true_thc_q:
        errs.append(f"LAW11_THC_TRUE_QUBITS[{tname}]: {thc['qualtran_true_qubits']} != {exp_true_thc_q}")

    # Law 12: Independent first-principles SelectTHC gate-count conservation
    nodes = thc["thc_rotation_nodes"]
    seen_passes: set[tuple[bool, bool]] = set()
    sum_rot, sum_qrom, sum_rot_tot = 0, 0, 0
    for nd in nodes:
        tb, adj, mult = bool(nd["two_body_only"]), bool(nd["is_adjoint"]), int(nd["mult"])
        seen_passes.add((tb, adj))
        exp_rot = n_spin * (beta - 2)
        if adj:
            if tb:
                exp_qrom = math.ceil(m_thc / kr1) + math.ceil(n_spin / (2 * kr1)) + kr1
            else:
                exp_qrom = math.ceil(m_thc / kr2) + kr2
        else:
            exp_qrom = (m_thc + n_orb) - 2 - (n_orb if tb else 0)
        exp_node_toff = exp_rot + exp_qrom
        if nd["rot_toff"] != exp_rot or nd["qrom_toff"] != exp_qrom or nd["toffoli"] != exp_node_toff:
            errs.append(f"LAW12_THC_NODE_TOFF[{tname}](tb={tb},adj={adj}): {nd['toffoli']} != {exp_node_toff}")
        sum_rot += exp_rot * mult
        sum_qrom += exp_qrom * mult
        sum_rot_tot += exp_node_toff * mult

    required_passes = {(False, False), (False, True), (True, False), (True, True)}
    if len(nodes) != 4 or seen_passes != required_passes:
        errs.append(f"LAW12_THC_PASSES[{tname}]: expected all 4 THCRotations passes, got {sorted(seen_passes)}")
    if thc["thc_rotations_givens_toffoli"] != sum_rot or thc["thc_rotations_qrom_toffoli"] != sum_qrom:
        errs.append(f"LAW12_THC_SPLIT[{tname}]: Givens/QROM split mismatch")
    if thc["ctrl_z_toffoli"] < 1:
        errs.append(f"LAW12_THC_CTRLZ[{tname}]: missing 2-control ApplyControlledZs Toffoli")
    exp_thc_toff = sum_rot_tot + thc["ctrl_z_toffoli"]
    if thc["qualtran_toffoli"] != exp_thc_toff:
        errs.append(f"LAW12_THC_TOFF_SUM[{tname}]: {thc['qualtran_toffoli']} != {exp_thc_toff}")
    exp_cswap = 4 * n_orb + 1 + m_thc.bit_length()
    if thc["qualtran_cswap"] != exp_cswap:
        errs.append(f"LAW12_THC_CSWAP[{tname}]: {thc['qualtran_cswap']} != {exp_cswap}")
    if thc["qualtran_toff_equiv"] != exp_thc_toff + exp_cswap:
        errs.append(f"LAW12_THC_TOFF_EQUIV[{tname}]: {thc['qualtran_toff_equiv']} != {exp_thc_toff + exp_cswap}")

    return errs


# ---------------------------------------------------------------------------
# 2. General OpenQASM FTQC Audit Bundle Verifier (8 Laws + 6 Tampers)
# ---------------------------------------------------------------------------
def _factory_p_out(protocol: str, p_phys: float) -> float:
    if protocol == "NONE_CLIFFORD_ONLY":
        return 0.0
    if protocol == "15-to-1":
        return 35.0 * (p_phys ** 3)
    if protocol == "116-to-12":
        return 41.25 * (p_phys ** 4)
    if protocol == "15-to-1_x_116-to-12":
        return 41.25 * ((35.0 * (p_phys ** 3)) ** 4)
    raise ValueError(f"Unknown factory protocol '{protocol}'")


def audit_qasm_bundle(bundle: dict[str, Any]) -> list[str]:
    """Independently verify all 8 physical & conservation laws on a QASM audit bundle."""
    errs: list[str] = []
    if bundle.get("schema") != "faultcore_qasm_audit_v2":
        errs.append(f"QASM_SCHEMA: unexpected schema '{bundle.get('schema')}'")
        return errs

    params = bundle["parameters"]
    eps_synth = float(params["eps_synth"])
    eps_mem_max = float(params["eps_mem_max"])
    p_phys = float(params["p_phys"])
    if eps_mem_max <= 0 or eps_mem_max > 0.010001:
        errs.append(f"QASM_LAW6_POLICY: eps_mem_max={eps_mem_max} violates strict <= 1% policy")

    c = bundle["circuit"]
    s = bundle["synthesis"]
    f = bundle["factory"]
    archs = bundle["architectures"]

    # Law 1: Logical qubit & explicit ancilla conservation (no hidden ancillas)
    exp_temp_and = 1 if int(c["toffoli_ccz_gates"]) > 0 else 0
    if int(c["ancilla_temp_and"]) != exp_temp_and:
        errs.append(f"QASM_LAW1_TEMP_AND_ANCILLA: {c['ancilla_temp_and']} != {exp_temp_and}")
    exp_n_log = int(c["n_logical_declared"]) + int(c["extra_decomp_ancillas"]) + exp_temp_and
    if int(c["n_logical_total"]) != exp_n_log:
        errs.append(f"QASM_LAW1_HIDDEN_ANCILLA: n_logical_total={c['n_logical_total']} != {exp_n_log}")

    # Law 2: Rotation synthesis & exact Toffoli/T conservation
    n_rot = int(c["non_clifford_rotations"])
    if n_rot > 0:
        exp_t_rot = math.ceil(3.0 * math.log2(n_rot / eps_synth) + 9.0)
        exp_t_floor = max(1, math.floor(3.0 * math.log2(n_rot / eps_synth)))
    else:
        exp_t_rot = 0
        exp_t_floor = 0
    if int(s["t_per_rot_conservative"]) != exp_t_rot:
        errs.append(f"QASM_LAW2_ROT_SYNTH: t_per_rot_conservative={s['t_per_rot_conservative']} != {exp_t_rot}")
    exp_t_toff = 4 * int(c["toffoli_ccz_gates"])
    if int(s["t_from_toffoli_4t"]) != exp_t_toff:
        errs.append(f"QASM_LAW2_TOFFOLI_4T: {s['t_from_toffoli_4t']} != {exp_t_toff}")
    exp_t_from_rot = n_rot * exp_t_rot
    if int(s["t_from_rotations"]) != exp_t_from_rot:
        errs.append(f"QASM_LAW2_DROPPED_ROTATION: t_from_rotations={s['t_from_rotations']} != {exp_t_from_rot}")
    exp_tot_t = int(c["exact_t_gates"]) + exp_t_toff + exp_t_from_rot
    if int(s["total_t_count"]) != exp_tot_t:
        errs.append(f"QASM_LAW2_TOTAL_T: total_t_count={s['total_t_count']} != {exp_tot_t}")
    exp_min_floor = int(c["exact_t_gates"]) + exp_t_toff + n_rot * exp_t_floor
    if int(s["min_deterministic_t_floor"]) != exp_min_floor:
        errs.append(f"QASM_LAW2_T_FLOOR: {s['min_deterministic_t_floor']} != {exp_min_floor}")

    # Law 3: Magic-state distillation purity & protocol consistency
    proto = f["protocol"]
    if proto not in QASM_FACTORY_META:
        errs.append(f"QASM_LAW3_FACTORY_PROTO: unknown protocol '{proto}'")
        return errs
    f_tiles, f_out, f_cyc_d = QASM_FACTORY_META[proto]
    if exp_tot_t == 0 and proto != "NONE_CLIFFORD_ONLY":
        errs.append(f"QASM_LAW3_CLIFFORD_PROTO: expected NONE_CLIFFORD_ONLY, got {proto}")
    if exp_tot_t > 0 and proto == "NONE_CLIFFORD_ONLY":
        errs.append("QASM_LAW3_MISSING_FACTORY: non-Clifford circuit claims NONE_CLIFFORD_ONLY")
    if int(f["tiles_per_factory"]) != f_tiles or int(f["batch_outputs"]) != f_out:
        errs.append(f"QASM_LAW3_FACTORY_SPEC: spec mismatch for {proto}")
    exp_p_out = _factory_p_out(proto, p_phys)
    if exp_tot_t * exp_p_out > eps_mem_max * 1.001:
        errs.append(f"QASM_LAW3_MAGIC_ERR: total magic error {exp_tot_t * exp_p_out:.3e} > {eps_mem_max}")

    # Laws 4-7 across all 4 architectures
    for ak in ("surface", "na_aft", "qccd"):
        if ak not in archs:
            errs.append(f"QASM_LAW4_MISSING_ARCH: '{ak}' missing")
            continue
        a = archs[ak]
        routing, cyc_s = QASM_ARCH_META[ak]
        d = int(a["d"])
        nf = int(a["n_factories"])
        exp_tiles = math.ceil(routing * exp_n_log)
        exp_data_phys = exp_tiles * 2 * d * d
        exp_fact_phys = nf * f_tiles * 2 * d * d
        exp_phys = exp_data_phys + exp_fact_phys

        if d < 3 or d % 2 == 0:
            errs.append(f"QASM_LAW6_INVALID_D[{ak}]: d={d} must be odd >= 3")
        if int(a["data_tiles"]) != exp_tiles or int(a["data_physical_qubits"]) != exp_data_phys:
            errs.append(f"QASM_LAW4_DATA_QUBITS[{ak}]: data qubit conservation failed")
        if int(a["factory_physical_qubits"]) != exp_fact_phys:
            errs.append(f"QASM_LAW4_FACTORY_QUBITS[{ak}]: factory qubit conservation failed")
        if int(a["physical_qubits"]) != exp_phys:
            errs.append(f"QASM_LAW4_TOTAL_QUBITS[{ak}]: {a['physical_qubits']} != {exp_phys}")

        if exp_tot_t > 0:
            if nf <= 0:
                errs.append(f"QASM_LAW5_NO_FACTORY[{ak}]: T={exp_tot_t} > 0 with n_factories={nf}")
                min_rounds = 1
            else:
                min_supply = math.ceil(exp_tot_t * (f_cyc_d * d / f_out) / nf)
                min_depth = max(int(c["non_clifford_depth"]), 1) * d
                min_rounds = max(min_supply, min_depth)
        else:
            min_rounds = max(int(c["circuit_depth"]), 1) * d

        rounds = int(a["total_qec_rounds"])
        if rounds < min_rounds:
            errs.append(f"QASM_LAW5_ACAUSAL_SUPPLY[{ak}]: rounds={rounds} < causal bound {min_rounds}")

        eps_calc = (exp_tiles + nf * f_tiles) * rounds * 0.1 * ((100.0 * p_phys) ** ((d + 1) / 2.0))
        if eps_calc > eps_mem_max * 1.05:
            errs.append(f"QASM_LAW6_UNDERDISTANCED[{ak}]: d={d} yields eps_mem={eps_calc:.3e} > {eps_mem_max}")

        exp_wall = rounds * cyc_s
        exp_qh = exp_phys * exp_wall / 3600.0
        if abs(float(a["wall_time_s"]) - exp_wall) / max(exp_wall, 1e-12) > 0.01:
            errs.append(f"QASM_LAW7_WALL_TIME[{ak}]: {a['wall_time_s']} != {exp_wall}")
        if abs(float(a["qubit_hours"]) - exp_qh) / max(exp_qh, 1e-12) > 0.01:
            errs.append(f"QASM_LAW7_QUBIT_HOURS[{ak}]: {a['qubit_hours']} != {exp_qh}")

    # BB qLDPC architecture checks
    if "bb_qldpc" not in archs:
        errs.append("QASM_LAW4_MISSING_ARCH: 'bb_qldpc' missing")
    else:
        b = archs["bb_qldpc"]
        code = b["code"]
        if code not in BB_SPECS:
            errs.append(f"QASM_LAW4_BB_CODE: unknown BB code '{code}'")
        else:
            dq, qm, ku = BB_SPECS[code]
            df = int(b["factory_d"])
            nf = int(b["n_factories"])
            exp_mod = math.ceil(exp_n_log / ku)
            exp_data_phys = exp_mod * qm
            exp_fact_phys = nf * f_tiles * 2 * df * df
            exp_phys = exp_data_phys + exp_fact_phys
            if int(b["d"]) != dq or int(b["n_modules"]) != exp_mod:
                errs.append(f"QASM_LAW4_BB_MOD[bb_qldpc]: code/module mismatch for {code}")
            if int(b["data_physical_qubits"]) != exp_data_phys or int(b["factory_physical_qubits"]) != exp_fact_phys or int(b["physical_qubits"]) != exp_phys:
                errs.append(f"QASM_LAW4_BB_QUBITS[bb_qldpc]: {b['physical_qubits']} != {exp_phys}")

            if exp_tot_t > 0:
                if nf <= 0:
                    errs.append("QASM_LAW5_NO_FACTORY[bb_qldpc]: T > 0 with n_factories=0")
                    min_rounds = 1
                else:
                    min_supply = math.ceil(exp_tot_t * (f_cyc_d * df / f_out) / nf)
                    min_depth = max(int(c["non_clifford_depth"]), 1) * dq
                    min_rounds = max(min_supply, min_depth)
            else:
                min_rounds = max(int(c["circuit_depth"]), 1) * dq

            rounds = int(b["total_qec_rounds"])
            if rounds < min_rounds:
                errs.append(f"QASM_LAW5_ACAUSAL_SUPPLY[bb_qldpc]: rounds={rounds} < causal bound {min_rounds}")

            eps_bb = (
                exp_mod * rounds * 0.1 * ((p_phys / 0.006) ** ((dq + 1) / 2.0))
                + (nf * f_tiles) * rounds * 0.1 * ((100.0 * p_phys) ** ((df + 1) / 2.0))
            )
            if eps_bb > eps_mem_max * 1.05:
                errs.append(f"QASM_LAW6_UNDERDISTANCED[bb_qldpc]: {code} yields eps_mem={eps_bb:.3e} > {eps_mem_max}")

            exp_wall = rounds * 1.1e-6
            exp_qh = exp_phys * exp_wall / 3600.0
            if abs(float(b["qubit_hours"]) - exp_qh) / max(exp_qh, 1e-12) > 0.01:
                errs.append(f"QASM_LAW7_QUBIT_HOURS[bb_qldpc]: {b['qubit_hours']} != {exp_qh}")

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

    return errs


# ---------------------------------------------------------------------------
# 3. Tamper Suites
# ---------------------------------------------------------------------------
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
    no_tamper = "--no-tamper" in args
    pos = [a for a in args if not a.startswith("--")]
    if not pos:
        print("Usage: python3 verifier.py <bundle.json> [--no-tamper]", file=sys.stderr)
        sys.exit(1)

    bundle = json.loads(Path(pos[0]).read_text())

    if bundle.get("schema") == "faultcore_qasm_audit_v2":
        clean_errs = audit_qasm_bundle(bundle)
        if clean_errs:
            print("      CLEAN QASM AUDIT: FAIL", clean_errs)
            sys.exit(1)
        print("      CLEAN QASM AUDIT: PASS (0 errors across all 8 conservation & physics laws)")
        if not no_tamper:
            caught, total = run_qasm_tamper_suite(bundle)
            if caught != total:
                sys.exit(2)
        return

    if "statevector_proof" in bundle and "benchmarks" in bundle:
        clean_errs = audit_bundle(bundle)
        if clean_errs:
            print("      CLEAN AUDIT: FAIL", clean_errs)
            sys.exit(1)
        print("      CLEAN AUDIT: PASS (0 errors across all 12 conservation & physics laws)")
        if not no_tamper:
            caught, total = run_qualtran_tamper_suite(bundle)
            if caught != total:
                sys.exit(2)
        return

    print("      VERIFY ERROR: Unrecognized audit bundle schema", file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main()
