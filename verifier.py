#!/usr/bin/env python3
"""Zero-Shared-Code Independent Verifier + 10-Attack Adversarial Tamper Suite.

Imports NOTHING from `demo_audit.py` or `qualtran`. Independently checks 12 physical,
algebraic, and conservation laws directly from `audit_bundle.json` (covering both DF
QROAM Issue #368 and THC SelectTHC Issues #386 & #370), then injects 10 deliberate
tamper attacks and verifies 10/10 are caught.
"""
from __future__ import annotations

import copy
import json
import math
import sys
from pathlib import Path
from typing import Any

BB_SPECS = {
    "BB144_d12": (12, 378, 11),
    "BB288_d18": (18, 756, 11),
    "BB360_d24": (24, 960, 11),
    "BB756_d34": (34, 1960, 15),
    "BB1008_d38": (38, 2520, 15),
}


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


def main() -> None:
    bundle = json.loads(Path(sys.argv[1]).read_text())
    clean_errs = audit_bundle(bundle)
    if clean_errs:
        print("      CLEAN AUDIT: FAIL", clean_errs)
        sys.exit(1)
    print("      CLEAN AUDIT: PASS (0 errors across all 12 conservation & physics laws)")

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
    if caught != len(attacks):
        sys.exit(2)


if __name__ == "__main__":
    main()
