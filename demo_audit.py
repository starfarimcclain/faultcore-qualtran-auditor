#!/usr/bin/env python3
"""Standalone 3-Second Demo: Qubitization Resource Auditor & Statevector QROM Verifier.

Runs in < 3 seconds with either:
  - LIVE unmodified Google Qualtran 0.7.0 (auto-detected if `qualtran` is installed), OR
  - Bundled exact Qualtran 0.7.0 snapshot (pure Python standard-library fallback, or `--offline`).

Live-audits TWO documented placeholder qubit undercounts in unmodified Qualtran 0.7.0:
  - Catch #1 (DF, Issue #368): `DoubleFactorizationBlockEncoding` placeholder `QROAM` omits
    +2,592 clean ancillas on FeMoco (1,039 -> 3,631, 3.49x) and +3,648 on Catalyst (1,438 -> 5,086, 3.54x).
  - Catch #2 (THC, Issues #386 & #370): `SelectTHC` line 208 allocates only 16 data qubits instead of
    N_orb * beta + beta = 54 * 16 + 16 = 880 angle + phase-gradient qubits (+864 omitted logical ancillas
    on FeMoco THC M=350, 159 -> 1,023, 6.43x on `SelectTHC`).

Outputs `audit_bundle.json`, then invokes the completely separate, zero-shared-code
`verifier.py` subprocess to independently audit all 12 physics/conservation laws and
run a 10-attack adversarial tamper suite (10/10 caught).

Attribution:
  - SelectCopy & Dense-Encoding QROM primitives: Motlagh & Pocrnic (arXiv:2605.20334, arXiv:2610.02321).
  - Documented Qualtran placeholder references: Google Qualtran Issues #368 (DF QROAM),
    #386 (THCRotations placeholder), and #370 (phase-gradient register assumption).
"""
from __future__ import annotations

import hashlib
import json
import math
import random
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

DEMO_DIR = Path(__file__).resolve().parent


# ---------------------------------------------------------------------------
# 1. Exact 14-Qubit Quantum Statevector Proof of Dense-Encoded SelectCopy QROM
#    (100% pure Python standard library — zero NumPy or third-party deps)
# ---------------------------------------------------------------------------
def _l2_norm(vec: list[complex]) -> float:
    return math.sqrt(sum(v.real * v.real + v.imag * v.imag for v in vec))


def _l2_diff(a: list[complex], b: list[complex]) -> float:
    total = 0.0
    for x, y in zip(a, b):
        dr = x.real - y.real
        di = x.imag - y.imag
        total += dr * dr + di * di
    return math.sqrt(total)


def _kron(a: list[complex], b: list[complex]) -> list[complex]:
    return [x * y for x in a for y in b]


class MiniStatevector:
    def __init__(self, n: int, init_sv: list[complex]):
        self.n = n
        self.sv = list(init_sv)
        self.toffolis = 0

    def _bit(self, q: int) -> int:
        return 1 << (self.n - 1 - q)

    def h(self, q: int) -> None:
        step = self._bit(q)
        inv = 1.0 / math.sqrt(2.0)
        sv = self.sv
        two_step = step << 1
        for base in range(0, 1 << self.n, two_step):
            for off in range(step):
                i0 = base + off
                i1 = i0 + step
                a, b = sv[i0], sv[i1]
                sv[i0] = (a + b) * inv
                sv[i1] = (a - b) * inv

    def cnot(self, c: int, t: int) -> None:
        bc, bt = self._bit(c), self._bit(t)
        sv = self.sv
        for idx in range(1 << self.n):
            if (idx & bc) and not (idx & bt):
                j = idx | bt
                sv[idx], sv[j] = sv[j], sv[idx]

    def cswap(self, c: int, q1: int, q2: int) -> None:
        self.toffolis += 1
        bc, b1, b2 = self._bit(c), self._bit(q1), self._bit(q2)
        sv = self.sv
        for idx in range(1 << self.n):
            if (idx & bc) and not (idx & b1) and (idx & b2):
                j = (idx | b1) ^ b2
                sv[idx], sv[j] = sv[j], sv[idx]

    def unary_paulis(self, addr_qs: list[int], val: int, x_qs: list[int], z_qs: list[int], rev: bool = False) -> None:
        if not x_qs and not z_qs:
            return
        sv = self.sv
        k_addr = len(addr_qs)
        if addr_qs == list(range(k_addr)):
            shift = self.n - k_addr
            base = val << shift
            indices: Any = range(base, base + (1 << shift))
        else:
            addr_mask = 0
            addr_match = 0
            for pos, q in enumerate(addr_qs):
                bit = self._bit(q)
                addr_mask |= bit
                if (val >> (k_addr - 1 - pos)) & 1:
                    addr_match |= bit
            indices = [idx for idx in range(1 << self.n) if (idx & addr_mask) == addr_match]

        def do_z() -> None:
            for qz in z_qs:
                bz = self._bit(qz)
                for idx in indices:
                    if idx & bz:
                        sv[idx] = -sv[idx]

        def do_x() -> None:
            for qx in x_qs:
                bx = self._bit(qx)
                for idx in indices:
                    if not (idx & bx):
                        j = idx | bx
                        sv[idx], sv[j] = sv[j], sv[idx]

        if not rev:
            do_z()
            do_x()
        else:
            do_x()
            do_z()


def _swap_tree(sim: MiniStatevector, sel_qs: list[int], blocks: list[list[int]], inv: bool = False) -> None:
    lam, w = len(blocks), len(blocks[0])
    if not inv:
        stride = 1
        for bi in range(len(sel_qs) - 1, -1, -1):
            for j in range(0, lam, 2 * stride):
                for k in range(w):
                    sim.cswap(sel_qs[bi], blocks[j][k], blocks[j + stride][k])
            stride *= 2
    else:
        stride = lam // 2
        for bi in range(len(sel_qs)):
            for j in range(0, lam, 2 * stride):
                for k in range(w):
                    sim.cswap(sel_qs[bi], blocks[j][k], blocks[j + stride][k])
            stride //= 2


def run_statevector_proof() -> dict[str, Any]:
    """Exact 14-qubit statevector verification (N=64, b=4, M_dirty=4):
    Compares Classic Dirty SelectSwap (126 Toffolis) vs. Dense-Encoded Overlapping SelectCopy P=2 (63 Toffolis)
    on BOTH a random complex entangled dirty state AND computational basis |0000>."""
    rng = random.Random(20261224)
    N, b, M = 64, 4, 4
    n_addr = 6
    n_tot = n_addr + b + M  # 14 qubits (16,384 amplitudes)
    table = [rng.randrange(0, 1 << b) for _ in range(N)]

    def _rand_state(dim: int) -> list[complex]:
        vec = [complex(rng.gauss(0.0, 1.0), rng.gauss(0.0, 1.0)) for _ in range(dim)]
        nrm = _l2_norm(vec)
        return [v / nrm for v in vec]

    def ideal_sv(init_sv: list[complex]) -> list[complex]:
        out = [0j] * (1 << n_tot)
        b_mask = (1 << b) - 1
        m_mask = (1 << M) - 1
        t_rev_table = [sum((1 << (b - 1 - k)) for k in range(b) if (tval >> k) & 1) for tval in table]
        for idx in range(1 << n_tot):
            x = idx >> (b + M)
            y = (idx >> M) & b_mask
            d = idx & m_mask
            out[(x << (b + M)) | ((y ^ t_rev_table[x]) << M) | d] = init_sv[idx]
        return out

    def sim_classic(init_sv: list[complex]) -> tuple[list[complex], int]:
        sim = MiniStatevector(n_tot, init_sv)
        addr_qs = list(range(n_addr))
        tgt_qs = list(range(n_addr, n_addr + b))
        dirty = [list(range(n_addr + b, n_tot))]
        for _ in range(2):
            sim.toffolis += N - 1
            for h in range(N):
                sim.unary_paulis(addr_qs, h, [dirty[0][k] for k in range(b) if (table[h] >> k) & 1], [])
            for k in range(b):
                sim.cnot(dirty[0][k], tgt_qs[k])
        return sim.sv, sim.toffolis

    def sim_dense_p2(init_sv: list[complex]) -> tuple[list[complex], int]:
        P, lam_p = 2, 4
        n_lo = 2
        hi_qs, lo_qs = list(range(n_addr - n_lo)), list(range(n_addr - n_lo, n_addr))
        tgt_qs = list(range(n_addr, n_addr + b))
        blocks = [[n_addr + b + j] for j in range(lam_p)]
        sim = MiniStatevector(n_tot, init_sv)

        def copy_slot0(pkt: int, rev: bool) -> None:
            base = pkt * 2
            if not rev:
                sim.cnot(blocks[0][0], tgt_qs[base])
                sim.h(tgt_qs[base + 1]); sim.cnot(tgt_qs[base + 1], blocks[0][0]); sim.h(tgt_qs[base + 1])
            else:
                sim.h(tgt_qs[base + 1]); sim.cnot(tgt_qs[base + 1], blocks[0][0]); sim.h(tgt_qs[base + 1])
                sim.cnot(blocks[0][0], tgt_qs[base])

        def sweep(u: int | None, l: int | None) -> None:
            n_it = N // lam_p
            sim.toffolis += n_it - 1
            for h in range(n_it):
                if u is not None:
                    bu = u * 2
                    ux = [blocks[j][0] for j in range(lam_p) if (table[h * lam_p + j] >> bu) & 1]
                    uz = [blocks[j][0] for j in range(lam_p) if (table[h * lam_p + j] >> (bu + 1)) & 1]
                    sim.unary_paulis(hi_qs, h, ux, uz, rev=True)
                if l is not None:
                    bl = l * 2
                    lx = [blocks[j][0] for j in range(lam_p) if (table[h * lam_p + j] >> bl) & 1]
                    lz = [blocks[j][0] for j in range(lam_p) if (table[h * lam_p + j] >> (bl + 1)) & 1]
                    sim.unary_paulis(hi_qs, h, lx, lz, rev=False)

        for p in range(P):
            sweep(p - 1 if p > 0 else None, p)
            _swap_tree(sim, lo_qs, blocks, inv=False)
            copy_slot0(p, rev=False)
            _swap_tree(sim, lo_qs, blocks, inv=True)
        sweep(P - 1, None)
        _swap_tree(sim, lo_qs, blocks, inv=False)
        for p in range(P - 1, -1, -1):
            copy_slot0(p, rev=True)
        _swap_tree(sim, lo_qs, blocks, inv=True)
        return sim.sv, sim.toffolis

    # Case A: Random complex entangled dirty state
    pa = _rand_state(1 << n_addr)
    pt = _rand_state(1 << b)
    pd = _rand_state(1 << M)
    sv_ent = _kron(_kron(pa, pt), pd)
    ref_ent = ideal_sv(sv_ent)
    c_sv, c_toff = sim_classic(sv_ent)
    d_sv, d_toff = sim_dense_p2(sv_ent)

    # Case B: Computational basis |0000> target & |0000> dirty (superdense coding edge case!)
    pt0 = [0j] * (1 << b); pt0[0] = 1.0 + 0j
    pd0 = [0j] * (1 << M); pd0[0] = 1.0 + 0j
    sv_zero = _kron(_kron(pa, pt0), pd0)
    ref_zero = ideal_sv(sv_zero)
    d0_sv, _ = sim_dense_p2(sv_zero)

    return {
        "N": N, "b": b, "n_dirty": M, "n_qubits_sim": n_tot,
        "classic_lam": 1, "classic_toff": c_toff,
        "classic_l2_err": _l2_diff(c_sv, ref_ent),
        "dense_P": 2, "dense_lam_p": 4, "dense_toff": d_toff,
        "dense_speedup_vs_classic": round(c_toff / d_toff, 3),
        "dense_l2_err_entangled_dirty": _l2_diff(d_sv, ref_ent),
        "dense_l2_err_zero_basis_dirty": _l2_diff(d0_sv, ref_zero),
    }


# ---------------------------------------------------------------------------
# 2. Live Unmodified Google Qualtran 0.7.0 Extraction (or Bundled Snapshot)
# ---------------------------------------------------------------------------
def load_qualtran_benchmarks(offline: bool = False) -> tuple[str, str, list[dict[str, Any]], dict[str, Any]]:
    if not offline:
        try:
            import importlib.metadata
            from qualtran.bloqs.chemistry.black_boxes import (
                get_optimal_log_block_size_clean_ancilla,
                get_qroam_cost_clean_ancilla,
            )
            from qualtran.bloqs.chemistry.df.double_factorization import DoubleFactorizationBlockEncoding
            from qualtran.bloqs.chemistry.thc.select_bloq import SelectTHC, THCRotations
            from qualtran.resource_counting import QECGatesCost, QubitCount, get_cost_value

            qver = importlib.metadata.version("qualtran")

            # Catch #1 (DF — Issue #368): DoubleFactorizationBlockEncoding placeholder QROAM
            df_specs = [
                ("FeMoco_Reiher_DF", 108, 360, 13031, 10, 16, 294.0),
                ("Catalyst_Li_DF", 152, 394, 16885, 10, 16, 375.0),
            ]
            df_rows = []
            for name, n_spin, n_aux, n_eig, b_prep, b_rot, lam_ha in df_specs:
                bloq = DoubleFactorizationBlockEncoding(
                    num_spin_orb=n_spin, num_aux=n_aux, num_eig=n_eig,
                    num_bits_state_prep=b_prep, num_bits_rot=b_rot,
                )
                gc = get_cost_value(bloq, QECGatesCost())
                q_rep = int(get_cost_value(bloq, QubitCount()))
                tot_toff = int(gc.and_bloq + gc.toffoli)
                qroam_nodes: list[dict[str, Any]] = []

                def walk(b, mult: int, path: str) -> None:
                    nm = type(b).__name__
                    if nm == "QROAM":
                        k_opt = get_optimal_log_block_size_clean_ancilla(b.data_size, b.target_bitsize, b.is_adjoint, None)
                        lam = 1 << k_opt
                        toff = int(get_qroam_cost_clean_ancilla(b.data_size, b.target_bitsize, b.is_adjoint, None))
                        anc = (lam - 1) * (1 if b.is_adjoint else b.target_bitsize)
                        qroam_nodes.append({
                            "path": path, "N": int(b.data_size), "b": int(b.target_bitsize),
                            "is_adjoint": bool(b.is_adjoint), "mult": int(mult),
                            "qualtran_lam": int(lam), "qualtran_toff": toff,
                            "implicit_clean_ancillas": int(anc),
                        })
                        return
                    try:
                        ch = b.bloq_counts()
                    except Exception:
                        ch = {}
                    for sub, cnt in ch.items():
                        walk(sub, mult * cnt, f"{path}/{nm}")

                walk(bloq, 1, "")
                df_rows.append({
                    "benchmark": name, "lam_ham_ha": lam_ha,
                    "qualtran_reported_qubits": q_rep,
                    "qualtran_toff_per_step": tot_toff,
                    "qualtran_t_extra": int(gc.t),
                    "qualtran_rots": int(gc.rotation),
                    "qroam_nodes": qroam_nodes,
                })

            # Catch #2 (THC — Issues #386 & #370): SelectTHC placeholder THCRotations
            thc_sel = SelectTHC(num_mu=350, num_spin_orb=108, num_bits_theta=16, keep_bitsize=10)
            thc_gc = get_cost_value(thc_sel, QECGatesCost())
            thc_q_rep = int(get_cost_value(thc_sel, QubitCount()))
            thc_sig_q = int(sum(r.total_bits() for r in thc_sel.signature))
            alloc_data_q = 0
            ctrl_z_toff = 0
            thc_rot_nodes: list[dict[str, Any]] = []
            for sub, cnt in thc_sel.bloq_counts().items():
                snm = type(sub).__name__
                if snm == "Allocate":
                    alloc_data_q += int(get_cost_value(sub, QubitCount())) * int(cnt)
                elif snm == "ApplyControlledZs":
                    sgc = get_cost_value(sub, QECGatesCost())
                    ctrl_z_toff += int(sgc.and_bloq + sgc.toffoli) * int(cnt)
                elif isinstance(sub, THCRotations):
                    sgc = get_cost_value(sub, QECGatesCost())
                    tot_t = int(sgc.and_bloq + sgc.toffoli)
                    rot_t = int(sub.num_spin_orb * (sub.num_bits_theta - 2))
                    thc_rot_nodes.append({
                        "two_body_only": bool(sub.two_body_only),
                        "is_adjoint": bool(sub.is_adjoint),
                        "mult": int(cnt),
                        "data_bits_declared": int(sub.num_bits_theta),
                        "rot_toff": rot_t,
                        "qrom_toff": tot_t - rot_t,
                        "toffoli": tot_t,
                    })
            thc_rot_nodes.sort(key=lambda r: (r["two_body_only"], r["is_adjoint"]))
            thc_raw = {
                "benchmark": "FeMoco_Reiher_THC_M350",
                "bloq": "SelectTHC",
                "qualtran_issues": ["#386", "#370"],
                "num_mu": int(thc_sel.num_mu),
                "num_spin_orb": int(thc_sel.num_spin_orb),
                "n_orb": int(thc_sel.num_spin_orb // 2),
                "num_bits_theta": int(thc_sel.num_bits_theta),
                "keep_bitsize": int(thc_sel.keep_bitsize),
                "kr1": int(thc_sel.kr1),
                "kr2": int(thc_sel.kr2),
                "signature_qubits": thc_sig_q,
                "allocated_angle_pg_qubits": alloc_data_q,
                "qualtran_reported_qubits": thc_q_rep,
                "qualtran_toffoli": int(thc_gc.and_bloq + thc_gc.toffoli),
                "qualtran_cswap": int(thc_gc.cswap),
                "qualtran_t_extra": int(thc_gc.t),
                "qualtran_rots": int(thc_gc.rotation),
                "ctrl_z_toffoli": ctrl_z_toff,
                "thc_rotation_nodes": thc_rot_nodes,
            }
            return qver, f"LIVE_QUALTRAN_{qver}", df_rows, thc_raw
        except ImportError:
            pass

    snap = json.loads((DEMO_DIR / "qualtran_0_7_0_snapshot.json").read_text())
    return (
        snap["qualtran_version"],
        f"SNAPSHOT_QUALTRAN_{snap['qualtran_version']} (install qualtran for live query)",
        snap["benchmarks"],
        snap["thc_select_benchmark"],
    )


def optimize_dense_qrom(N: int, b: int, M_dirty: int) -> dict[str, Any]:
    b_even = 2 * math.ceil(b / 2)
    best = {"toff": max(N - 1, 0), "P": 0, "w_p": 0, "lam_p": 1, "mode": "unary_fallback"}
    for P in sorted(set(list(range(1, min(b_even // 2, 16) + 1)) + [max(b_even // 2, 1)])):
        w_p = math.ceil(b_even / (2 * P))
        if w_p <= 0 or M_dirty < w_p:
            continue
        lam_p = 1
        while lam_p <= min(N, M_dirty // w_p):
            tot = (P + 1) * max(math.ceil(N / lam_p) - 1, 0) + 2 * (P + 1) * w_p * (lam_p - 1)
            if tot < best["toff"]:
                best = {"toff": tot, "P": P, "w_p": w_p, "lam_p": lam_p, "mode": "dense_selectcopy"}
            lam_p *= 2
    return best


def compile_physical(name: str, n_log: int, toff: int, t_ex: int, rots: int, lam_ha: float) -> dict[str, Any]:
    eps_qpe, p_phys = 1.6e-3, 1e-3
    K = math.ceil(math.pi * lam_ha / (2.0 * eps_qpe))
    t_rot = math.ceil(1.15 * math.log2(1.0 / (1e-3 / (K * rots))) + 9.2) if rots > 0 else 0
    ccz_step = toff + math.ceil((t_ex + rots * t_rot) / 4.0)
    tot_ccz = K * ccz_step

    # Self-consistent Surface Code (1.1 us/rd, p=1e-3, eps_mem <= 0.01)
    d = 21
    for _ in range(6):
        cells = math.ceil(1.5 * n_log)
        nf = max(1, min(16, int(round(0.20 * cells * 2 / 14))))
        cycs = tot_ccz * max(5.5 * d / nf, 1.0)
        d_new = next(dd for dd in range(5, 61, 2) if (cells + nf * 7) * cycs * 0.1 * (100 * p_phys) ** ((dd + 1) / 2) <= 0.01)
        if d_new == d:
            break
        d = d_new
    cells = math.ceil(1.5 * n_log)
    nf = max(1, min(16, int(round(0.20 * cells * 2 / 14))))
    phys_sc = cells * 2 * d * d + nf * 14 * d * d
    cycs_sc = int(round(tot_ccz * max(5.5 * d / nf, 1.0)))
    qh_sc = round(phys_sc * cycs_sc * 1.1e-6 / 3600.0, 1)

    # Strictly distance-enforced BB qLDPC (F035-safe: eps_mem <= 0.01!)
    bb_ladder = [
        ("BB144_d12", 12, 378, 11, "VERIFIED_STIM_RELAYBP_10K"),
        ("BB288_d18", 18, 756, 11, "PUBLISHED_IBM_TOUR_DE_GROSS"),
        ("BB360_d24", 24, 960, 11, "PROJECTED_BEYOND_BB144_D12"),
        ("BB756_d34", 34, 1960, 15, "PROJECTED_BEYOND_BB144_D12"),
        ("BB1008_d38", 38, 2520, 15, "PROJECTED_BEYOND_BB144_D12"),
    ]
    chosen = bb_ladder[-1]
    for entry in bb_ladder:
        cn, dq, qm, ku, pr = entry
        nm = math.ceil(n_log / ku)
        df = max(dq, d - 2)
        nfb = max(1, min(16, int(round(0.25 * (nm * qm) / max(14 * df * df, 1)))))
        cb = tot_ccz * max(2.5 * dq / nfb, 1.0)
        if nm * cb * 0.1 * (p_phys / 0.006) ** ((dq + 1) / 2) <= 0.01:
            chosen = entry
            break
    cn, dq, qm, ku, pr = chosen
    nm = math.ceil(n_log / ku)
    df = max(dq, d - 2)
    nfb = max(1, min(16, int(round(0.25 * (nm * qm) / max(14 * df * df, 1)))))
    phys_ql = nm * qm + nfb * 14 * df * df
    cycs_ql = int(round(tot_ccz * max(2.5 * dq / nfb, 1.0)))
    qh_ql = round(phys_ql * cycs_ql * 1.1e-6 / 3600.0, 1)

    return {
        "name": name, "n_logical": n_log, "lam_ham_ha": lam_ha, "eps_qpe_ha": eps_qpe,
        "K_qpe_steps": K, "toff_per_step": toff, "ccz_per_step": ccz_step, "total_ccz_qpe": tot_ccz,
        "surface_code_sc": {"d": d, "n_factories": nf, "physical_qubits": phys_sc, "total_qec_rounds": cycs_sc, "qubit_hours": qh_sc},
        "qldpc_bb": {"code": cn, "d": dq, "provenance": pr, "n_modules": nm, "n_factories": nfb, "factory_d": df, "physical_qubits": phys_ql, "total_qec_rounds": cycs_ql, "qubit_hours_sc_clock": qh_ql},
    }


def audit_thc_select(thc_raw: dict[str, Any]) -> dict[str, Any]:
    """Audit Qualtran 0.7.0 `SelectTHC` / `THCRotations` (Issues #386 & #370):
    `SelectTHC` line 208 allocates `data = bb.allocate(num_bits_theta)` (16 qubits) instead of
    the parallel Givens angle register (`n_orb * beta = 54 * 16 = 864`) plus phase-gradient register
    (`beta = 16`, total `880` qubits), omitting `+864` logical ancillas."""
    n_orb = thc_raw["n_orb"]
    beta = thc_raw["num_bits_theta"]
    alloc_q = thc_raw["allocated_angle_pg_qubits"]
    req_angle_q = n_orb * beta
    req_pg_q = beta
    req_total_q = req_angle_q + req_pg_q
    omitted_q = max(0, req_total_q - alloc_q)
    q_rep = thc_raw["qualtran_reported_qubits"]
    q_true = q_rep + omitted_q
    givens_toff = sum(nd["rot_toff"] * nd["mult"] for nd in thc_raw["thc_rotation_nodes"])
    qrom_toff = sum(nd["qrom_toff"] * nd["mult"] for nd in thc_raw["thc_rotation_nodes"])
    toff_equiv = thc_raw["qualtran_toffoli"] + thc_raw["qualtran_cswap"]

    return {
        "benchmark": thc_raw["benchmark"],
        "bloq": thc_raw["bloq"],
        "qualtran_issues": thc_raw["qualtran_issues"],
        "num_mu": thc_raw["num_mu"],
        "num_spin_orb": thc_raw["num_spin_orb"],
        "n_orb": n_orb,
        "num_bits_theta": beta,
        "keep_bitsize": thc_raw["keep_bitsize"],
        "kr1": thc_raw["kr1"],
        "kr2": thc_raw["kr2"],
        "signature_qubits": thc_raw["signature_qubits"],
        "allocated_angle_pg_qubits": alloc_q,
        "required_angle_qubits": req_angle_q,
        "required_phase_gradient_qubits": req_pg_q,
        "required_angle_pg_qubits": req_total_q,
        "omitted_logical_ancillas": omitted_q,
        "qualtran_reported_qubits": q_rep,
        "qualtran_true_qubits": q_true,
        "undercount_ratio": round(q_true / q_rep, 2),
        "thc_rotations_givens_toffoli": givens_toff,
        "thc_rotations_qrom_toffoli": qrom_toff,
        "ctrl_z_toffoli": thc_raw["ctrl_z_toffoli"],
        "qualtran_toffoli": thc_raw["qualtran_toffoli"],
        "qualtran_cswap": thc_raw["qualtran_cswap"],
        "qualtran_toff_equiv": toff_equiv,
        "thc_rotation_nodes": thc_raw["thc_rotation_nodes"],
    }


def compute_qualtran_integrity_sha256(bundle: dict[str, Any]) -> str:
    """Canonical SHA-256 over primary Qualtran inputs (independent of derived physical/cost fields)."""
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


def main() -> None:
    t0 = time.perf_counter()
    offline = "--offline" in sys.argv[1:]
    update_snapshot = "--update-snapshot" in sys.argv[1:]

    print("=" * 84)
    print("  FTQC QUBITIZATION AUDITOR & ZERO-SHARED-CODE VERIFIER (3-SECOND DEMO)")
    print("=" * 84)

    # [1/4] Statevector QROM Proof
    sv_res = run_statevector_proof()
    print(f"\n[1/4] EXACT 14-QUBIT STATEVECTOR PROOF (2026 Dense-Encoded SelectCopy QROM, N={sv_res['N']}, b={sv_res['b']}, M={sv_res['n_dirty']})")
    print(f"      Classic Dirty SelectSwap : {sv_res['classic_toff']:3d} Toffolis | L2_err = {sv_res['classic_l2_err']:.2e}")
    print(f"      Dense-SelectCopy (P=2)   : {sv_res['dense_toff']:3d} Toffolis ({sv_res['dense_speedup_vs_classic']:.2f}x fewer) | "
          f"L2_err(entangled) = {sv_res['dense_l2_err_entangled_dirty']:.2e} | L2_err(|0000>) = {sv_res['dense_l2_err_zero_basis_dirty']:.2e}")

    # [2/4] Live Qualtran 0.7.0 Dual Undercount Catch (DF Issue #368 + THC Issues #386 & #370)
    qver, source_tag, raw_bms, thc_raw = load_qualtran_benchmarks(offline=offline)
    if update_snapshot and source_tag.startswith("LIVE_QUALTRAN_"):
        snap_payload = {
            "qualtran_version": qver,
            "captured_from": "live unmodified qualtran",
            "benchmarks": raw_bms,
            "thc_select_benchmark": thc_raw,
        }
        (DEMO_DIR / "qualtran_0_7_0_snapshot.json").write_text(json.dumps(snap_payload, indent=2) + "\n")

    print(f"\n[2/4] GOOGLE QUALTRAN AUDIT [{source_tag}]")
    print("      -- Catch #1: DoubleFactorizationBlockEncoding placeholder QROAM (Qualtran Issue #368)")
    compiled_bms = []
    for bm in raw_bms:
        q_rep = bm["qualtran_reported_qubits"]
        tot_q_toff = bm["qualtran_toff_per_step"]
        nodes = bm["qroam_nodes"]
        peak_hidden = max(nd["implicit_clean_ancillas"] for nd in nodes)
        q_true = q_rep + peak_hidden
        non_qroam = tot_q_toff - sum(nd["qualtran_toff"] * nd["mult"] for nd in nodes)
        M_borrow = min(max(q_rep - 120, 128), 864)

        dense_toff = non_qroam
        opt_nodes = []
        for nd in nodes:
            if nd["is_adjoint"]:
                dense_toff += nd["qualtran_toff"] * nd["mult"]
                opt_nodes.append(dict(nd, dense_toff=nd["qualtran_toff"]))
            else:
                dr = optimize_dense_qrom(nd["N"], nd["b"], M_borrow)
                dense_toff += dr["toff"] * nd["mult"]
                opt_nodes.append(dict(nd, dense_toff=dr["toff"], dense_cfg=dr))

        phys_q = compile_physical(f"{bm['benchmark']}_Qualtran_TRUE", q_true, tot_q_toff, bm["qualtran_t_extra"], bm["qualtran_rots"], bm["lam_ham_ha"])
        phys_d = compile_physical(f"{bm['benchmark']}_DenseSelectCopy", q_rep, dense_toff, bm["qualtran_t_extra"], bm["qualtran_rots"], bm["lam_ham_ha"])

        print(f"      * {bm['benchmark']:18s}: Qualtran reported {q_rep:,}q -> OMITTED +{peak_hidden:,} QROAM clean ancillas -> TRUE {q_true:,}q ({q_true/q_rep:.2f}x undercount!)")
        print(f"        Logical Spacetime   : Qualtran_TRUE = {(q_true*tot_q_toff)/1e6:.2f}M vs Ours(+0q) = {(q_rep*dense_toff)/1e6:.2f}M -> {(q_true*tot_q_toff)/(q_rep*dense_toff):.2f}x win")
        print(f"        Same-Surface-Code   : {phys_q['surface_code_sc']['physical_qubits']:,} -> {phys_d['surface_code_sc']['physical_qubits']:,} phys qubits ({phys_q['surface_code_sc']['physical_qubits']/phys_d['surface_code_sc']['physical_qubits']:.2f}x fewer) | "
              f"{phys_q['surface_code_sc']['qubit_hours']/phys_d['surface_code_sc']['qubit_hours']:.2f}x fewer qubit-hours")
        print(f"        BB qLDPC (eps<=1%)  : {phys_d['qldpc_bb']['physical_qubits']:,} phys qubits ({phys_d['qldpc_bb']['code']}, {phys_d['qldpc_bb']['provenance']})")

        compiled_bms.append({
            "benchmark": bm["benchmark"],
            "qualtran_reported_qubits": q_rep,
            "qualtran_hidden_qroam_clean_ancillas": peak_hidden,
            "qualtran_true_logical_qubits": q_true,
            "qualtran_toff_per_step": tot_q_toff,
            "non_qroam_toff_per_step": non_qroam,
            "dirty_borrow_qubits": M_borrow,
            "dense_selectcopy_toff_per_step": dense_toff,
            "qroam_nodes": opt_nodes,
            "physical_qualtran_true": phys_q,
            "physical_dense_selectcopy": phys_d,
        })

    # Catch #2 (THC — Issues #386 & #370)
    thc_audit = audit_thc_select(thc_raw)
    print("      -- Catch #2: SelectTHC / THCRotations placeholder (Qualtran Issues #386 & #370)")
    print(f"      * {thc_audit['benchmark']:22s} (`SelectTHC`, N_orb={thc_audit['n_orb']}, M={thc_audit['num_mu']}, beta={thc_audit['num_bits_theta']}):")
    print(f"        Reported {thc_audit['qualtran_reported_qubits']:,}q (allocated {thc_audit['allocated_angle_pg_qubits']}q data vs "
          f"{thc_audit['n_orb']}*{thc_audit['num_bits_theta']}+{thc_audit['num_bits_theta']} = {thc_audit['required_angle_pg_qubits']}q angle+PG) "
          f"-> OMITTED +{thc_audit['omitted_logical_ancillas']:,} ancillas -> TRUE {thc_audit['qualtran_true_qubits']:,}q ({thc_audit['undercount_ratio']:.2f}x undercount!)")
    print(f"        SelectTHC Gate Cost : {thc_audit['qualtran_toffoli']:,} Toffolis "
          f"({thc_audit['thc_rotations_givens_toffoli']:,} Givens + {thc_audit['thc_rotations_qrom_toffoli']:,} QROM + {thc_audit['ctrl_z_toffoli']} Ctrl-Z) "
          f"+ {thc_audit['qualtran_cswap']:,} CSWAPs = {thc_audit['qualtran_toff_equiv']:,} Toff-equiv")

    bundle = {
        "source": source_tag,
        "statevector_proof": sv_res,
        "benchmarks": compiled_bms,
        "thc_select_audit": thc_audit,
    }
    bundle["bundle_integrity_sha256"] = compute_qualtran_integrity_sha256(bundle)
    bundle_path = DEMO_DIR / "audit_bundle.json"
    bundle_path.write_text(json.dumps(bundle, indent=2) + "\n")

    # [3/4] & [4/4] Launch completely separate, ZERO-SHARED-CODE verifier subprocess!
    print("\n[3/4] ZERO-SHARED-CODE INDEPENDENT VERIFIER & [4/4] 10-ATTACK TAMPER SUITE")
    py_flags: list[str] = []
    if sys.flags.isolated:
        py_flags.append("-I")
    if sys.flags.dont_write_bytecode:
        py_flags.append("-B")
    proc = subprocess.run([sys.executable, *py_flags, str(DEMO_DIR / "verifier.py"), str(bundle_path)], check=True)
    dt = time.perf_counter() - t0
    print("=" * 84)
    print(f"  DONE in {dt:.2f}s (exit {proc.returncode}) — artifact saved to {bundle_path.name}")
    print("=" * 84)


if __name__ == "__main__":
    main()
