# FTQC Qubitization Auditor & Zero-Shared-Code Verifier (3-Second Demo)

A standalone, reproducible `< 3s` demo showing **independent zero-shared-code verification** of fault-tolerant Qubitization chemistry resource estimates against unmodified **Google `Qualtran 0.7.0`** — catching **two distinct silent logical-qubit undercounts** in live Qualtran chemistry bloqs.

## Run in 3 Seconds

```bash
# Queries live unmodified Qualtran 0.7.0 automatically if `qualtran` is installed,
# OR falls back cleanly to the bundled Qualtran 0.7.0 snapshot (numpy-only):
python3 demo_audit.py

# Force the zero-Qualtran snapshot path (bit-for-bit identical audit results):
python3 demo_audit.py --offline
```

## Two Verified Live `Qualtran 0.7.0` Silent Qubit Undercount Catches

| Benchmark | Qualtran `0.7.0` Bloq | Reported Qubits | Omitted Ancillas | True Logical Qubits | Undercount | Upstream Reference |
|---|---|---:|---:|---:|---:|---|
| `FeMoco_Reiher_DF` | `DoubleFactorizationBlockEncoding` | `1,039` | `+2,592` clean QROAM | `3,631` | `3.49×` | Qualtran Issue `#368` |
| `Catalyst_Li_DF` | `DoubleFactorizationBlockEncoding` | `1,438` | `+3,648` clean QROAM | `5,086` | `3.54×` | Qualtran Issue `#368` |
| `FeMoco_Reiher_THC_M350` | `SelectTHC` (`THCRotations`) | `159` | `+864` angle + PG | `1,023` | `6.43×` | Qualtran Issues `#386`, `#370` |

*Note: These placeholder bloqs are documented open engineering TODOs in Google Qualtran (`#368`, `#386`, `#370`), not unknown bugs — the operational risk is that downstream automated resource pipelines consume `QubitCount(bloq)` silently without flagging the missing workspace registers.*

## What It Demonstrates

1. **Exact 14-qubit quantum statevector proof (`L2_err < 1e-15`)** of 2026 Dense-Encoded Overlapping `SelectCopy` QROM (`N=64, b=4, M=4`: `63` Toffolis vs. `126` for classic dirty `SelectSwap` — `2.00×` exact verified reduction on both random entangled dirty states and `|0000>`).  
   *Full credit for the `SelectCopy` & Dense-Encoding QROM primitives to Motlagh & Pocrnic (`arXiv:2605.20334`, `arXiv:2610.02321`).*
2. **Catch #1 — DF placeholder `QROAM` (Qualtran Issue `#368`):** `DoubleFactorizationBlockEncoding` reports `1,039` qubits on FeMoco and `1,438` on Catalyst while its placeholder `QROAM` cost model assumes **`+2,592`** and **`+3,648`** unallocated clean ancillas (`3.49×` and `3.54×` undercounts).
3. **Catch #2 — THC `SelectTHC` placeholder `THCRotations` (Qualtran Issues `#386` & `#370`):** `SelectTHC(M=350, N_spin=108, beta=16)` line 208 allocates only `data = 16` qubits instead of the `N_orb * beta + beta = 54 * 16 + 16 = 880` Givens angle + phase-gradient qubits required by its cost formula — silently omitting **`+864` logical ancillas** (`159 → 1,023` qubits on `SelectTHC`, a `6.43×` undercount; `7,555` Toffolis + `226` CSWAPs = `7,781` Toff-equiv).
4. **Spacetime-optimal physical QPE compilation (chemical accuracy `1.6 mHa`, `p = 1e-3`, strict `eps_mem <= 1%`):** Eliminating DF's hidden QROAM ancilla blowup via dirty-qubit `SelectCopy` QROM cuts same-surface-code physical qubits **`3.33×–3.41×`** (`10.68M → 3.21M` on FeMoco, `14.88M → 4.36M` on Catalyst) and same-surface-code qubit-hours **`1.87×–1.97×`**.
5. **Zero-shared-code independent verifier (`verifier.py`) + `10/10` adversarial tamper suite:** Imports zero code from `demo_audit.py` or `qualtran`, independently verifies 12 physical/algebraic conservation laws (including first-principles `SelectTHC` angle/PG ancilla and Toffoli/CSWAP checks), and catches **10/10** deliberate tamper attacks (including dropping DF's `+2,592` ancillas, dropping THC's `+864` angle/PG ancillas, under-counting `SelectTHC` Toffolis, under-distancing `BB288` on $10^{11}$-round FeMoco QPE, over-borrowing dirty qubits, and violating `|CCZ>` factory speed limits).

## Scope & Honesty Notes

- `BB1008_d38` counts for $10^{11}$-round FeMoco/Catalyst QPE are analytical projections enforcing `eps_mem <= 1%` (tagged `PROJECTED_BEYOND_BB144_D12`), not full circuit-level `Stim` simulations at `d = 38`.
- In Qualtran `0.7.0`'s THC implementation, `PrepareTHC` uses real `QROAMClean` (which allocates its own ancillas properly), whereas `SelectTHC` calls the placeholder `THCRotations` bloq (`#386`, `#370`) that omits the `+864` Givens angle / phase-gradient workspace qubits audited here.
