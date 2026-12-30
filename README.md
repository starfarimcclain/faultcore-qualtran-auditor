# Faultcore Open FTQC Auditor (`v3`) — OpenQASM 2/3, Feynman `.qc` & Qualtran `0.7.0` Verifier

A standalone, vendor-neutral, `< 1s` **Open Fault-Tolerant Quantum Computing (FTQC) Auditor & Zero-Shared-Code Verifier** written in **100% pure Python standard library** (bare `/usr/bin/python3` — zero Qiskit, PyZX, NumPy, SciPy, Stim, or Rust runtime dependencies):

1. **General Circuit & Vendor-Claim Auditing (`faultcore_audit.py qasm`):**
   - **OpenQASM 2.0:** full gate auditing with explicit custom `gate` expansion and gate shadowing (e.g., redefining `gate t a { U(0,0,pi/8) a; }` without `qelib1.inc` is audited as a continuous `pi/8` rotation, never miscounted as a standard `T` gate), fail-closed rejection of classically conditioned `if(...)` control flow, and strict fail-closed rejection of unknown opcodes, bad arities, or duplicate operands.
   - **OpenQASM 3.0:** supports `let` qubit register aliasing/slicing/concatenation (inclusive `[a:b]` / `[a:step:b]` bounds with strict out-of-bounds rejection), bounded `for int i in [a:b]` loops, and strict case-sensitive lowercase keyword boundaries on `barrier` (so `barrierfoo`, `Barrier`, and `BARRIER` all fail closed).
   - **Feynman `.qc`:** full support for `H/h`, `X/x`, `Y/y`, `Z/1,2,3`, `Zd/3`, `S/P`, `S*/P*`, `T/T*`, `tof/1,2,3`, `cnot`, and `swap`, with strict fail-closed rejection on unknown gates, bad arities, undeclared wires, or duplicate operands.
2. **Google `Qualtran 0.7.0` Qubitization Chemistry Auditor (`faultcore_audit.py qualtran` / `demo_audit.py`):**
   - Audits two documented silent logical-qubit undercounts (`+2,592` / `+3,648` DF QROAM clean ancillas and `+864` `SelectTHC` angle + phase-gradient ancillas) plus an exact pure-stdlib 14-qubit statevector proof (`L2 < 1e-15`).
   - Runs offline from the bundled `qualtran_0_7_0_snapshot.json` with zero third-party packages, or queries live `qualtran 0.7.0` automatically if installed.
3. **Standalone Zero-Shared-Code Verifier (`faultcore_audit.py verify` / `verifier.py`):**
   - Imports nothing from the auditor scripts; independently enforces all **13 Qualtran laws + 9 QASM/`.qc` laws** (including exact recomputation of every derived synthesis, magic-factory, distance, QEC-round, memory-error, wall-time, and qubit-hour field plus canonical SHA-256 `bundle_integrity_sha256` over primary inputs & circuit summaries), supports optional `--source <circuit>` independent disk re-parsing (`0` drift across all circuit counts), and passes **40/40 adversarial, full numeric-sweep & parser self-tests** in `< 1s` on bare `env -i /usr/bin/python3 -I -B`.

---

## Quickstart (`< 1 Second`, Bare `/usr/bin/python3`)

```bash
# 1. Audit any OpenQASM 2.0, OpenQASM 3.0, or Feynman .qc circuit across surface, NA-AFT, BB qLDPC & QCCD:
python3 faultcore_audit.py qasm examples/trotter_rot_block_6q.qasm --eps 1e-3 --p-phys 1e-3 --arch all --json out.json

# 2. Verify any exported audit bundle with the standalone zero-shared-code verifier (fail-closed):
python3 faultcore_audit.py verify out.json

# 2b. Verify bundle AND independently re-parse the disk circuit from scratch (0 drift):
python3 faultcore_audit.py verify out.json --source examples/trotter_rot_block_6q.qasm

# 3. Audit a vendor/user-supplied FTQC resource claim against the actual circuit:
python3 faultcore_audit.py qasm path/to/circuit.qasm --arch surface --claim-json claim.json

# 4. Run the Google Qualtran 0.7.0 Qubitization chemistry audit (live or pure-stdlib --offline snapshot):
python3 faultcore_audit.py qualtran --offline

# 5. Run the full bare-Python adversarial self-test (40/40 checks: 16 tampers + 4 claim attacks + 10 v3 parser checks + 4 full numeric sweeps + 6 --source checks):
env -i /usr/bin/python3 -I -B faultcore_audit.py --self-test
```

---

## Table 1 — Live `Qualtran 0.7.0` Silent Qubit Undercount Catches

Reproduce with `python3 faultcore_audit.py qualtran` (or `python3 demo_audit.py --offline`):

| Benchmark | Qualtran `0.7.0` Bloq | Reported Qubits | Omitted Ancillas | True Logical Qubits | Undercount | Upstream Reference |
|---|---|---:|---:|---:|---:|---|
| `FeMoco_Reiher_DF` | `DoubleFactorizationBlockEncoding` | `1,039` | `+2,592` clean QROAM | `3,631` | `3.49×` | Qualtran Issue `#368` |
| `Catalyst_Li_DF` | `DoubleFactorizationBlockEncoding` | `1,438` | `+3,648` clean QROAM | `5,086` | `3.54×` | Qualtran Issue `#368` |
| `FeMoco_Reiher_THC_M350` | `SelectTHC` (`THCRotations`) | `159` | `+864` angle + PG | `1,023` | `6.43×` | Qualtran Issues `#386`, `#370` |

- **Exact 14-qubit statevector proof (`L2 < 1e-15`, pure stdlib):** verifies dense-encoded overlapping `SelectCopy` QROM (`N=64, b=4, M=4`: `63` Toffolis vs. `126` for classic dirty `SelectSwap` — `2.00×` reduction on both entangled dirty states and `|0000>`). Full credit for the `SelectCopy` & Dense-Encoding QROM primitives to Motlagh & Pocrnic (`arXiv:2605.20334`, `arXiv:2610.02321`).
- **Same-surface-code chemistry impact (`1.6 mHa`, `p = 1e-3`, strict `eps_mem <= 1%`):** eliminating DF's hidden QROAM clean-ancilla blowup via dirty-qubit `SelectCopy` cuts physical qubits **`3.33×–3.41×`** (`10.68M → 3.21M` on FeMoco, `14.88M → 4.36M` on Catalyst) and qubit-hours **`1.87×–1.97×`**.
- *Note:* These placeholder bloqs are documented open engineering TODOs in Google Qualtran (`#368`, `#386`, `#370`), not unknown bugs — the operational risk is that automated resource pipelines consume `QubitCount(bloq)` silently without flagging the missing workspace registers.

---

## Table 2 — Reproducible Open-Source `.qasm` Audit Examples

Generated directly from the bundled public circuits (`eps_synth = 1e-3`, `p_phys = 1e-3`, strict `eps_mem <= 1%`, `ANALYTIC_CONSERVATIVE_MODEL`). Reproduce every digit in `< 1s`:

```bash
python3 faultcore_audit.py qasm examples/cuccaro_adder_8q.qasm --arch all
python3 faultcore_audit.py qasm examples/trotter_rot_block_6q.qasm --arch all
```

| Circuit (OpenQASM) | Logical Qubits (Decl + Anc) | Exact `T` / `CCX` / Cont. Rots | Audited `T`-Equiv (Factory) | Arch | Code (`d`) | Physical Qubits | QEC Rounds | `eps_mem` | Wall Time | Qubit-Hours |
|---|---:|---:|---:|---|---|---:|---:|---:|---:|---:|
| `cuccaro_adder_8q.qasm` (2.0) | `9` (`8 + 1`) | `0 / 6 / 0` | `24` (`15-to-1`) | `surface` | `Surface_d11` (`11`) | `7,018` | `1,584` | `4.59e-03` | `0.0017s` | `0.0034` |
| `cuccaro_adder_8q.qasm` (2.0) | `9` (`8 + 1`) | `0 / 6 / 0` | `24` (`15-to-1`) | `na_aft` | `Surface_d11` (`11`) | `5,808` | `1,584` | `3.80e-03` | `1.5840s` | `2.5555` |
| `cuccaro_adder_8q.qasm` (2.0) | `9` (`8 + 1`) | `0 / 6 / 0` | `24` (`15-to-1`) | `bb_qldpc` | `BB144_d12` (`12`) | `4,008` | `1,584` | `3.76e-03` | `0.0017s` | `0.0019` |
| `cuccaro_adder_8q.qasm` (2.0) | `9` (`8 + 1`) | `0 / 6 / 0` | `24` (`15-to-1`) | `qccd` | `Surface_d11` (`11`) | `5,808` | `1,584` | `3.80e-03` | `3.1680s` | `5.1110` |
| `trotter_rot_block_6q.qasm` (3.0) | `7` (`6 + 1`) | `3 / 1 / 12` | `607` (`15-to-1`) | `surface` | `Surface_d15` (`15`) | `11,700` | `54,630` | `1.42e-03` | `0.0601s` | `0.1953` |
| `trotter_rot_block_6q.qasm` (3.0) | `7` (`6 + 1`) | `3 / 1 / 12` | `607` (`15-to-1`) | `na_aft` | `Surface_d15` (`15`) | `9,900` | `54,630` | `1.20e-03` | `54.6300s` | `150.2325` |
| `trotter_rot_block_6q.qasm` (3.0) | `7` (`6 + 1`) | `3 / 1 / 12` | `607` (`15-to-1`) | `bb_qldpc` | `BB288_d18` (`18`) | `7,506` | `54,630` | `1.04e-03` | `0.0601s` | `0.1253` |
| `trotter_rot_block_6q.qasm` (3.0) | `7` (`6 + 1`) | `3 / 1 / 12` | `607` (`15-to-1`) | `qccd` | `Surface_d15` (`15`) | `9,900` | `54,630` | `1.20e-03` | `109.2600s` | `300.4650` |

*Notice two real physical catches built into these numbers:*
- Both circuits include `ccx` Toffoli gates (`4T` Gidney temporary-AND decomposition), so the auditor explicitly adds **`+1` clean ancilla** to `n_logical_total` (`8 → 9` and `6 → 7`) — zero hidden ancillas.
- On `trotter_rot_block_6q.qasm` (`54,630` rounds), `BB144_d12` would violate `eps_mem <= 1%` (`4.78%` logical memory failure), so the auditor automatically steps up to `BB288_d18` (`eps_mem = 1.04e-3 <= 1%`).

---

## Supported Formats & Fail-Closed Parser Rules (`v3`)

| Format | Supported Constructs | Fail-Closed Rejections |
|---|---|---|
| **OpenQASM 2.0** | `qreg`, `creg`, `include`, custom `gate` definitions & explicit gate shadowing (checked before built-in gates), standard 1q/2q/3q/multi-control gates (`U`, `CX`, `qelib1.inc`), `measure`, `reset`, lowercase `barrier` | Classically conditioned `if(...)`, unknown opcodes, wrong arity, duplicate qubit operands, undeclared registers |
| **OpenQASM 3.0** | `qubit[n]`, `bit[n]`, `const`, `let` qubit aliasing, inclusive slicing (`[a:b]`, `[a:step:b]`) & `++` concatenation, bounded `for int i in [a:b]` loops (including nested loops), lowercase `barrier` | Out-of-bounds or inverted `let` slices, `barrierfoo` / `Barrier` / `BARRIER`, dynamic `if`/`while`/`switch`, unbounded loops, unknown opcodes |
| **Feynman `.qc`** | `.v`/`.i`/`.o`/`.c`/`.ol`, `BEGIN`..`END`, `H/h`, `X/x`, `Y/y`, `Z/1,2,3`, `Zd/3`, `S/P`, `S*/P*`, `T/T*`, `tof/1,2,3`, `cnot`, `swap` | Unknown `.qc` opcodes, wrong arity (e.g., `Zd` arity `!= 3`, `tof` arity `> 3`), duplicate operands, undeclared wires, malformed `BEGIN`/`END` |

---

## Open FTQC Audit JSON Schema (`faultcore_qasm_audit_v2`) & Claim Auditing

Every `faultcore_audit.py qasm ... --json out.json` export uses a self-contained, machine-readable JSON schema designed for V&V pipelines:

```json
{
  "schema": "faultcore_qasm_audit_v2",
  "model_provenance": "ANALYTIC_CONSERVATIVE_MODEL",
  "parameters": { "eps_synth": 0.001, "eps_mem_max": 0.01, "p_phys": 0.001, "selected_arch": "surface" },
  "circuit": { "qasm_version": "3.0", "n_logical_declared": 6, "extra_decomp_ancillas": 0, "ancilla_temp_and": 1, "n_logical_total": 7, "exact_t_gates": 3, "toffoli_ccz_gates": 1, "non_clifford_rotations": 12, "non_clifford_depth": 6 },
  "synthesis": { "t_per_rot_conservative": 50, "t_per_rot_rs_floor": 40, "total_t_count": 607, "min_deterministic_t_floor": 487 },
  "factory": { "protocol": "15-to-1", "tiles_per_factory": 15, "batch_outputs": 1, "cycles_per_batch_per_d": 6.0, "p_out": 3.5e-08 },
  "architectures": { "surface": {}, "na_aft": {}, "bb_qldpc": {}, "qccd": {} },
  "bundle_integrity_sha256": "<64-hex canonical SHA-256 over schema, model_provenance, parameters & circuit>"
}
```

### Auditing Vendor/User Claims (`--claim-json`)
Pass any vendor-submitted resource claim JSON alongside the circuit file:

```json
{
  "vendor": "ExampleCompiler",
  "arch": "surface",
  "claimed_logical_qubits": 7,
  "claimed_rotation_count": 12,
  "claimed_t_count": 540,
  "claimed_code_distance": 15,
  "claimed_n_factories": 1,
  "claimed_physical_qubits": 11700,
  "claimed_qec_rounds": 54630,
  "claimed_qubit_hours": 0.1953
}
```

`faultcore_audit.py qasm <circuit> --claim-json claim.json` exits `0` on `PASS` and fails closed (exit `2`) if any physical invariant is violated:
- `CLAIM_HIDDEN_ANCILLA` — claimed logical qubits `< declared + decomposition + temp-AND ancillas`
- `CLAIM_DROPPED_ROTATIONS` — continuous non-Clifford rotations omitted from claim
- `CLAIM_UNDERCOUNTED_T` — claimed `T`-count below the deterministic Ross-Selinger floor `exact_t + 4*ccz + N_rot * floor(3*log2(N_rot/eps))` (allows real `pygridsynth` compilations to pass while catching dropped rotations or unbacked `T` discounts)
- `CLAIM_UNDERDISTANCED_QEC` — code distance `d` yields `eps_mem > 1%`
- `CLAIM_ACAUSAL_FACTORY_SUPPLY` — claimed QEC rounds below the causal magic-state factory supply or non-Clifford depth lower bound
- `CLAIM_HIDDEN_PHYSICAL_QUBITS` — omitted data routing tiles or magic-state factory qubits
- `CLAIM_SPACETIME_ARITHMETIC` — reported `qubit_hours` disagrees with `physical_qubits * total_qec_rounds * cycle_time_s / 3600`

### Zero-Shared-Code Verifier & 40/40 Self-Test Suite (`verifier.py`)
`verifier.py` imports **nothing** from `demo_audit.py`, `audit_qasm.py`, `faultcore_audit.py`, or any third-party package. Running `env -i /usr/bin/python3 -I -B faultcore_audit.py --self-test` verifies **40/40 checks**:
- **13/13 Qualtran laws + 10/10 Qualtran tamper attacks** (`v1` chemistry bundles, including exact recomputation of every derived schedule/factory/qLDPC field and canonical `bundle_integrity_sha256`)
- **9/9 QASM/`.qc` laws + 6/6 QASM tamper attacks** (`faultcore_qasm_audit_v2` bundles, including exact recomputation of every derived synthesis, factory, distance, QEC-round, memory-error, wall-time, and qubit-hour field plus canonical `bundle_integrity_sha256`)
- **4/4 live `--claim-json` adversarial rejections**
- **10/10 v3 hardened parser & fail-closed checks** (OpenQASM 2.0 `gate t` shadowing, `majority`/`unmaj` expansion, `if(...)` rejection, OpenQASM 3.0 `barrierfoo`/`Barrier`/`BARRIER` rejection, `let` slice + `for` loop counting, OOB `let` slice rejection, Feynman `.qc` full gate set + unknown gate + bad arity + duplicate operand rejection)
- **4/4 full numeric-field tamper sweeps** — **`102/102`** non-zero numeric fields on `examples/trotter_rot_block_6q.qasm --arch all` AND **`282/282`** non-zero numeric fields on `audit_bundle.json`, each swept across `+1`/`×1.5`, `×1000`, and `÷1000` edits (**`0` accepted edits**)
- **6/6 `--source <circuit>` independent re-parse & mismatch checks** — verifies `0` drift on OpenQASM 3.0, OpenQASM 2.0, and Feynman `.qc` circuits, and rejects fail-closed on wrong circuit files, re-forged bundles (even with recomputed `bundle_integrity_sha256`), and modified disk circuits.

---

## Honesty & Scope

- **Analytic Model, Not Hardware Demonstration:** Every `.qasm`/`.qc` physical estimate is explicitly tagged `ANALYTIC_CONSERVATIVE_MODEL`. Surface-code / NA-AFT / QCCD footprints use standard Fowler-Gidney error scaling `p_L(d) = 0.1 * (100 * p_phys)^((d+1)/2)` and Litinski `15-to-1` / `116-to-12` distillation footprints; they are conservative resource-auditing bounds, not full-circuit Stim or physical hardware demonstrations.
- **BB qLDPC Provenance:** `BB144_d12` (`VERIFIED_STIM_RELAYBP_10K`) and `BB288_d18` (`PUBLISHED_IBM_TOUR_DE_GROSS`) reflect published/simulated memory parameters; larger codes (`BB360_d24`, `BB756_d34`, `BB1008_d38`) are explicitly tagged `PROJECTED_BEYOND_BB144_D12`.
- **Rotation Synthesis Assumptions:** Conservative estimates use the deterministic single-qubit Ross-Selinger upper bound `ceil(3*log2(N_rot/eps) + 9)` `T`/rotation (`~5 T/rot` above `pygridsynth`). Claim checks use the deterministic floor `floor(3*log2(N_rot/eps))` so real `pygridsynth` compilations pass; probabilistic/catalytic synthesis protocols requiring extra ancillas should submit the compiled Clifford+T circuit directly so all ancillas are explicitly counted.
- **Qualtran THC Scope:** In Qualtran `0.7.0`, `PrepareTHC` uses real `QROAMClean` (which allocates its own ancillas properly), whereas `SelectTHC` calls the placeholder `THCRotations` bloq (`#386`, `#370`) that omits the `+864` Givens angle / phase-gradient workspace qubits audited here.
