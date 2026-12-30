#!/usr/bin/env python3
"""Faultcore Open FTQC Auditor CLI (v3).

Unified 1-command CLI for reproducible, vendor-neutral fault-tolerant quantum
resource auditing and zero-shared-code verification (pure Python stdlib only):

  1. General OpenQASM 2.0 / 3.0 & Feynman `.qc` resource & vendor-claim auditor:
     python3 faultcore_audit.py qasm <circuit.qasm|.qasm3|.qc> [--eps 1e-3] [--p-phys 1e-3]
         [--arch surface|na_aft|bb_qldpc|qccd|all] [--claim-json claim.json] [--json out.json]

  2. Google Qualtran 0.7.0 Qubitization chemistry auditor & 14-qubit statevector proof:
     python3 faultcore_audit.py qualtran [--offline]

  3. Standalone zero-shared-code verifier (fail-closed on any Qualtran or QASM/.qc bundle):
     python3 faultcore_audit.py verify <bundle.json> [--source <circuit>] [--tamper]

  4. Full end-to-end adversarial self-test (40/40 checks: 16 bundle tampers + 4 claim attacks
     + 10 v3 parser/fail-closed checks + 4 full numeric sweeps [102 QASM + 282 Qualtran fields]
     + 6 --source re-parse/mismatch checks):
     python3 faultcore_audit.py --self-test
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def _py_cmd(script: Path, *extra: str) -> list[str]:
    flags: list[str] = []
    if sys.flags.isolated:
        flags.append("-I")
    if sys.flags.dont_write_bytecode:
        flags.append("-B")
    return [sys.executable, *flags, str(script), *extra]


def _cmd_qualtran(args: argparse.Namespace) -> int:
    extra: list[str] = []
    if args.offline:
        extra.append("--offline")
    if args.update_snapshot:
        extra.append("--update-snapshot")
    return subprocess.run(_py_cmd(ROOT_DIR / "demo_audit.py", *extra)).returncode


def _cmd_qasm(args: argparse.Namespace) -> int:
    import audit_qasm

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
        bundle = audit_qasm.audit_qasm_circuit(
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
    audit_qasm.print_qasm_report(bundle)

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.write_text(json.dumps(bundle, indent=2) + "\n")
        print(f"  Audit bundle written to {out_path}")

    if "claim_audit" in bundle and bundle["claim_audit"]["verdict"] != "PASS":
        return 2
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    bpath = Path(args.bundle_path)
    if not bpath.is_file():
        print(f"ERROR: Bundle JSON file not found: {bpath}", file=sys.stderr)
        return 1
    extra = [str(bpath)]
    if args.source:
        spath = Path(args.source)
        if not spath.is_file():
            print(f"ERROR: Source circuit file not found: {spath}", file=sys.stderr)
            return 1
        extra.extend(["--source", str(spath)])
    if not args.tamper:
        extra.append("--no-tamper")
    return subprocess.run(_py_cmd(ROOT_DIR / "verifier.py", *extra)).returncode


def _run_self_test(offline: bool = False) -> int:
    import audit_qasm

    t0 = time.perf_counter()
    print("=" * 88)
    print("  FAULTCORE OPEN FTQC AUDITOR v3 — FULL ADVERSARIAL SELF-TEST (PURE STDLIB)")
    print("=" * 88)

    # Part 1: Qualtran 0.7.0 Qubitization audit (13 laws + 10 tamper attacks)
    print("\n[STAGE 1/5] QUALTRAN 0.7.0 QUBITIZATION AUDIT + 10-ATTACK TAMPER SUITE")
    q_extra = ["--offline"] if offline else []
    rc1 = subprocess.run(_py_cmd(ROOT_DIR / "demo_audit.py", *q_extra)).returncode
    if rc1 != 0:
        print(f"SELF-TEST FAILED in Stage 1 (exit {rc1})", file=sys.stderr)
        return rc1

    # Part 2: General OpenQASM 2.0 & 3.0 audit + zero-shared-code verifier + 6 QASM tamper attacks
    print("\n[STAGE 2/5] GENERAL OPENQASM 2.0 / 3.0 AUDIT + 6-ATTACK QASM TAMPER SUITE")
    examples = [
        ROOT_DIR / "examples" / "cuccaro_adder_8q.qasm",
        ROOT_DIR / "examples" / "trotter_rot_block_6q.qasm",
    ]
    with tempfile.TemporaryDirectory() as tmpd:
        for idx, ex in enumerate(examples):
            bundle = audit_qasm.audit_qasm_circuit(
                ex.read_text(),
                source_name=f"examples/{ex.name}",
                eps_synth=1e-3,
                p_phys=1e-3,
                arch="all",
            )
            bpath = Path(tmpd) / f"{ex.stem}_audit.json"
            bpath.write_text(json.dumps(bundle, indent=2) + "\n")
            print(f"\n  --- Example {idx + 1}: {ex.name} ({bundle['circuit']['qasm_version']}, "
                  f"{bundle['circuit']['n_logical_total']} logical q, {bundle['synthesis']['total_t_count']:,} T) ---")
            v_extra = [str(bpath)]
            # Run tamper suite on the rotation block (covers rotations, Toffolis, ancillas, factories, d, qubit-hours)
            if idx == 0:
                v_extra.append("--no-tamper")
            rc2 = subprocess.run(_py_cmd(ROOT_DIR / "verifier.py", *v_extra)).returncode
            if rc2 != 0:
                print(f"SELF-TEST FAILED on {ex.name} (exit {rc2})", file=sys.stderr)
                return rc2

    # Part 3: Live 4-attack vendor --claim-json adversarial suite
    print("\n[STAGE 3/5] LIVE VENDOR --claim-json ADVERSARIAL AUDIT (4 ATTACKS)")
    caught, total = audit_qasm.run_claim_self_tests()
    print(f"      CLAIM-AUDIT SUITE: {caught}/{total} CAUGHT")
    if caught != total:
        return 2

    # Part 4: v3 Hardened Parser, Feynman .qc & Fail-Closed Negative-Control Suite (10 checks)
    print("\n[STAGE 4/5] V3 HARDENED PARSER, FEYNMAN .QC & FAIL-CLOSED SUITE (10 CHECKS)")
    v3_passed, v3_total = audit_qasm.run_v3_parser_self_tests()
    print(f"      V3 PARSER & FAIL-CLOSED SUITE: {v3_passed}/{v3_total} PASS")
    if v3_passed != v3_total:
        return 2

    # Part 5: Full 102-Field QASM + 282-Field Qualtran Numeric Tamper Sweeps & --source Verification (10 checks)
    print("\n[STAGE 5/5] FULL NUMERIC TAMPER SWEEPS (102 QASM + 282 QUALTRAN FIELDS) & --source VERIFICATION (10 CHECKS)")
    s5_passed = 0
    s5_total = 10

    with tempfile.TemporaryDirectory() as tmpd:
        tmp = Path(tmpd)
        trot_src = ROOT_DIR / "examples" / "trotter_rot_block_6q.qasm"
        cuc_src = ROOT_DIR / "examples" / "cuccaro_adder_8q.qasm"

        trot_bundle = audit_qasm.audit_qasm_circuit(
            trot_src.read_text(), source_name=trot_src.name, eps_synth=1e-3, p_phys=1e-3, arch="all"
        )
        trot_bpath = tmp / "trotter_audit.json"
        trot_bpath.write_text(json.dumps(trot_bundle, indent=2) + "\n")

        cuc_bundle = audit_qasm.audit_qasm_circuit(
            cuc_src.read_text(), source_name=cuc_src.name, eps_synth=1e-3, p_phys=1e-3, arch="all"
        )
        cuc_bpath = tmp / "cuccaro_audit.json"
        cuc_bpath.write_text(json.dumps(cuc_bundle, indent=2) + "\n")

        qc_src = tmp / "sample_ccz.qc"
        qc_src.write_text(".v a b c d\n.i a b c d\nBEGIN\nH d\nZ a b d\nZd a b d\nH d\nEND\n")
        qc_bundle = audit_qasm.audit_qasm_circuit(qc_src.read_text(), source_name=qc_src.name, arch="all")
        qc_bpath = tmp / "sample_ccz_audit.json"
        qc_bpath.write_text(json.dumps(qc_bundle, indent=2) + "\n")

        # Checks 1-3: Full 102-field QASM numeric tamper sweep (+1/x1.5, x1000, /1000) via zero-shared-code verifier
        proc_qasm_sw = subprocess.run(
            _py_cmd(ROOT_DIR / "verifier.py", str(trot_bpath), "--no-tamper", "--full-numeric-sweep"),
            capture_output=True, text=True,
        )
        sw_line = next((ln.strip() for ln in proc_qasm_sw.stdout.splitlines() if "FULL NUMERIC TAMPER SWEEP" in ln), "")
        if proc_qasm_sw.returncode == 0 and "102/102 REJECTED" in sw_line:
            s5_passed += 3
            print(f"      [PASS  ] s5_1_to_3_qasm_102field_sweeps        -> {sw_line}")
        else:
            print(f"      [FAIL  ] s5_1_to_3_qasm_102field_sweeps        -> rc={proc_qasm_sw.returncode} {sw_line} {proc_qasm_sw.stderr.strip()}")
            return 2

        # Check 4: Full 282-field Qualtran numeric tamper sweep (+1/x1.5, x1000, /1000)
        qual_bpath = ROOT_DIR / "audit_bundle.json"
        proc_qual_sw = subprocess.run(
            _py_cmd(ROOT_DIR / "verifier.py", str(qual_bpath), "--no-tamper", "--full-numeric-sweep"),
            capture_output=True, text=True,
        )
        qsw_line = next((ln.strip() for ln in proc_qual_sw.stdout.splitlines() if "FULL QUALTRAN NUMERIC SWEEP" in ln), "")
        if proc_qual_sw.returncode == 0 and "282/282 REJECTED" in qsw_line:
            s5_passed += 1
            print(f"      [PASS  ] s5_4_qualtran_282field_sweep          -> {qsw_line}")
        else:
            print(f"      [FAIL  ] s5_4_qualtran_282field_sweep          -> rc={proc_qual_sw.returncode} {qsw_line} {proc_qual_sw.stderr.strip()}")
            return 2

        # Checks 5-7: Clean --source match on QASM 3.0, QASM 2.0, and Feynman .qc
        for lbl, bp, sp in (
            ("s5_5_source_match_qasm3", trot_bpath, trot_src),
            ("s5_6_source_match_qasm2", cuc_bpath, cuc_src),
            ("s5_7_source_match_feynman_qc", qc_bpath, qc_src),
        ):
            r = subprocess.run(
                _py_cmd(ROOT_DIR / "verifier.py", str(bp), "--source", str(sp), "--no-tamper"),
                capture_output=True, text=True,
            )
            if r.returncode == 0:
                s5_passed += 1
                print(f"      [PASS  ] {lbl:38s} -> 0 drift ({sp.name})")
            else:
                print(f"      [FAIL  ] {lbl:38s} -> rc={r.returncode} {r.stdout.strip()} {r.stderr.strip()}")
                return 2

        # Check 8: --source wrong circuit file rejected fail-closed
        r_wrong = subprocess.run(
            _py_cmd(ROOT_DIR / "verifier.py", str(trot_bpath), "--source", str(cuc_src), "--no-tamper"),
            capture_output=True, text=True,
        )
        if r_wrong.returncode != 0 and "QASM_SOURCE_MISMATCH" in r_wrong.stdout:
            s5_passed += 1
            print(f"      [CAUGHT] {'s5_8_source_wrong_circuit_rejected':38s} -> QASM_SOURCE_MISMATCH (rc={r_wrong.returncode})")
        else:
            print(f"      [MISSED] {'s5_8_source_wrong_circuit_rejected':38s} -> rc={r_wrong.returncode}")
            return 2

        # Check 9: --source catches re-forged bundle (adversary edits circuit + recomputes SHA-256!)
        forged_src = trot_src.read_text() + "\nh q[0];\n"
        forged_bundle = audit_qasm.audit_qasm_circuit(
            forged_src, source_name=trot_src.name, eps_synth=1e-3, p_phys=1e-3, arch="all"
        )
        forged_bpath = tmp / "forged_rehashed_audit.json"
        forged_bpath.write_text(json.dumps(forged_bundle, indent=2) + "\n")
        r_forge = subprocess.run(
            _py_cmd(ROOT_DIR / "verifier.py", str(forged_bpath), "--source", str(trot_src), "--no-tamper"),
            capture_output=True, text=True,
        )
        if r_forge.returncode != 0 and "QASM_SOURCE_MISMATCH" in r_forge.stdout:
            s5_passed += 1
            print(f"      [CAUGHT] {'s5_9_source_reforged_hash_rejected':38s} -> QASM_SOURCE_MISMATCH on 1-gate drift (rc={r_forge.returncode})")
        else:
            print(f"      [MISSED] {'s5_9_source_reforged_hash_rejected':38s} -> rc={r_forge.returncode}")
            return 2

        # Check 10: --source catches modified disk circuit against original bundle
        mod_src = tmp / "trotter_modified.qasm"
        mod_src.write_text(trot_src.read_text().replace("t q[0];", "t q[0];\nt q[1];"))
        r_mod = subprocess.run(
            _py_cmd(ROOT_DIR / "verifier.py", str(trot_bpath), "--source", str(mod_src), "--no-tamper"),
            capture_output=True, text=True,
        )
        if r_mod.returncode != 0 and "QASM_SOURCE_MISMATCH" in r_mod.stdout:
            s5_passed += 1
            print(f"      [CAUGHT] {'s5_10_source_modified_disk_rejected':38s} -> QASM_SOURCE_MISMATCH on extra T-gate (rc={r_mod.returncode})")
        else:
            print(f"      [MISSED] {'s5_10_source_modified_disk_rejected':38s} -> rc={r_mod.returncode}")
            return 2

    print(f"      NUMERIC SWEEP & --source SUITE: {s5_passed}/{s5_total} PASS")

    grand_passed = 10 + 6 + caught + v3_passed + s5_passed
    grand_total = 10 + 6 + total + v3_total + s5_total
    dt = time.perf_counter() - t0
    print("\n" + "=" * 88)
    print(f"  SELF-TEST PASS in {dt:.2f}s | 13/13 Qualtran laws + 9/9 QASM/.qc laws | "
          f"16/16 tampers + {caught}/{total} claims + {v3_passed}/{v3_total} v3 parser + {s5_passed}/{s5_total} sweep/--source = {grand_passed}/{grand_total} PASS")
    print("=" * 88)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="faultcore_audit.py",
        description="Faultcore Open FTQC Auditor CLI (v3): OpenQASM 2/3, Feynman .qc & Qualtran 0.7.0 Auditor",
    )
    parser.add_argument("--self-test", action="store_true", help="Run full Qualtran + QASM/.qc + claim + v3 adversarial self-test")
    parser.add_argument("--offline", action="store_true", help="Force offline Qualtran snapshot mode (with --self-test)")

    sub = parser.add_subparsers(dest="command")

    p_qasm = sub.add_parser("qasm", help="Audit any OpenQASM 2.0/3.0 (.qasm/.qasm3) or Feynman (.qc) circuit & optional vendor claim")
    p_qasm.add_argument("qasm_path", help="Path to OpenQASM 2.0/3.0 (.qasm/.qasm3) or Feynman (.qc) file")
    p_qasm.add_argument("--eps", type=float, default=1e-3, help="Total rotation synthesis error budget (default: 1e-3)")
    p_qasm.add_argument("--p-phys", type=float, default=1e-3, help="Physical gate error rate (default: 1e-3)")
    p_qasm.add_argument("--arch", choices=["surface", "na_aft", "bb_qldpc", "qccd", "all"], default="surface",
                        help="Architecture to report (default: surface; use 'all' for full comparison)")
    p_qasm.add_argument("--claim-json", type=str, default=None, help="Optional vendor/user claim JSON to audit")
    p_qasm.add_argument("--json", dest="json_out", type=str, default=None, help="Write full audit bundle JSON to path")
    p_qasm.set_defaults(func=_cmd_qasm)

    p_qual = sub.add_parser("qualtran", help="Run 3-second Google Qualtran 0.7.0 Qubitization chemistry audit")
    p_qual.add_argument("--offline", action="store_true", help="Force bundled Qualtran 0.7.0 snapshot (pure Python stdlib)")
    p_qual.add_argument("--update-snapshot", action="store_true", help="Refresh snapshot when live qualtran is installed")
    p_qual.set_defaults(func=_cmd_qualtran)

    p_ver = sub.add_parser("verify", help="Run standalone zero-shared-code verifier on any exported audit bundle JSON")
    p_ver.add_argument("bundle_path", help="Path to exported Qualtran or QASM/.qc audit bundle JSON")
    p_ver.add_argument("--source", type=str, default=None, help="Optional disk circuit (.qasm/.qasm3/.qc) to re-parse and verify 0 drift")
    p_ver.add_argument("--tamper", action="store_true", help="Also run the adversarial tamper suite after clean verification")
    p_ver.set_defaults(func=_cmd_verify)

    p_st = sub.add_parser("self-test", help="Run full Qualtran + QASM/.qc + claim + v3 adversarial self-test")
    p_st.add_argument("--offline", action="store_true", help="Force offline Qualtran snapshot mode")
    p_st.set_defaults(func=lambda a: _run_self_test(offline=a.offline))

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test(offline=args.offline)
    if not args.command:
        parser.print_help()
        return 0
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
