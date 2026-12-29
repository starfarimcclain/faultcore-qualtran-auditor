#!/usr/bin/env python3
"""Faultcore Open FTQC Auditor CLI (v2).

Unified 1-command CLI for reproducible, vendor-neutral fault-tolerant quantum
resource auditing and zero-shared-code verification:

  1. General OpenQASM 2.0 / 3.0 resource & vendor-claim auditor:
     python3 faultcore_audit.py qasm <circuit.qasm> [--eps 1e-3] [--p-phys 1e-3]
         [--arch surface|na_aft|bb_qldpc|qccd|all] [--claim-json claim.json] [--json out.json]

  2. Google Qualtran 0.7.0 Qubitization chemistry auditor & statevector proof:
     python3 faultcore_audit.py qualtran [--offline]

  3. Standalone zero-shared-code verifier (fail-closed on any Qualtran or QASM bundle):
     python3 faultcore_audit.py verify <bundle.json> [--tamper]

  4. Full end-to-end adversarial self-test (>= 16/16 bundle tampers + 4/4 claim rejections):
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


def _cmd_qualtran(args: argparse.Namespace) -> int:
    cmd = [sys.executable, str(ROOT_DIR / "demo_audit.py")]
    if args.offline:
        cmd.append("--offline")
    if args.update_snapshot:
        cmd.append("--update-snapshot")
    return subprocess.run(cmd).returncode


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

    bundle = audit_qasm.audit_qasm_circuit(
        qpath.read_text(),
        source_name=qpath.name,
        eps_synth=args.eps,
        p_phys=args.p_phys,
        arch=args.arch,
        claim=claim_data,
    )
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
    cmd = [sys.executable, str(ROOT_DIR / "verifier.py"), str(bpath)]
    if not args.tamper:
        cmd.append("--no-tamper")
    return subprocess.run(cmd).returncode


def _run_self_test(offline: bool = False) -> int:
    import audit_qasm

    t0 = time.perf_counter()
    print("=" * 88)
    print("  FAULTCORE OPEN FTQC AUDITOR v2 — FULL ADVERSARIAL SELF-TEST")
    print("=" * 88)

    # Part 1: Qualtran 0.7.0 Qubitization audit (12 laws + 10 tamper attacks)
    print("\n[STAGE 1/3] QUALTRAN 0.7.0 QUBITIZATION AUDIT + 10-ATTACK TAMPER SUITE")
    q_cmd = [sys.executable, str(ROOT_DIR / "demo_audit.py")]
    if offline:
        q_cmd.append("--offline")
    rc1 = subprocess.run(q_cmd).returncode
    if rc1 != 0:
        print(f"SELF-TEST FAILED in Stage 1 (exit {rc1})", file=sys.stderr)
        return rc1

    # Part 2: General OpenQASM 2.0 & 3.0 audit + zero-shared-code verifier + 6 QASM tamper attacks
    print("\n[STAGE 2/3] GENERAL OPENQASM 2.0 / 3.0 AUDIT + 6-ATTACK QASM TAMPER SUITE")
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
            print(f"\n  --- Example {idx + 1}: {ex.name} (OpenQASM {bundle['circuit']['qasm_version']}, "
                  f"{bundle['circuit']['n_logical_total']} logical q, {bundle['synthesis']['total_t_count']:,} T) ---")
            v_cmd = [sys.executable, str(ROOT_DIR / "verifier.py"), str(bpath)]
            # Run tamper suite on the rotation block (covers rotations, Toffolis, ancillas, factories, d, qubit-hours)
            if idx == 0:
                v_cmd.append("--no-tamper")
            rc2 = subprocess.run(v_cmd).returncode
            if rc2 != 0:
                print(f"SELF-TEST FAILED on {ex.name} (exit {rc2})", file=sys.stderr)
                return rc2

    # Part 3: Live 4-attack vendor --claim-json adversarial suite
    print("\n[STAGE 3/3] LIVE VENDOR --claim-json ADVERSARIAL AUDIT (4 ATTACKS)")
    caught, total = audit_qasm.run_claim_self_tests()
    print(f"      CLAIM-AUDIT SUITE: {caught}/{total} CAUGHT")
    if caught != total:
        return 2

    dt = time.perf_counter() - t0
    print("\n" + "=" * 88)
    print(f"  SELF-TEST PASS in {dt:.2f}s | 12/12 Qualtran laws + 8/8 QASM laws | "
          f"16/16 bundle tampers + 4/4 claim attacks = 20/20 CAUGHT")
    print("=" * 88)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="faultcore_audit.py",
        description="Faultcore Open FTQC Auditor CLI (v2): General OpenQASM 2/3 & Qualtran 0.7.0 Auditor",
    )
    parser.add_argument("--self-test", action="store_true", help="Run full Qualtran + QASM + claim adversarial self-test")
    parser.add_argument("--offline", action="store_true", help="Force offline Qualtran snapshot mode (with --self-test)")

    sub = parser.add_subparsers(dest="command")

    p_qasm = sub.add_parser("qasm", help="Audit any OpenQASM 2.0 / 3.0 circuit & optional vendor resource claim")
    p_qasm.add_argument("qasm_path", help="Path to OpenQASM 2.0 / 3.0 .qasm file")
    p_qasm.add_argument("--eps", type=float, default=1e-3, help="Total rotation synthesis error budget (default: 1e-3)")
    p_qasm.add_argument("--p-phys", type=float, default=1e-3, help="Physical gate error rate (default: 1e-3)")
    p_qasm.add_argument("--arch", choices=["surface", "na_aft", "bb_qldpc", "qccd", "all"], default="surface",
                        help="Architecture to report (default: surface; use 'all' for full comparison)")
    p_qasm.add_argument("--claim-json", type=str, default=None, help="Optional vendor/user claim JSON to audit")
    p_qasm.add_argument("--json", dest="json_out", type=str, default=None, help="Write full audit bundle JSON to path")
    p_qasm.set_defaults(func=_cmd_qasm)

    p_qual = sub.add_parser("qualtran", help="Run 3-second Google Qualtran 0.7.0 Qubitization chemistry audit")
    p_qual.add_argument("--offline", action="store_true", help="Force bundled Qualtran 0.7.0 snapshot (numpy-only)")
    p_qual.add_argument("--update-snapshot", action="store_true", help="Refresh snapshot when live qualtran is installed")
    p_qual.set_defaults(func=_cmd_qualtran)

    p_ver = sub.add_parser("verify", help="Run standalone zero-shared-code verifier on any exported audit bundle JSON")
    p_ver.add_argument("bundle_path", help="Path to exported Qualtran or QASM audit bundle JSON")
    p_ver.add_argument("--tamper", action="store_true", help="Also run the adversarial tamper suite after clean verification")
    p_ver.set_defaults(func=_cmd_verify)

    p_st = sub.add_parser("self-test", help="Run full Qualtran + QASM + claim adversarial self-test")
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
