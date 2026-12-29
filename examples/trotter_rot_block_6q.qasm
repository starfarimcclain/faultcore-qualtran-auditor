OPENQASM 3.0;
include "stdgates.inc";

// 6-qubit Trotterized spin-chain rotation block (OpenQASM 3.0)
// Mixes Clifford gates, exact pi/4 T-gates, a Toffoli, and 12 continuous rotations.

qubit[6] q;
bit[6] c;

// Layer 1: State prep (Cliffords + exact T / Tdg / Rz(pi/4) + Clifford Rz(pi/2))
h q[0];
h q[2];
h q[4];
t q[0];
tdg q[1];
rz(pi/4) q[2];
rz(pi/2) q[3];

// Layer 2: Nearest-neighbor ZZ Trotter couplings (5 continuous rotations)
cx q[0], q[1];
rz(0.3712) q[1];
cx q[0], q[1];

cx q[2], q[3];
rz(0.3712) q[3];
cx q[2], q[3];

cx q[4], q[5];
rz(0.3712) q[5];
cx q[4], q[5];

cx q[1], q[2];
rz(-0.2455) q[2];
cx q[1], q[2];

cx q[3], q[4];
rz(-0.2455) q[4];
cx q[3], q[4];

// Layer 3: Transverse field & general Euler rotation (7 continuous rotations)
rx(0.2145) q[0];
ry(0.5189) q[1];
rx(0.2145) q[2];
ry(0.5189) q[3];
U(0.41, 0.22, -0.15) q[4];

// Layer 4: Multi-qubit non-Clifford interaction & measurement
ccx q[0], q[2], q[5];
c = measure q;
