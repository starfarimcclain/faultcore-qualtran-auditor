OPENQASM 2.0;
include "qelib1.inc";

// 8-qubit Cuccaro ripple-carry quantum adder (3-bit a + 3-bit b + cin + cout)
// Public textbook benchmark (Cuccaro et al., arXiv:quant-ph/0410184).

gate maj x, y, z {
    cx z, y;
    cx z, x;
    ccx x, y, z;
}

gate uma x, y, z {
    ccx x, y, z;
    cx z, x;
    cx x, y;
}

qreg cin[1];
qreg a[3];
qreg b[3];
qreg cout[1];
creg out[4];

maj cin[0], b[0], a[0];
maj a[0], b[1], a[1];
maj a[1], b[2], a[2];

cx a[2], cout[0];

uma a[1], b[2], a[2];
uma a[0], b[1], a[1];
uma cin[0], b[0], a[0];

measure b[0] -> out[0];
measure b[1] -> out[1];
measure b[2] -> out[2];
measure cout[0] -> out[3];
