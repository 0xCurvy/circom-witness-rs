pragma circom 2.1.0;

// Operations whose results depend on the prime: a constant above bn128's modulus,
// comparisons around (p - 1) / 2, shifts by amounts near the modulus's bit length
// (254 for bn128, 255 for bls12381), complements and bitwise operations on wide
// values, division, integer division, modulus and powers. Every output is computed
// with `<--`, so any input computes a witness.

template Field() {
    signal input a;
    signal input b;
    signal input amount;
    signal output constants[3];
    signal output cmp[4];
    signal output shifted[7];
    signal output bits[6];
    signal output misc[5];

    // bn128's modulus plus 5, and 2^254 + 3.
    var big = 21888242871839275222246405745257275088548364400416034343698204186575808495622;
    var top = 28948022309329048855892746252171976963317496166410141009864396001978282409987;
    constants[0] <-- big;
    constants[1] <-- top + a;
    constants[2] <-- -1;

    cmp[0] <-- a < b;
    cmp[1] <-- a > 0;
    cmp[2] <-- a <= big;
    cmp[3] <-- b >= top;

    shifted[0] <-- a << amount;
    shifted[1] <-- a >> amount;
    shifted[2] <-- 1 << 254;
    shifted[3] <-- 1 << 255;
    shifted[4] <-- top >> amount;
    shifted[5] <-- b << (0 - amount);
    shifted[6] <-- (a + top) << 1;

    bits[0] <-- ~a;
    bits[1] <-- ~0;
    bits[2] <-- a | top;
    bits[3] <-- a ^ b;
    bits[4] <-- a & top;
    bits[5] <-- ~top;

    misc[0] <-- b != 0 ? a / b : 0;
    misc[1] <-- b != 0 ? a \ b : 0;
    misc[2] <-- b != 0 ? a % b : 0;
    misc[3] <-- a ** 5;
    misc[4] <-- (a * b + big) * top;
}

component main = Field();
