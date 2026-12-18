pragma circom 2.1.0;

// Operations the builder evaluates while it builds, over BLS12-381's scalar field
// (p = 52435875175126190479447740508185965837690552500527637822603658699938581184513).
// Compile for bls12381 only.
//
// Every operand of `negated`, `quotient` and `remainder` is a signal assigned from a
// constant, so circom leaves the operation to the witness calculator and the builder
// knows both operands. The operands are 2^254, p - 1, (p - 1) / 2, (p + 1) / 2,
// p - 2^253, p - 2 and 1: values on both sides of BN254's modulus, and quotients and
// remainders that stay above it.
//
// Each `constants` entry is not a literal but is the same for every input (`a * 0`
// and `a - a` are 0), and its value lies above BN254's modulus and is held by no
// other output.
//
// Every output is computed with `<--`.

template Fold() {
    signal input a;
    signal k[7];
    signal output negated[7];
    signal output quotient[7][7];
    signal output remainder[7][7];
    signal output constants[3];

    var operand[7] = [
        28948022309329048855892746252171976963317496166410141009864396001978282409984,
        52435875175126190479447740508185965837690552500527637822603658699938581184512,
        26217937587563095239723870254092982918845276250263818911301829349969290592256,
        26217937587563095239723870254092982918845276250263818911301829349969290592257,
        37961864020461666051501367382099977356031804417322567317671460698949439979521,
        52435875175126190479447740508185965837690552500527637822603658699938581184511,
        1
    ];

    for (var i = 0; i < 7; i++) {
        k[i] <-- operand[i];
        negated[i] <-- -k[i];
    }
    for (var i = 0; i < 7; i++) {
        for (var j = 0; j < 7; j++) {
            quotient[i][j] <-- k[i] \ k[j];
            remainder[i][j] <-- k[i] % k[j];
        }
    }

    constants[0] <-- (a * 0) - 7;
    constants[1] <-- (a - a) + 2 ** 254 + 1;
    constants[2] <-- ((a * 0) - 3) * 5;
}

component main = Fold();
