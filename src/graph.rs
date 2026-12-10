use std::{cmp::Ordering, collections::HashMap, ops::Shr};

use crate::Field;
use ark_bn254::Fr;
use ark_ff::fields::{Fp256, MontBackend, MontConfig};
use ark_ff::{PrimeField, Zero};
use eyre::bail;
use num_bigint::BigUint;
use ruint::aliases::U256;
use ruint::uint;
use serde::{Deserialize, Serialize};

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};

fn ark_se<S, A: CanonicalSerialize>(a: &A, s: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let mut bytes = vec![];
    a.serialize_with_mode(&mut bytes, Compress::Yes)
        .map_err(serde::ser::Error::custom)?;
    s.serialize_bytes(&bytes)
}

fn ark_de<'de, D, A: CanonicalDeserialize>(data: D) -> Result<A, D::Error>
where
    D: serde::de::Deserializer<'de>,
{
    let s: Vec<u8> = serde::de::Deserialize::deserialize(data)?;
    let a = A::deserialize_with_mode(s.as_slice(), Compress::Yes, Validate::Yes);
    a.map_err(serde::de::Error::custom)
}

pub use bls12_381::FrBls12381Config;

// The derive's output tests a `feature = "asm"` this crate does not declare.
#[allow(unexpected_cfgs)]
mod bls12_381 {
    use ark_ff::fields::MontConfig;

    /// BLS12-381's scalar field, for the passes and the evaluator. Declared here
    /// rather than taken from `ark-bls12-381`, which would add crates to the builder's
    /// lockfile; the parameters are that crate's, and a test pins the modulus to
    /// [`Field::BLS12_381`](crate::Field::BLS12_381).
    #[derive(MontConfig)]
    #[modulus = "52435875175126190479447740508185965837690552500527637822603658699938581184513"]
    #[generator = "7"]
    #[small_subgroup_base = "3"]
    #[small_subgroup_power = "1"]
    pub struct FrBls12381Config;
}

/// An element of BLS12-381's scalar field.
pub type FrBls12381 = Fp256<MontBackend<FrBls12381Config, 4>>;

/// The Montgomery configuration of a field graphs are evaluated in, and the [`Field`]
/// it is.
pub trait FieldConfig: MontConfig<4> {
    const FIELD: Field;
}

impl FieldConfig for ark_bn254::FrConfig {
    const FIELD: Field = Field::BN128;
}

impl FieldConfig for FrBls12381Config {
    const FIELD: Field = Field::BLS12_381;
}

/// An element of the field `P` configures.
pub type Element<P> = Fp256<MontBackend<P, 4>>;

/// A graph operation. postcard encodes a variant by its declaration index, so this
/// order is the graph encoding: variants stay, in place, even where nothing here
/// produces them any more (`MMul`, `Inv`).
#[derive(Hash, PartialEq, Eq, Debug, Clone, Copy, Serialize, Deserialize)]
pub enum Operation {
    Mul,
    MMul,
    Add,
    Sub,
    Eq,
    Neq,
    Lt,
    Gt,
    Leq,
    Geq,
    Lor,
    Shl,
    Shr,
    Band,
    Bor,
    Bxor,
    Neg,
    Inv,
    Div,
    Mod,
    Pow,
    Land,
    IDiv,
}

/// A graph node. Like [`Operation`], its declaration order is the encoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Node {
    Input(usize),
    Constant(U256),
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    MontConstant(Fr),
    Op(Operation, usize, usize),
}

/// circom's comparison of canonical elements, which reads one above `modulus / 2` as
/// negative.
fn cmp_balanced(modulus: U256, a: U256, b: U256) -> Ordering {
    match (a > modulus.shr(1), b > modulus.shr(1)) {
        (false, true) => Ordering::Greater,
        (true, false) => Ordering::Less,
        (false, false) => a.cmp(&b),
        (true, true) => {
            // both negative: compare reversed
            let ma = modulus - a;
            let mb = modulus - b;
            mb.cmp(&ma)
        }
    }
}

impl Operation {
    /// `eval_in` over BN254's scalar field.
    pub fn eval(&self, a: U256, b: U256) -> U256 {
        self.eval_in(&Field::BN128, a, b)
    }

    /// The operation on canonical elements of `field`, as circom's runtime computes it.
    pub fn eval_in(&self, field: &Field, a: U256, b: U256) -> U256 {
        let m = field.modulus;
        let a = a % m;
        let b = b % m;
        use Operation::*;
        match self {
            Add => a.add_mod(b, m),
            Sub => a.add_mod(m - b, m),
            Mul => a.mul_mod(b, m),
            Eq => U256::from(a == b),
            Neq => U256::from(a != b),
            Lt => U256::from(cmp_balanced(m, a, b).is_lt()),
            Gt => U256::from(cmp_balanced(m, a, b).is_gt()),
            Leq => U256::from(cmp_balanced(m, a, b).is_le()),
            Geq => U256::from(cmp_balanced(m, a, b).is_ge()),
            Lor => U256::from(a != U256::ZERO || b != U256::ZERO),
            Shl => compute_shl(field, a, b),
            Shr => compute_shr(field, a, b),
            Band => a.bitand(b) % m,
            Bor => a.bitor(b) % m,
            Bxor => a.bitxor(b) % m,
            Land => U256::from(a != U256::ZERO && b != U256::ZERO),
            Neg => (m - a) % m,
            Inv => a.inv_mod(m).unwrap(),
            Div => a.mul_mod(b.inv_mod(m).unwrap(), m),
            Mod => a.reduce_mod(b),
            Pow => a.pow_mod(b, m),
            IDiv => a / b,
            _ => unimplemented!("operator {:?} not implemented", self),
        }
    }

    /// `checked_eval_in` over BN254's scalar field.
    pub fn checked_eval(&self, a: U256, b: U256) -> Option<U256> {
        self.checked_eval_in(&Field::BN128, a, b)
    }

    /// `eval_in`, or `None` where evaluation fails: a zero divisor, the inverse of
    /// zero, or a shift amount outside `0..256`.
    pub fn checked_eval_in(&self, field: &Field, a: U256, b: U256) -> Option<U256> {
        use Operation::*;
        let m = field.modulus;
        let zero_operand = match self {
            Div | IDiv | Mod => b % m == U256::ZERO,
            Inv => a % m == U256::ZERO,
            _ => false,
        };
        let shift_out_of_range = matches!(self, Shl | Shr) && b % m >= uint!(256);
        (!zero_operand && !shift_out_of_range).then(|| self.eval_in(field, a, b))
    }

    /// Why `eval_fr` cannot evaluate this operation on `a` and `b`, if it cannot.
    fn failure<P: FieldConfig>(&self, a: Element<P>, b: Element<P>) -> Option<&'static str> {
        use Operation::*;
        match self {
            Div | IDiv | Mod if b.is_zero() => Some("division or modulus by zero"),
            Inv if a.is_zero() => Some("inverse of zero"),
            Shl | Shr if Into::<U256>::into(b) >= uint!(256_U256) => {
                Some("shift amount outside 0..256")
            }
            _ => None,
        }
    }

    /// The operation on elements of the field `P` configures; [`Fr`] for BN254.
    pub fn eval_fr<P: FieldConfig>(&self, a: Element<P>, b: Element<P>) -> Element<P> {
        use Operation::*;
        match self {
            Add => a + b,
            Sub => a - b,
            Mul => a * b,
            Eq => (a == b).into(),
            Neg => -a,
            Div => a / b,
            IDiv => {
                let a: BigUint = a.into();
                let b: BigUint = b.into();
                Element::<P>::from(a / b)
            }
            Mod => {
                let a: BigUint = a.into();
                let b: BigUint = b.into();
                Element::<P>::from(a % b)
            }
            // Evaluate non-field operations in Circom's canonical integer
            // representation, then return to the scalar field.
            _ => Element::<P>::new(self.eval_in(&P::FIELD, a.into(), b.into()).into()),
        }
    }
}

/// circom's `a << b` for an amount below 256: the low `field.bits` bits, reduced.
fn compute_shl(field: &Field, a: U256, b: U256) -> U256 {
    assert!(b < uint!(256));
    let s = b.as_limbs()[0] as usize;
    let mask = (U256::ONE << field.bits) - U256::ONE;
    ((a << s) & mask) % field.modulus
}

fn compute_shr(field: &Field, a: U256, b: U256) -> U256 {
    assert!(b < uint!(256));
    let s = b.as_limbs()[0] as usize;
    (a >> s) % field.modulus
}

/// All references must be backwards.
fn assert_valid(nodes: &[Node]) {
    for (i, node) in nodes.iter().enumerate() {
        if let Node::Op(_, a, b) = node {
            assert!(*a < i);
            assert!(*b < i);
        }
    }
}

/// `optimize_in` for a graph over BN254's scalar field.
pub fn optimize(nodes: &mut Vec<Node>, outputs: &mut [usize]) {
    optimize_with::<ark_bn254::FrConfig>(nodes, outputs);
}

/// Optimizes a graph built over `field`.
pub fn optimize_in(field: &Field, nodes: &mut Vec<Node>, outputs: &mut [usize]) {
    if *field == Field::BLS12_381 {
        optimize_with::<FrBls12381Config>(nodes, outputs);
    } else {
        assert_eq!(
            *field,
            Field::BN128,
            "no arithmetic for the field {}",
            field.prime
        );
        optimize_with::<ark_bn254::FrConfig>(nodes, outputs);
    }
}

fn optimize_with<P: FieldConfig>(nodes: &mut Vec<Node>, outputs: &mut [usize]) {
    tree_shake(nodes, outputs);
    propagate_in(&P::FIELD, nodes);
    value_numbering_with::<P>(nodes, outputs);
    constants_with::<P>(nodes);
    tree_shake(nodes, outputs);
    // A `MontConstant` holds a BN254 element. Over another field the constants stay
    // canonical integers, which a reader takes the same way.
    if P::FIELD == Field::BN128 {
        montgomery_form(nodes);
    }
}

/// `evaluate_in` for a graph over BN254's scalar field.
pub fn evaluate(nodes: &[Node], inputs: &[U256], outputs: &[usize]) -> eyre::Result<Vec<U256>> {
    evaluate_with::<ark_bn254::FrConfig>(nodes, inputs, outputs)
}

/// The values of `outputs` for `inputs`, in a graph built over `field`.
pub fn evaluate_in(
    field: &Field,
    nodes: &[Node],
    inputs: &[U256],
    outputs: &[usize],
) -> eyre::Result<Vec<U256>> {
    if *field == Field::BLS12_381 {
        evaluate_with::<FrBls12381Config>(nodes, inputs, outputs)
    } else {
        eyre::ensure!(
            *field == Field::BN128,
            "no arithmetic for the field {}",
            field.prime
        );
        evaluate_with::<ark_bn254::FrConfig>(nodes, inputs, outputs)
    }
}

fn evaluate_with<P: FieldConfig>(
    nodes: &[Node],
    inputs: &[U256],
    outputs: &[usize],
) -> eyre::Result<Vec<U256>> {
    assert_valid(nodes);

    // Evaluate the graph.
    let mut values: Vec<Element<P>> = Vec::with_capacity(nodes.len());
    for (i, node) in nodes.iter().enumerate() {
        let value = match node {
            Node::Constant(c) => Element::<P>::new(c.into()),
            // The canonical integer, as a reader of the encoding takes it.
            Node::MontConstant(c) => Element::<P>::new(c.into_bigint()),
            Node::Input(i) => match inputs.get(*i) {
                Some(input) => Element::<P>::new(input.into()),
                None => {
                    return Err(eyre::eyre!(
                        "input signal {i} is outside the {}-entry input buffer",
                        inputs.len()
                    ))
                }
            },
            Node::Op(op, a, b) => {
                let (a, b) = (values[*a], values[*b]);
                if let Some(reason) = op.failure(a, b) {
                    bail!("{reason} at graph node {i}");
                }
                op.eval_fr(a, b)
            }
        };
        values.push(value);
    }

    // Convert from Montgomery form and return the outputs.
    let mut out = vec![U256::ZERO; outputs.len()];
    for i in 0..outputs.len() {
        out[i] = values[outputs[i]].into();
    }

    Ok(out)
}

/// Constant propagation over BN254's scalar field.
pub fn propagate(nodes: &mut [Node]) {
    propagate_in(&Field::BN128, nodes);
}

/// Constant propagation over `field`.
pub fn propagate_in(field: &Field, nodes: &mut [Node]) {
    assert_valid(nodes);
    let mut constants = 0_usize;
    for i in 0..nodes.len() {
        if let Node::Op(op, a, b) = nodes[i] {
            if let (Node::Constant(va), Node::Constant(vb)) = (nodes[a].clone(), nodes[b].clone()) {
                // An operation that cannot be evaluated stays in the graph, so witness
                // generation fails on it as the circuit would.
                if let Some(value) = op.checked_eval_in(field, va, vb) {
                    nodes[i] = Node::Constant(value);
                    constants += 1;
                }
            } else if a == b {
                // Not constant but equal
                use Operation::*;
                if let Some(c) = match op {
                    Eq | Leq | Geq => Some(true),
                    Neq | Lt | Gt => Some(false),
                    _ => None,
                } {
                    nodes[i] = Node::Constant(U256::from(c));
                    constants += 1;
                }
            }
        }
    }

    eprintln!("Propagated {constants} constants");
}

/// Remove unused nodes
pub fn tree_shake(nodes: &mut Vec<Node>, outputs: &mut [usize]) {
    assert_valid(nodes);

    // Mark all nodes that are used.
    let mut used = vec![false; nodes.len()];
    for &i in outputs.iter() {
        used[i] = true;
    }

    // Work backwards from end as all references are backwards.
    for i in (0..nodes.len()).rev() {
        if used[i] {
            if let Node::Op(_, a, b) = nodes[i] {
                used[a] = true;
                used[b] = true;
            }
        }
    }

    // Remove unused nodes
    let n = nodes.len();
    let mut retain = used.iter();
    nodes.retain(|_| *retain.next().unwrap());
    let removed = n - nodes.len();

    // Renumber references.
    let mut renumber = vec![None; n];
    let mut index = 0;
    for (i, &used) in used.iter().enumerate() {
        if used {
            renumber[i] = Some(index);
            index += 1;
        }
    }
    assert_eq!(index, nodes.len());
    for (&used, renumber) in used.iter().zip(renumber.iter()) {
        assert_eq!(used, renumber.is_some());
    }

    // Renumber references.
    for node in nodes.iter_mut() {
        if let Node::Op(_, a, b) = node {
            *a = renumber[*a].unwrap();
            *b = renumber[*b].unwrap();
        }
    }
    for output in outputs.iter_mut() {
        *output = renumber[*output].unwrap();
    }

    eprintln!("Removed {removed} unused nodes");
}

/// Multiplicative hasher for the tables keyed by field elements and node indices.
#[derive(Default, Clone, Copy)]
struct LimbHasher(u64);

impl std::hash::Hasher for LimbHasher {
    fn finish(&self) -> u64 {
        self.0.rotate_left(26)
    }
    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.write_u64(u64::from_le_bytes(word));
        }
    }
    fn write_u64(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    fn write_u8(&mut self, byte: u8) {
        self.write_u64(byte as u64);
    }
    fn write_usize(&mut self, word: usize) {
        self.write_u64(word as u64);
    }
}

type FastMap<K, V> = HashMap<K, V, std::hash::BuildHasherDefault<LimbHasher>>;

/// Randomly evaluate the graph
fn random_eval<P: FieldConfig>(nodes: &[Node]) -> Vec<Element<P>> {
    use ark_ff::UniformRand;
    let mut rng = rand::thread_rng();
    let mut values: Vec<Element<P>> = Vec::with_capacity(nodes.len());
    let mut inputs: FastMap<usize, Element<P>> = FastMap::default();
    let mut prfs: FastMap<(Operation, Element<P>, Element<P>), Element<P>> = FastMap::default();
    for node in nodes.iter() {
        use Operation::*;
        let value = match node {
            // Constants evaluate to themselves
            Node::Constant(c) => Element::<P>::new((*c).into()),

            Node::MontConstant(_) => unimplemented!("should not be used"),

            // Algebraic Ops are evaluated directly
            // Since the field is large, by Swartz-Zippel if
            // two values are the same then they are likely algebraically equal.
            Node::Op(Add, a, b) => values[*a] + values[*b],
            Node::Op(Sub, a, b) => values[*a] - values[*b],
            Node::Op(Mul, a, b) => values[*a] * values[*b],
            Node::Op(Neg, a, _) => -values[*a],

            // Input and non-algebraic ops are random functions
            Node::Input(i) => *inputs
                .entry(*i)
                .or_insert_with(|| Element::<P>::rand(&mut rng)),
            Node::Op(op, a, b) => *prfs
                .entry((*op, values[*a], values[*b]))
                .or_insert_with(|| Element::<P>::rand(&mut rng)),
        };
        values.push(value);
    }
    values
}

/// Value numbering, over BN254's scalar field.
pub fn value_numbering(nodes: &mut [Node], outputs: &mut [usize]) {
    value_numbering_with::<ark_bn254::FrConfig>(nodes, outputs);
}

fn value_numbering_with<P: FieldConfig>(nodes: &mut [Node], outputs: &mut [usize]) {
    assert_valid(nodes);

    // Evaluate the graph in random field elements.
    let values = random_eval::<P>(nodes);

    // For nodes that are the same, pick the first index.
    let mut first: FastMap<Element<P>, usize> = FastMap::default();
    first.reserve(values.len());
    let renumber: Vec<usize> = values
        .iter()
        .enumerate()
        .map(|(i, value)| *first.entry(*value).or_insert(i))
        .collect();

    // Renumber references.
    for node in nodes.iter_mut() {
        if let Node::Op(_, a, b) = node {
            *a = renumber[*a];
            *b = renumber[*b];
        }
    }
    for output in outputs.iter_mut() {
        *output = renumber[*output];
    }

    eprintln!("Global value numbering applied");
}

/// Probabilistic constant determination, over BN254's scalar field.
pub fn constants(nodes: &mut [Node]) {
    constants_with::<ark_bn254::FrConfig>(nodes);
}

fn constants_with<P: FieldConfig>(nodes: &mut [Node]) {
    assert_valid(nodes);

    // Evaluate the graph in random field elements.
    let values_a = random_eval::<P>(nodes);
    let values_b = random_eval::<P>(nodes);

    // Find all nodes with the same value.
    let mut constants = 0;
    for i in 0..nodes.len() {
        if let Node::Constant(_) = nodes[i] {
            continue;
        }
        if values_a[i] == values_b[i] {
            nodes[i] = Node::Constant(U256::from_limbs(values_a[i].into_bigint().0));
            constants += 1;
        }
    }
    eprintln!("Found {constants} constants");
}

/// Convert to Montgomery form
pub fn montgomery_form(nodes: &mut [Node]) {
    for node in nodes.iter_mut() {
        use Node::*;
        match node {
            Constant(c) => *node = MontConstant(Fr::new((*c).into())),
            MontConstant(..) => (),
            Input(..) => (),
            Op(..) => (),
        }
    }
    eprintln!("Converted to Montgomery form");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_configurations_are_their_fields() {
        let modulus = |limbs: [u64; 4]| U256::from_limbs(limbs);
        assert_eq!(
            modulus(ark_bn254::FrConfig::MODULUS.0),
            Field::BN128.modulus
        );
        assert_eq!(
            modulus(FrBls12381Config::MODULUS.0),
            Field::BLS12_381.modulus
        );
        assert_eq!(Fr::MODULUS_BIT_SIZE as usize, Field::BN128.bits);
        assert_eq!(FrBls12381::MODULUS_BIT_SIZE as usize, Field::BLS12_381.bits);
        assert_eq!(Field::from_prime("bn128"), Some(Field::BN128));
        assert_eq!(Field::from_prime("bls12381"), Some(Field::BLS12_381));
        assert_eq!(Field::from_prime("goldilocks"), None);
        assert_eq!(Field::default(), Field::BN128);
    }

    #[test]
    fn operations_follow_the_field() {
        let (bn, bls) = (Field::BN128, Field::BLS12_381);
        let one = U256::from(1);
        // Canonical over BLS12-381, above the BN254 modulus.
        let between = bn.modulus + U256::from(5);
        assert_eq!(Operation::Add.eval_in(&bls, between, U256::ZERO), between);
        assert_eq!(Operation::Add.eval(between, U256::ZERO), U256::from(5));
        // -1 is below zero and squares to 1 in either field.
        for field in Field::ALL {
            let minus_one = field.modulus - one;
            assert_eq!(Operation::Lt.eval_in(&field, minus_one, U256::ZERO), one);
            assert_eq!(Operation::Mul.eval_in(&field, minus_one, minus_one), one);
            assert_eq!(Operation::Neg.eval_in(&field, one, U256::ZERO), minus_one);
        }
        // BN254's (p - 1) / 2 + 1 is negative there and positive over BLS12-381.
        let above_bn_half = (bn.modulus >> 1) + one;
        assert_eq!(Operation::Lt.eval(above_bn_half, U256::ZERO), one);
        assert_eq!(
            Operation::Lt.eval_in(&bls, above_bn_half, U256::ZERO),
            U256::ZERO
        );
        // A left shift keeps the field's bit length: 254 bits for BN254, 255 for BLS12-381.
        let top = one << 253;
        assert_eq!(Operation::Shl.eval(top, one), U256::ZERO);
        assert_eq!(Operation::Shl.eval_in(&bls, top, one), one << 254);
        // The element operations agree with the integer ones.
        let (a, b) = (between, bls.modulus - U256::from(7));
        for op in [
            Operation::Mul,
            Operation::Sub,
            Operation::Lt,
            Operation::Shr,
        ] {
            let operand = |v: U256| FrBls12381::new(v.into());
            let shift_safe = if op == Operation::Shr {
                U256::from(9)
            } else {
                b
            };
            let element: U256 = op.eval_fr(operand(a), operand(shift_safe)).into();
            assert_eq!(element, op.eval_in(&bls, a, shift_safe), "{op:?}");
        }
    }

    #[test]
    fn graphs_evaluate_and_optimize_in_their_field() {
        let bls = Field::BLS12_381;
        let r = bls.modulus;
        let big = Field::BN128.modulus + U256::from(1);
        // out = in * (big * 2) + in, with big * 2 folded.
        let mut nodes = vec![
            Node::Input(0),
            Node::Constant(big),
            Node::Constant(U256::from(2)),
            Node::Op(Operation::Mul, 1, 2),
            Node::Op(Operation::Mul, 0, 3),
            Node::Op(Operation::Add, 4, 0),
        ];
        let mut outputs = vec![5];
        let x = U256::from(3);
        let expected = x.mul_mod(big.mul_mod(U256::from(2), r), r).add_mod(x, r);
        assert_eq!(
            evaluate_in(&bls, &nodes, &[x], &outputs).unwrap(),
            vec![expected]
        );
        optimize_in(&bls, &mut nodes, &mut outputs);
        assert!(nodes
            .iter()
            .all(|node| !matches!(node, Node::MontConstant(_))));
        assert!(nodes.contains(&Node::Constant(big.mul_mod(U256::from(2), r))));
        assert_eq!(
            evaluate_in(&bls, &nodes, &[x], &outputs).unwrap(),
            vec![expected]
        );
    }
}
