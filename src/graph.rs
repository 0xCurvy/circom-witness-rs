use std::{cmp::Ordering, collections::HashMap, ops::Shr};

use ark_bn254::Fr;
use ark_ff::{BigInt, PrimeField};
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

/// A prime field a graph is built and evaluated over: one whose elements fit four
/// 64-bit limbs, as BN254's and BLS12-381's scalar fields do.
pub trait GraphField: PrimeField<BigInt = BigInt<4>> {}

impl<F: PrimeField<BigInt = BigInt<4>>> GraphField for F {}

/// The modulus of `F`.
pub fn modulus<F: GraphField>() -> U256 {
    U256::from_limbs(F::MODULUS.0)
}

/// The canonical integer of `value`.
fn to_u256<F: GraphField>(value: F) -> U256 {
    U256::from_limbs(value.into_bigint().0)
}

/// `value` reduced into `F`.
fn from_u256<F: GraphField>(value: U256) -> F {
    F::from_le_bytes_mod_order(&value.to_le_bytes::<32>())
}

/// A graph node. Like [`Operation`], its declaration order is the encoding.
///
/// `F` is the field the graph is over; a `MontConstant` encodes as the 32
/// little-endian bytes of its canonical value, whatever the field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F: CanonicalSerialize",
    deserialize = "F: CanonicalDeserialize"
))]
pub enum Node<F = Fr> {
    Input(usize),
    Constant(U256),
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    MontConstant(F),
    Op(Operation, usize, usize),
}

/// circom's ordering, which reads an element above `(m - 1) / 2` as negative.
fn cmp_balanced(a: U256, b: U256, m: U256) -> Ordering {
    match (a > m.shr(1), b > m.shr(1)) {
        (false, true) => Ordering::Greater,
        (true, false) => Ordering::Less,
        (false, false) => a.cmp(&b),
        (true, true) => {
            // both negative: compare reversed
            let ma = m - a;
            let mb = m - b;
            mb.cmp(&ma)
        }
    }
}

impl Operation {
    /// [`Operation::eval_in`] over BN254's scalar field.
    pub fn eval(&self, a: U256, b: U256) -> U256 {
        self.eval_in::<Fr>(a, b)
    }

    /// The operation on `a` and `b`, reduced into `F`, as circom computes it over
    /// that field. Panics where [`Operation::checked_eval_in`] returns `None`.
    pub fn eval_in<F: GraphField>(&self, a: U256, b: U256) -> U256 {
        let m = modulus::<F>();
        let bits = F::MODULUS_BIT_SIZE as usize;
        let a = a % m;
        let b = b % m;
        use Operation::*;
        match self {
            Add => a.add_mod(b, m),
            Sub => a.add_mod(m - b, m),
            Mul => a.mul_mod(b, m),
            Eq => U256::from(a == b),
            Neq => U256::from(a != b),
            Lt => U256::from(cmp_balanced(a, b, m).is_lt()),
            Gt => U256::from(cmp_balanced(a, b, m).is_gt()),
            Leq => U256::from(cmp_balanced(a, b, m).is_le()),
            Geq => U256::from(cmp_balanced(a, b, m).is_ge()),
            Lor => U256::from(a != U256::ZERO || b != U256::ZERO),
            Shl => compute_shl(a, b, m, bits),
            Shr => compute_shr(a, b, m),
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

    /// [`Operation::checked_eval_in`] over BN254's scalar field.
    pub fn checked_eval(&self, a: U256, b: U256) -> Option<U256> {
        self.checked_eval_in::<Fr>(a, b)
    }

    /// [`Operation::eval_in`], or `None` where evaluation fails: a zero divisor, the
    /// inverse of zero, or a shift amount outside `0..256`.
    pub fn checked_eval_in<F: GraphField>(&self, a: U256, b: U256) -> Option<U256> {
        let m = modulus::<F>();
        use Operation::*;
        let zero_operand = match self {
            Div | IDiv | Mod => b % m == U256::ZERO,
            Inv => a % m == U256::ZERO,
            _ => false,
        };
        let shift_out_of_range = matches!(self, Shl | Shr) && b % m >= uint!(256);
        (!zero_operand && !shift_out_of_range).then(|| self.eval_in::<F>(a, b))
    }

    /// Why `eval_fr` cannot evaluate this operation on `a` and `b`, if it cannot.
    fn failure<F: GraphField>(&self, a: F, b: F) -> Option<&'static str> {
        use Operation::*;
        match self {
            Div | IDiv | Mod if b.is_zero() => Some("division or modulus by zero"),
            Inv if a.is_zero() => Some("inverse of zero"),
            Shl | Shr if to_u256(b) >= uint!(256_U256) => Some("shift amount outside 0..256"),
            _ => None,
        }
    }

    /// The operation on field elements of `F`, as circom computes it over that field.
    pub fn eval_fr<F: GraphField>(&self, a: F, b: F) -> F {
        use Operation::*;
        match self {
            Add => a + b,
            Sub => a - b,
            Mul => a * b,
            Eq => F::from(a == b),
            Neg => -a,
            Div => a / b,
            IDiv => {
                let a: BigUint = a.into();
                let b: BigUint = b.into();
                F::from(a / b)
            }
            Mod => {
                let a: BigUint = a.into();
                let b: BigUint = b.into();
                F::from(a % b)
            }
            // Evaluate non-field operations in Circom's canonical integer
            // representation, then return to the scalar field.
            _ => from_u256(self.eval_in::<F>(to_u256(a), to_u256(b))),
        }
    }
}

/// circom's `a << b` for `b < 256`: the shifted value masked to the modulus's `bits`
/// and reduced.
fn compute_shl(a: U256, b: U256, m: U256, bits: usize) -> U256 {
    assert!(b < uint!(256));
    let s = b.as_limbs()[0] as usize;
    let mask = (U256::ONE << bits) - U256::ONE;
    ((a << s) & mask) % m
}

fn compute_shr(a: U256, b: U256, m: U256) -> U256 {
    assert!(b < uint!(256));
    let s = b.as_limbs()[0] as usize;
    (a >> s) % m
}

/// All references must be backwards.
fn assert_valid<F>(nodes: &[Node<F>]) {
    for (i, node) in nodes.iter().enumerate() {
        if let Node::Op(_, a, b) = node {
            assert!(*a < i);
            assert!(*b < i);
        }
    }
}

pub fn optimize<F: GraphField>(nodes: &mut Vec<Node<F>>, outputs: &mut [usize]) {
    tree_shake(nodes, outputs);
    propagate(nodes);
    value_numbering(nodes, outputs);
    constants(nodes);
    tree_shake(nodes, outputs);
    montgomery_form(nodes);
}

/// The witness signals `outputs` names, computed over `F` from the input buffer.
pub fn evaluate<F: GraphField>(
    nodes: &[Node<F>],
    inputs: &[U256],
    outputs: &[usize],
) -> eyre::Result<Vec<U256>> {
    assert_valid(nodes);

    // Evaluate the graph.
    let mut values = Vec::with_capacity(nodes.len());
    for (i, node) in nodes.iter().enumerate() {
        let value = match node {
            Node::Constant(c) => from_u256::<F>(*c),
            Node::MontConstant(c) => *c,
            Node::Input(i) => match inputs.get(*i) {
                Some(input) => from_u256::<F>(*input),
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
        out[i] = to_u256(values[outputs[i]]);
    }

    Ok(out)
}

/// Constant propagation
pub fn propagate<F: GraphField>(nodes: &mut [Node<F>]) {
    assert_valid(nodes);
    let mut constants = 0_usize;
    for i in 0..nodes.len() {
        if let Node::Op(op, a, b) = nodes[i] {
            if let (Node::Constant(va), Node::Constant(vb)) = (nodes[a].clone(), nodes[b].clone()) {
                // An operation that cannot be evaluated stays in the graph, so witness
                // generation fails on it as the circuit would.
                if let Some(value) = op.checked_eval_in::<F>(va, vb) {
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
pub fn tree_shake<F>(nodes: &mut Vec<Node<F>>, outputs: &mut [usize]) {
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
fn random_eval<F: GraphField>(nodes: &[Node<F>]) -> Vec<F> {
    let mut rng = rand::thread_rng();
    let mut values: Vec<F> = Vec::with_capacity(nodes.len());
    let mut inputs: FastMap<usize, F> = FastMap::default();
    let mut prfs: FastMap<(Operation, F, F), F> = FastMap::default();
    for node in nodes.iter() {
        use Operation::*;
        let value = match node {
            // Constants evaluate to themselves
            Node::Constant(c) => from_u256::<F>(*c),

            Node::MontConstant(_) => unimplemented!("should not be used"),

            // Algebraic Ops are evaluated directly
            // Since the field is large, by Swartz-Zippel if
            // two values are the same then they are likely algebraically equal.
            Node::Op(Add, a, b) => values[*a] + values[*b],
            Node::Op(Sub, a, b) => values[*a] - values[*b],
            Node::Op(Mul, a, b) => values[*a] * values[*b],
            Node::Op(Neg, a, _) => -values[*a],

            // Input and non-algebraic ops are random functions
            Node::Input(i) => *inputs.entry(*i).or_insert_with(|| F::rand(&mut rng)),
            Node::Op(op, a, b) => *prfs
                .entry((*op, values[*a], values[*b]))
                .or_insert_with(|| F::rand(&mut rng)),
        };
        values.push(value);
    }
    values
}

/// Value numbering
pub fn value_numbering<F: GraphField>(nodes: &mut [Node<F>], outputs: &mut [usize]) {
    assert_valid(nodes);

    // Evaluate the graph in random field elements.
    let values = random_eval(nodes);

    // For nodes that are the same, pick the first index.
    let mut first: FastMap<F, usize> = FastMap::default();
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

/// Probabilistic constant determination
pub fn constants<F: GraphField>(nodes: &mut [Node<F>]) {
    assert_valid(nodes);

    // Evaluate the graph in random field elements.
    let values_a = random_eval(nodes);
    let values_b = random_eval(nodes);

    // Find all nodes with the same value.
    let mut constants = 0;
    for i in 0..nodes.len() {
        if let Node::Constant(_) = nodes[i] {
            continue;
        }
        if values_a[i] == values_b[i] {
            nodes[i] = Node::Constant(to_u256(values_a[i]));
            constants += 1;
        }
    }
    eprintln!("Found {constants} constants");
}

/// Convert to Montgomery form
pub fn montgomery_form<F: GraphField>(nodes: &mut [Node<F>]) {
    for node in nodes.iter_mut() {
        use Node::*;
        match node {
            Constant(c) => *node = MontConstant(from_u256::<F>(*c)),
            MontConstant(..) => (),
            Input(..) => (),
            Op(..) => (),
        }
    }
    eprintln!("Converted to Montgomery form");
}
