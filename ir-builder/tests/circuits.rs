// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 Curvy Protocol d.o.o.
//! Builds the fixtures listed in `tests/fixtures/cases.json` and checks each graph's
//! witness against the witness circom 2.2.3 computed for the same input, saved in
//! `tests/fixtures/expected` by `scripts/check-against-circom.sh --update-expected`.
//!
//! A case compiles for the prime it names (`bn128` when it names none), and its graph
//! is evaluated over that prime's field. Cases that need circomlib run when
//! `CIRCOMLIB_INCLUDE` names a directory holding `circomlib/`, such as a
//! `node_modules`.

mod support;

use std::path::PathBuf;

use curvy_signet_builder::{calculate_witness_over, init_field_graph, Prime};
use curvy_signet_ir_builder::{build_graph, BuildOptions};
use ruint::aliases::U256;

fn options(case: &support::Case) -> Option<BuildOptions> {
    let options = BuildOptions::new().prime(case.prime);
    match case.needs.as_deref() {
        None => Some(options),
        Some("circomlib") => std::env::var_os("CIRCOMLIB_INCLUDE")
            .map(|include| options.include_path(PathBuf::from(include))),
        Some(other) => panic!("unknown requirement {other}"),
    }
}

/// The encoded graph of `circuit`.
fn graph(circuit: &str, options: &BuildOptions) -> Vec<u8> {
    build_graph(&support::fixtures().join("circuits").join(circuit), options)
        .unwrap_or_else(|error| panic!("{circuit} does not build: {error:?}"))
        .to_bytes()
        .unwrap()
}

fn witness(
    prime: Prime,
    graph: &[u8],
    inputs: std::collections::HashMap<String, Vec<U256>>,
) -> eyre::Result<Vec<U256>> {
    calculate_witness_over(prime, graph, inputs)
}

#[test]
fn witnesses_match_circom() {
    let mut checked = 0;
    for case in support::cases("witness") {
        let Some(options) = options(&case) else {
            continue;
        };
        let input = case.input.clone().expect("a witness case names its input");
        let inputs =
            support::read_inputs(&support::fixtures().join("inputs").join(&input)).unwrap();
        let witness: Vec<String> = witness(case.prime, &graph(&case.circuit, &options), inputs)
            .unwrap_or_else(|error| panic!("{} on {input}: {error:?}", case.circuit))
            .iter()
            .map(ToString::to_string)
            .collect();
        let expected: Vec<String> = serde_json::from_slice(
            &std::fs::read(support::fixtures().join("expected").join(&input))
                .unwrap_or_else(|error| panic!("no expected witness for {input}: {error}")),
        )
        .unwrap();
        assert_eq!(witness, expected, "{} on {input}", case.circuit);
        checked += 1;
    }
    assert!(checked > 0, "no witness case ran");
}

#[test]
fn failures_happen_at_witness_time_where_circom_reads_outside_memory() {
    for case in support::cases("fails") {
        let input = case.input.clone().expect("a failing case names its input");
        let inputs =
            support::read_inputs(&support::fixtures().join("inputs").join(&input)).unwrap();
        let graph = graph(&case.circuit, &options(&case).unwrap());
        assert!(
            witness(case.prime, &graph, inputs).is_err(),
            "{} on {input} computed a witness",
            case.circuit
        );
    }
}

#[test]
fn unsupported_circuits_are_rejected() {
    for case in support::cases("rejected") {
        let reason = case.reason.expect("a rejected case names its reason");
        let error = build_graph(
            &support::fixtures().join("rejected").join(&case.circuit),
            &BuildOptions::new(),
        )
        .err()
        .unwrap_or_else(|| panic!("{} built", case.circuit));
        let chain = format!("{error:?}");
        assert!(chain.contains(&reason), "{}: {chain}", case.circuit);
    }
}

/// `field.circom` holds a constant between BN254's modulus and BLS12-381's: it stays
/// as written over BLS12-381, so that graph decodes over BLS12-381 only, and it is
/// reduced over BN254.
#[test]
fn constants_belong_to_the_prime_compiled_for() {
    use curvy_signet_builder::fields::{Bls12381, Bn128};
    let bls = graph("field.circom", &BuildOptions::new().prime(Prime::Bls12381));
    let bn = graph("field.circom", &BuildOptions::new());
    assert_ne!(bls, bn);
    assert!(init_field_graph::<Bls12381>(&bls).is_ok());
    assert!(init_field_graph::<Bn128>(&bls).is_err());
    assert!(init_field_graph::<Bn128>(&bn).is_ok());
}

#[test]
fn builds_are_reproducible() {
    let build = || {
        build_graph(
            &support::fixtures().join("circuits/edge.circom"),
            &BuildOptions::new(),
        )
        .unwrap()
        .to_bytes()
        .unwrap()
    };
    assert_eq!(build(), build());
}
