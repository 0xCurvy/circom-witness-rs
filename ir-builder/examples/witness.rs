// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 Curvy Protocol d.o.o.
//! Prints the witness a graph computes for a circom input file, as a JSON array of
//! decimal strings: `cargo run --example witness -- [--prime bls12381] graph.bin
//! input.json`. The prime is the one the graph was built for, `bn128` by default.

#[path = "../tests/support/mod.rs"]
mod support;

fn main() -> eyre::Result<()> {
    let mut arguments: Vec<String> = std::env::args().skip(1).collect();
    let mut field = curvy_signet_builder::Field::BN128;
    if arguments.first().map(String::as_str) == Some("--prime") && arguments.len() > 1 {
        field = curvy_signet_builder::Field::from_prime(&arguments[1])
            .ok_or_else(|| eyre::eyre!("unknown prime {}", arguments[1]))?;
        arguments.drain(..2);
    }
    eyre::ensure!(
        arguments.len() == 2,
        "usage: witness [--prime bn128|bls12381] <graph.bin> <input.json>"
    );
    let graph = curvy_signet_builder::init_graph(&std::fs::read(&arguments[0])?)?;
    let inputs = support::read_inputs(arguments[1].as_ref())?;
    let witness = curvy_signet_builder::calculate_witness_in(&field, inputs, &graph)?;
    let decimals: Vec<String> = witness.iter().map(ToString::to_string).collect();
    println!("{}", serde_json::to_string(&decimals)?);
    Ok(())
}
