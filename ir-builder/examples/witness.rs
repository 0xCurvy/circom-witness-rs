// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 Curvy Protocol d.o.o.
//! Prints the witness a graph computes for a circom input file, as a JSON array of
//! decimal strings: `cargo run --example witness -- [--prime <name>] graph.bin
//! input.json`. The graph is evaluated over the field of `--prime` (`bn128` by
//! default, or `bls12381`), the prime it was built for.

#[path = "../tests/support/mod.rs"]
mod support;

fn main() -> eyre::Result<()> {
    let (prime, arguments) = support::prime_option(std::env::args().skip(1).collect())?;
    eyre::ensure!(
        arguments.len() == 2,
        "usage: witness [--prime <name>] <graph.bin> <input.json>"
    );
    let inputs = support::read_inputs(arguments[1].as_ref())?;
    let witness = curvy_signet_builder::calculate_witness_over(
        prime,
        &std::fs::read(&arguments[0])?,
        inputs,
    )?;
    let decimals: Vec<String> = witness.iter().map(ToString::to_string).collect();
    println!("{}", serde_json::to_string(&decimals)?);
    Ok(())
}
