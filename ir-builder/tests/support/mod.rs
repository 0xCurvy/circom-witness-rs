// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 Curvy Protocol d.o.o.
//! Helpers shared by the integration tests and, through `#[path]`, the example tools.
#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use curvy_signet_builder::Prime;
use ruint::aliases::U256;

/// `tests/fixtures`.
pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// A circom input file as the flat values of each named input. An object (a bus)
/// names its fields `name.field`, and an array of objects names its elements
/// `name[i]`, as circom's witness calculator qualifies them.
pub fn read_inputs(path: &Path) -> eyre::Result<HashMap<String, Vec<U256>>> {
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
    eyre::ensure!(json.is_object(), "an input file holds a JSON object");
    let mut inputs = HashMap::new();
    qualify("", &json, &mut inputs)?;
    Ok(inputs)
}

/// circom's `qualify_input`.
fn qualify(
    prefix: &str,
    value: &serde_json::Value,
    out: &mut HashMap<String, Vec<U256>>,
) -> eyre::Result<()> {
    let join = |key: &str| {
        if prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{prefix}.{key}")
        }
    };
    match value {
        serde_json::Value::Object(fields) => {
            for (key, field) in fields {
                qualify(&join(key), field, out)?;
            }
        }
        serde_json::Value::Array(_) if first_leaf(value).is_some_and(|leaf| leaf.is_object()) => {
            qualify_list(prefix, value, out)?;
        }
        _ => {
            let mut values = Vec::new();
            flatten(value, &mut values)?;
            out.insert(prefix.to_owned(), values);
        }
    }
    Ok(())
}

/// circom's `qualify_input_list`: `prefix[i]` for each element of nested arrays.
fn qualify_list(
    prefix: &str,
    value: &serde_json::Value,
    out: &mut HashMap<String, Vec<U256>>,
) -> eyre::Result<()> {
    match value {
        serde_json::Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                qualify_list(&format!("{prefix}[{index}]"), item, out)?;
            }
            Ok(())
        }
        other => qualify(prefix, other, out),
    }
}

/// The first non-array value inside nested arrays.
fn first_leaf(value: &serde_json::Value) -> Option<&serde_json::Value> {
    match value {
        serde_json::Value::Array(items) => items.iter().find_map(first_leaf),
        other => Some(other),
    }
}

fn flatten(value: &serde_json::Value, out: &mut Vec<U256>) -> eyre::Result<()> {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                flatten(item, out)?;
            }
        }
        serde_json::Value::String(text) => out.push(text.parse()?),
        serde_json::Value::Number(number) => {
            out.push(U256::from(number.as_u64().ok_or_else(|| {
                eyre::eyre!("unsupported input number {number}")
            })?))
        }
        other => eyre::bail!("unsupported input value {other}"),
    }
    Ok(())
}

/// A leading `--prime <name>` option and the arguments after it: the prime is
/// `bn128` without the option.
pub fn prime_option(mut arguments: Vec<String>) -> eyre::Result<(Prime, Vec<String>)> {
    if arguments.first().map(String::as_str) != Some("--prime") {
        return Ok((Prime::Bn128, arguments));
    }
    eyre::ensure!(arguments.len() >= 2, "--prime needs a value");
    let name = arguments.remove(1);
    arguments.remove(0);
    let prime = Prime::from_circom_name(&name)
        .ok_or_else(|| eyre::eyre!("unsupported prime {name}: use bn128 or bls12381"))?;
    Ok((prime, arguments))
}

/// One entry of `tests/fixtures/cases.json`.
pub struct Case {
    pub circuit: String,
    pub input: Option<String>,
    pub reason: Option<String>,
    /// An include tree the circuit needs, such as `circomlib`.
    pub needs: Option<String>,
    /// The prime the circuit compiles for: `bn128` when the case names none.
    pub prime: Prime,
}

/// The cases of one list in `tests/fixtures/cases.json`: `witness`, `fails` or `rejected`.
pub fn cases(list: &str) -> Vec<Case> {
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixtures().join("cases.json")).unwrap()).unwrap();
    let text = |entry: &serde_json::Value, key: &str| entry[key].as_str().map(str::to_owned);
    manifest[list]
        .as_array()
        .unwrap_or_else(|| panic!("cases.json has no list {list}"))
        .iter()
        .map(|entry| Case {
            circuit: text(entry, "circuit").expect("a case names its circuit"),
            input: text(entry, "input"),
            reason: text(entry, "reason"),
            needs: text(entry, "needs"),
            prime: text(entry, "prime").map_or(Prime::Bn128, |name| {
                Prime::from_circom_name(&name).unwrap_or_else(|| panic!("unknown prime {name}"))
            }),
        })
        .collect()
}
