use std::env;
use std::fs;
use std::path::PathBuf;

const IOC_XOR_KEY: &[u8; 32] = b"CleanShield-IoC-Mask-v0.1.1-Key!";

fn main() {
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set"));
    let ioc_path = manifest_dir.join("../../catalogs/ioc_rules.json");

    println!("cargo:rerun-if-changed=../../catalogs/ioc_rules.json");
    println!("cargo:rerun-if-changed=build.rs");

    let raw = fs::read(&ioc_path)
        .unwrap_or_else(|e| panic!("Failed to read `{}`: {e}", ioc_path.display()));

    let encoded: Vec<u8> = raw
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ IOC_XOR_KEY[i % IOC_XOR_KEY.len()])
        .collect();

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set"));
    let out_file = out_dir.join("ioc_rules.obf.bin");
    fs::write(&out_file, encoded)
        .unwrap_or_else(|e| panic!("Failed to write `{}`: {e}", out_file.display()));
}
