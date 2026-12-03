//! Generates a random validator set, proves its aggregate public key and verifies
//! the proof.
//!
//! ```text
//! cargo run --release --example prove -- --keys 16 --k 17 --participation 0.67
//! ```

use std::{process, time::Instant};

use apk_halo2::{curves::BlsG1, unsafe_setup, ApkCircuit, ApkCircuitConfig, ApkProver, ApkWitness};
use halo2_base::{
    gates::circuit::CircuitBuilderStage,
    halo2_proofs::halo2curves::group::{Curve, Group, GroupEncoding},
};
use rand::{rngs::OsRng, Rng};

struct Args {
    keys: usize,
    k: u32,
    participation: f64,
    validate_keys: bool,
}

fn parse_args() -> Args {
    let mut args = Args { keys: 16, k: 17, participation: 0.67, validate_keys: true };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().unwrap_or_else(|| usage(&format!("missing value for {flag}")));
        match flag.as_str() {
            "--keys" => args.keys = value().parse().unwrap_or_else(|_| usage("--keys expects an integer")),
            "--k" => args.k = value().parse().unwrap_or_else(|_| usage("--k expects an integer")),
            "--participation" => {
                args.participation = value().parse().unwrap_or_else(|_| usage("--participation expects a number"))
            }
            "--no-key-validation" => args.validate_keys = false,
            "-h" | "--help" => usage(""),
            other => usage(&format!("unknown argument {other}")),
        }
    }
    if !(0.0..=1.0).contains(&args.participation) {
        usage("--participation must be in [0, 1]");
    }
    args
}

fn usage(error: &str) -> ! {
    if !error.is_empty() {
        eprintln!("error: {error}\n");
    }
    eprintln!("usage: prove [--keys N] [--k K] [--participation P] [--no-key-validation]");
    process::exit(if error.is_empty() { 0 } else { 2 })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() -> Result<(), apk_halo2::ApkError> {
    let args = parse_args();
    let mut rng = OsRng;

    let keys: Vec<_> = (0..args.keys).map(|_| BlsG1::random(&mut rng).to_affine()).collect();
    let mut bitmask: Vec<bool> = (0..args.keys).map(|_| rng.gen_bool(args.participation)).collect();
    if !bitmask.contains(&true) {
        bitmask[0] = true;
    }
    let witness = ApkWitness::new(keys, bitmask)?;
    let config = ApkCircuitConfig::new(args.keys, args.k).with_key_validation(args.validate_keys);

    let shape = ApkCircuit::build(CircuitBuilderStage::Mock, &config, &witness, None)?;
    let stats = shape.builder.statistics();
    let params = &shape.builder.config_params;
    println!("circuit");
    println!("  keys                 {}", args.keys);
    println!("  rows                 2^{}", args.k);
    println!("  advice cells         {}", stats.gate.total_advice_per_phase[0]);
    println!("  lookup cells         {}", stats.total_lookup_advice_per_phase[0]);
    println!("  advice columns       {}", params.num_advice_per_phase[0]);
    println!("  lookup columns       {}", params.num_lookup_advice_per_phase[0]);
    println!("  public inputs        {}", config.num_instances());

    let start = Instant::now();
    let srs = unsafe_setup(args.k, &mut rng);
    let setup_time = start.elapsed();

    let start = Instant::now();
    let prover = ApkProver::setup(&srs, config)?;
    let keygen_time = start.elapsed();

    let start = Instant::now();
    let proof = prover.prove(&srs, &witness, &mut rng)?;
    let prove_time = start.elapsed();

    let start = Instant::now();
    prover.verifier().verify(&srs, &proof.public_inputs, &proof.proof)?;
    let verify_time = start.elapsed();

    let public = &proof.public_inputs;
    println!("statement");
    println!("  signers              {} / {}", public.signer_count, args.keys);
    println!("  keyset commitment    {:?}", public.keyset_commitment);
    println!("  apk (compressed)     {}", hex(public.apk.to_bytes().as_ref()));
    println!("timings");
    println!("  srs (insecure)       {setup_time:.2?}");
    println!("  keygen               {keygen_time:.2?}");
    println!("  prove                {prove_time:.2?}");
    println!("  verify               {verify_time:.2?}");
    println!("  proof size           {} bytes", proof.proof.len());
    println!("proof verified");
    Ok(())
}
