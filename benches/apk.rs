//! Benchmarks for witness generation and proving.
//!
//! ```text
//! cargo bench --bench apk
//! ```

use apk_halo2::{keyset_commitment, unsafe_setup, ApkCircuit, ApkCircuitConfig, ApkProver, ApkWitness};
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use halo2_base::gates::circuit::CircuitBuilderStage;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

fn witness_generation(c: &mut Criterion) {
    let mut group = c.benchmark_group("witness_generation");
    for n in [4usize, 16, 64] {
        let witness = ApkWitness::sample(n);
        let config = ApkCircuitConfig::new(n, 19);
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| ApkCircuit::build(CircuitBuilderStage::Mock, &config, &witness, None).unwrap())
        });
    }
    group.finish();
}

fn commitment(c: &mut Criterion) {
    let witness = ApkWitness::sample(64);
    c.bench_function("keyset_commitment/64", |b| b.iter(|| keyset_commitment(witness.keys())));
}

fn proving(c: &mut Criterion) {
    let mut group = c.benchmark_group("prove");
    group.sample_size(10);
    for (n, k) in [(4usize, 16u32), (16, 17)] {
        let config = ApkCircuitConfig::new(n, k);
        let params = unsafe_setup(k, ChaCha20Rng::seed_from_u64(0));
        let prover = ApkProver::setup(&params, config).unwrap();
        let witness = ApkWitness::sample(n);
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| prover.prove(&params, &witness, ChaCha20Rng::seed_from_u64(1)).unwrap())
        });
    }
    group.finish();
}

criterion_group!(benches, witness_generation, commitment, proving);
criterion_main!(benches);
