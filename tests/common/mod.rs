#![allow(dead_code)]

use apk_halo2::curves::{BlsG1, BlsG1Affine};
use halo2_base::{
    gates::{
        circuit::{builder::BaseCircuitBuilder, CircuitBuilderStage},
        RangeChip,
    },
    halo2_proofs::{
        dev::MockProver,
        halo2curves::bn256::Fr,
        halo2curves::group::{Curve, Group},
    },
    Context,
};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

/// Row count used by the gadget-level tests.
pub const K: u32 = 14;

/// Runs `f` inside a fresh mock circuit and reports whether every constraint holds.
pub fn mock_satisfied(f: impl FnOnce(&mut Context<Fr>, &RangeChip<Fr>)) -> bool {
    let mut builder = BaseCircuitBuilder::<Fr>::from_stage(CircuitBuilderStage::Mock)
        .use_k(K as usize)
        .use_lookup_bits(K as usize - 1);
    let range = builder.range_chip();
    f(builder.main(0), &range);
    builder.calculate_params(Some(20));
    MockProver::run(K, &builder, vec![]).unwrap().verify().is_ok()
}

/// Deterministic RNG for reproducible tests.
pub fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

/// `n` random points of the G1 prime-order subgroup.
pub fn random_points(n: usize, seed: u64) -> Vec<BlsG1Affine> {
    let mut rng = rng(seed);
    (0..n).map(|_| BlsG1::random(&mut rng).to_affine()).collect()
}
