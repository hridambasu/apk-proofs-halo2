//! Poseidon commitment to the validator key set.
//!
//! The commitment is `Poseidon(n, x₀ˡᵒ, x₀ʰⁱ, y₀ˡᵒ, y₀ʰⁱ, …)` over the BN254 scalar
//! field, where each 381-bit coordinate is packed into two native elements of two
//! limbs each (`lo = l₀ + l₁·2^104`, `hi = l₂ + l₃·2^104`). Packing is injective because
//! every limb is range-checked to 104 bits, and halves the number of absorbed elements.

use halo2_base::{
    gates::{circuit::builder::BaseCircuitBuilder, GateChip, GateInstructions},
    halo2_proofs::halo2curves::{bls12_381::G1Affine, bn256::Fr},
    poseidon::hasher::{spec::OptimizedPoseidonSpec, PoseidonHasher},
    utils::biguint_to_fe,
    AssignedValue, Context,
    QuantumCell::{Constant, Existing},
};
use num_bigint::BigUint;
use num_traits::One;

use crate::{
    ecc::AssignedG1,
    encoding::{biguint_to_limbs, g1_coordinates},
    field::{AssignedForeign, LIMB_BITS, NUM_LIMBS},
};

/// Poseidon state width.
pub const POSEIDON_T: usize = 3;
/// Poseidon rate.
pub const POSEIDON_RATE: usize = 2;
/// Full rounds.
pub const POSEIDON_R_F: usize = 8;
/// Partial rounds (standard choice for BN254 with `t = 3`).
pub const POSEIDON_R_P: usize = 57;

fn hasher(ctx: &mut Context<Fr>, gate: &GateChip<Fr>) -> PoseidonHasher<Fr, POSEIDON_T, POSEIDON_RATE> {
    let spec = OptimizedPoseidonSpec::<Fr, POSEIDON_T, POSEIDON_RATE>::new::<POSEIDON_R_F, POSEIDON_R_P, 0>();
    let mut hasher = PoseidonHasher::new(spec);
    hasher.initialize_consts(ctx, gate);
    hasher
}

fn pack_coordinate(ctx: &mut Context<Fr>, gate: &GateChip<Fr>, c: &AssignedForeign) -> [AssignedValue<Fr>; 2] {
    let shift = biguint_to_fe::<Fr>(&(BigUint::one() << LIMB_BITS));
    let limbs = c.limbs();
    debug_assert_eq!(NUM_LIMBS, 4);
    std::array::from_fn(|half| {
        gate.inner_product(
            ctx,
            [Existing(limbs[2 * half]), Existing(limbs[2 * half + 1])],
            [Constant(Fr::one()), Constant(shift)],
        )
    })
}

/// Off-circuit encoding of a key set into the field elements absorbed by Poseidon.
pub fn encode_keyset(keys: &[G1Affine]) -> Vec<Fr> {
    let shift = BigUint::one() << LIMB_BITS;
    let mut out = Vec::with_capacity(1 + 4 * keys.len());
    out.push(Fr::from(keys.len() as u64));
    for key in keys {
        let (x, y) = g1_coordinates(key);
        for coord in [x, y] {
            let limbs = biguint_to_limbs(&coord, LIMB_BITS, NUM_LIMBS);
            out.push(biguint_to_fe(&(&limbs[0] + &limbs[1] * &shift)));
            out.push(biguint_to_fe(&(&limbs[2] + &limbs[3] * &shift)));
        }
    }
    out
}

/// Constrains and returns the commitment to `keys` inside the circuit.
pub fn commit_keyset_in_circuit(ctx: &mut Context<Fr>, gate: &GateChip<Fr>, keys: &[AssignedG1]) -> AssignedValue<Fr> {
    let mut inputs = Vec::with_capacity(1 + 4 * keys.len());
    inputs.push(ctx.load_constant(Fr::from(keys.len() as u64)));
    for key in keys {
        inputs.extend(pack_coordinate(ctx, gate, &key.x));
        inputs.extend(pack_coordinate(ctx, gate, &key.y));
    }
    hasher(ctx, gate).hash_fix_len_array(ctx, gate, &inputs)
}

/// Computes the key-set commitment off-circuit.
///
/// This evaluates exactly the same Poseidon gadget as the circuit, in a
/// witness-generation-only context, so the two can never drift apart.
///
/// # Panics
/// If any key is the point at infinity.
pub fn keyset_commitment(keys: &[G1Affine]) -> Fr {
    assert!(keys.iter().all(|k| !bool::from(k.is_identity())), "key set contains the point at infinity");
    let mut builder = BaseCircuitBuilder::<Fr>::new(true);
    let gate = GateChip::default();
    let ctx = builder.main(0);
    let inputs = ctx.assign_witnesses(encode_keyset(keys));
    *hasher(ctx, &gate).hash_fix_len_array(ctx, &gate, &inputs).value()
}
