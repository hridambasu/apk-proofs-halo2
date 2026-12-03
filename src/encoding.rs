//! Conversions between BLS12-381 objects, big integers and native limbs.
//!
//! A BLS12-381 base-field element (381 bits) does not fit in a BN254 scalar
//! (~254 bits), so in-circuit it is stored as [`NUM_LIMBS`] little-endian limbs
//! of [`LIMB_BITS`] bits each. These helpers produce that representation off-circuit
//! so that callers (and verifiers) can build public inputs without touching the
//! circuit code.

use halo2_base::{
    halo2_proofs::halo2curves::{
        bls12_381::{Fq as BlsFq, G1Affine},
        bn256::Fr,
    },
    utils::biguint_to_fe,
};
use num_bigint::BigUint;
use num_traits::{One, Zero};

use crate::field::{LIMB_BITS, NUM_LIMBS};

/// The BLS12-381 base-field modulus `p` as a big integer.
pub fn bls12_381_modulus() -> BigUint {
    // 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
    let minus_one = -BlsFq::one();
    bls_fq_to_biguint(&minus_one) + 1u32
}

/// Integer value of a BLS12-381 base-field element (canonical, in `[0, p)`).
pub fn bls_fq_to_biguint(x: &BlsFq) -> BigUint {
    BigUint::from_bytes_le(&x.to_bytes())
}

/// Reduces `x` modulo `p` and returns the corresponding BLS12-381 base-field element.
pub fn biguint_to_bls_fq(x: &BigUint) -> BlsFq {
    let reduced = x % bls12_381_modulus();
    let mut bytes = [0u8; 48];
    let le = reduced.to_bytes_le();
    bytes[..le.len()].copy_from_slice(&le);
    BlsFq::from_bytes(&bytes).expect("value was reduced modulo p")
}

/// Splits `x` into `num_limbs` little-endian limbs of `limb_bits` bits.
///
/// Bits beyond `num_limbs * limb_bits` are discarded.
pub fn biguint_to_limbs(x: &BigUint, limb_bits: usize, num_limbs: usize) -> Vec<BigUint> {
    let mask = (BigUint::one() << limb_bits) - 1u32;
    (0..num_limbs).map(|i| (x >> (i * limb_bits)) & &mask).collect()
}

/// Recombines little-endian limbs of `limb_bits` bits into an integer.
pub fn limbs_to_biguint(limbs: &[BigUint], limb_bits: usize) -> BigUint {
    limbs.iter().rev().fold(BigUint::zero(), |acc, limb| (acc << limb_bits) + limb)
}

/// Native-field limbs of a BLS12-381 base-field element, as used for public inputs.
pub fn bls_fq_to_native_limbs(x: &BlsFq) -> [Fr; NUM_LIMBS] {
    let limbs = biguint_to_limbs(&bls_fq_to_biguint(x), LIMB_BITS, NUM_LIMBS);
    std::array::from_fn(|i| biguint_to_fe(&limbs[i]))
}

/// Inverse of [`bls_fq_to_native_limbs`].
///
/// Returns `None` if a limb is out of range or the recombined value is not a
/// canonical field element.
pub fn native_limbs_to_bls_fq(limbs: &[Fr]) -> Option<BlsFq> {
    if limbs.len() != NUM_LIMBS {
        return None;
    }
    let limb_bound = BigUint::one() << LIMB_BITS;
    let mut big_limbs = Vec::with_capacity(NUM_LIMBS);
    for limb in limbs {
        let value = halo2_base::utils::fe_to_biguint(limb);
        if value >= limb_bound {
            return None;
        }
        big_limbs.push(value);
    }
    let value = limbs_to_biguint(&big_limbs, LIMB_BITS);
    (value < bls12_381_modulus()).then(|| biguint_to_bls_fq(&value))
}

/// Affine coordinates of a non-identity G1 point as integers.
pub fn g1_coordinates(point: &G1Affine) -> (BigUint, BigUint) {
    (bls_fq_to_biguint(&point.x), bls_fq_to_biguint(&point.y))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    #[test]
    fn modulus_matches_reference_constant() {
        let expected = BigUint::parse_bytes(
            b"1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab",
            16,
        )
        .unwrap();
        assert_eq!(bls12_381_modulus(), expected);
        assert_eq!(expected.bits(), 381);
    }

    #[test]
    fn limb_round_trip() {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        for _ in 0..32 {
            let x = BlsFq::random(&mut rng);
            let limbs = bls_fq_to_native_limbs(&x);
            assert_eq!(native_limbs_to_bls_fq(&limbs), Some(x));
            let big = bls_fq_to_biguint(&x);
            assert_eq!(biguint_to_bls_fq(&big), x);
        }
    }

    #[test]
    fn rejects_non_canonical_limbs() {
        let p_limbs = biguint_to_limbs(&bls12_381_modulus(), LIMB_BITS, NUM_LIMBS);
        let limbs: Vec<Fr> = p_limbs.iter().map(biguint_to_fe).collect();
        assert_eq!(native_limbs_to_bls_fq(&limbs), None);

        let mut oversized = [Fr::zero(); NUM_LIMBS];
        oversized[0] = biguint_to_fe(&(BigUint::one() << LIMB_BITS));
        assert_eq!(native_limbs_to_bls_fq(&oversized), None);
    }
}
