//! Packing of the participation bitmask into public field elements.
//!
//! Bit `i` (key `i` signed) is stored little-endian in word `i / BITMASK_WORD_BITS`
//! at position `i % BITMASK_WORD_BITS`. 248 bits (31 bytes) per word keeps every word
//! comfortably below the BN254 scalar modulus and byte-aligned for on-chain verifiers.

use halo2_base::{
    gates::{GateChip, GateInstructions},
    halo2_proofs::halo2curves::bn256::Fr,
    utils::biguint_to_fe,
    AssignedValue, Context,
    QuantumCell::{Constant, Existing},
};
use num_bigint::BigUint;
use num_traits::{One, Zero};

/// Number of bitmask bits packed into one public field element.
pub const BITMASK_WORD_BITS: usize = 248;

/// Number of public words needed for a bitmask over `num_keys` keys.
pub fn num_bitmask_words(num_keys: usize) -> usize {
    num_keys.div_ceil(BITMASK_WORD_BITS)
}

/// Packs a bitmask into field elements (off-circuit).
pub fn pack_bitmask(bits: &[bool]) -> Vec<Fr> {
    bits.chunks(BITMASK_WORD_BITS)
        .map(|chunk| {
            let word = chunk.iter().rev().fold(BigUint::zero(), |acc, &bit| (acc << 1u32) + u32::from(bit));
            biguint_to_fe(&word)
        })
        .collect()
}

/// Unpacks `num_keys` bits from field elements (off-circuit).
///
/// Returns `None` if the word count is wrong or a word has bits set beyond `num_keys`.
pub fn unpack_bitmask(words: &[Fr], num_keys: usize) -> Option<Vec<bool>> {
    if words.len() != num_bitmask_words(num_keys) {
        return None;
    }
    let mut bits = Vec::with_capacity(num_keys);
    for (w, word) in words.iter().enumerate() {
        let value = halo2_base::utils::fe_to_biguint(word);
        let width = BITMASK_WORD_BITS.min(num_keys - w * BITMASK_WORD_BITS);
        if value.bits() as usize > width {
            return None;
        }
        bits.extend((0..width).map(|i| value.bit(i as u64)));
    }
    Some(bits)
}

/// Assigns the bitmask as boolean witnesses and returns `(bits, packed words, popcount)`.
pub fn assign_bitmask(
    ctx: &mut Context<Fr>,
    gate: &GateChip<Fr>,
    bits: &[bool],
) -> (Vec<AssignedValue<Fr>>, Vec<AssignedValue<Fr>>, AssignedValue<Fr>) {
    let assigned: Vec<_> = bits
        .iter()
        .map(|&bit| {
            let cell = ctx.load_witness(Fr::from(u64::from(bit)));
            gate.assert_bit(ctx, cell);
            cell
        })
        .collect();

    let words = assigned
        .chunks(BITMASK_WORD_BITS)
        .map(|chunk| {
            let powers = (0..chunk.len()).map(|i| Constant(biguint_to_fe(&(BigUint::one() << i))));
            gate.inner_product(ctx, chunk.iter().map(|b| Existing(*b)), powers)
        })
        .collect();

    let count = gate.sum(ctx, assigned.iter().map(|b| Existing(*b)));
    (assigned, words, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_unpack_round_trip() {
        for n in [1, 7, 247, 248, 249, 513] {
            let bits: Vec<bool> = (0..n).map(|i| (i * 7 + 3) % 5 < 2).collect();
            let words = pack_bitmask(&bits);
            assert_eq!(words.len(), num_bitmask_words(n));
            assert_eq!(unpack_bitmask(&words, n), Some(bits));
        }
    }

    #[test]
    fn unpack_rejects_stray_bits() {
        let words = pack_bitmask(&[true, false, true]);
        assert_eq!(unpack_bitmask(&words, 2), None);
        assert_eq!(unpack_bitmask(&words, 300), None);
    }
}
