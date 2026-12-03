//! Non-native ("foreign") field arithmetic over the BN254 scalar field.
//!
//! The circuit's native field is the BN254 scalar field `r` (~2^254), while BLS12-381
//! points live over a 381-bit prime field `p`. An element of `F_p` is represented by
//! [`NUM_LIMBS`] limbs of [`LIMB_BITS`] bits, each range-checked with a lookup table.
//!
//! # Proving `E ≡ 0 (mod p)`
//!
//! Every operation reduces to showing that an integer polynomial expression
//! `E(limbs)` is divisible by `p`. Expressions are built as [`LimbPoly`]s: vectors of
//! native cells `e_j` with `E = Σ e_j · 2^(LIMB_BITS·j)`, where every `|e_j|` is bounded
//! by a *static* bound derived from the range checks of the inputs.
//!
//! To show `p | E` the prover supplies a quotient `q` and the chip proves the integer
//! identity `E - q·p = 0` exactly:
//!
//! 1. `q` is shifted by a public offset `O = 2^(LIMB_BITS·NUM_LIMBS - 1)` so that it can be
//!    written with non-negative, range-checked limbs: `q' = q + O`.
//! 2. The columns of `E - q'·p + O·p` are computed with native gates. Their static bounds
//!    stay far below `r / 2` (asserted when the circuit is built), so no column wraps.
//! 3. A signed carry chain `col_j + c_{j-1} = c_j · 2^LIMB_BITS`, with every carry
//!    range-checked and the final column forced to cancel exactly, proves that the
//!    columns sum to zero *over the integers*.
//!
//! Because the identity holds over `Z`, it holds modulo `p`. No CRT argument with the
//! native modulus is needed, which keeps the soundness reasoning local and simple.

use halo2_base::{
    gates::{GateInstructions, RangeChip, RangeInstructions},
    halo2_proofs::halo2curves::bn256::Fr,
    utils::{bigint_to_fe, biguint_to_fe, fe_to_bigint, fe_to_biguint},
    AssignedValue, Context,
    QuantumCell::{Constant, Existing},
};
use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer;
use num_traits::{One, Zero};

use crate::encoding::{biguint_to_limbs, limbs_to_biguint};

/// Bits per limb of a foreign-field element.
pub const LIMB_BITS: usize = 104;
/// Number of limbs per foreign-field element (`4 · 104 = 416 ≥ 381` bits).
pub const NUM_LIMBS: usize = 4;

/// Largest column magnitude (in bits) the chip will ever carry. The BN254 scalar
/// field has ~253.6 bits; keeping every intermediate below `2^240` leaves a wide
/// margin so that native equalities imply integer equalities.
const MAX_COLUMN_BITS: u64 = 240;

/// A foreign-field element assigned in the circuit.
///
/// Invariant: every limb is either a constant or has been range-checked to
/// [`LIMB_BITS`] bits. The represented integer may exceed `p` (it is only
/// guaranteed to be `< 2^(LIMB_BITS·NUM_LIMBS)`) unless it went through
/// [`ForeignFieldChip::assert_canonical`].
#[derive(Clone, Debug)]
pub struct AssignedForeign {
    limbs: [AssignedValue<Fr>; NUM_LIMBS],
}

impl AssignedForeign {
    /// The assigned limbs, least significant first.
    pub fn limbs(&self) -> &[AssignedValue<Fr>; NUM_LIMBS] {
        &self.limbs
    }

    /// The integer represented by the limbs (witness value).
    pub fn value(&self) -> BigUint {
        let limbs: Vec<BigUint> = self.limbs.iter().map(|l| fe_to_biguint(l.value())).collect();
        limbs_to_biguint(&limbs, LIMB_BITS)
    }
}

/// An unreduced integer expression `Σ cols[j] · 2^(LIMB_BITS·j)` over assigned cells.
///
/// `bounds[j]` is a bound on `|cols[j]|` that holds for *every* satisfying assignment,
/// not just the honest one. It is what makes the carry check sound.
#[derive(Clone, Debug)]
pub struct LimbPoly {
    cols: Vec<AssignedValue<Fr>>,
    bounds: Vec<BigUint>,
}

impl LimbPoly {
    /// Number of columns.
    pub fn len(&self) -> usize {
        self.cols.len()
    }

    /// Whether the expression has no columns.
    pub fn is_empty(&self) -> bool {
        self.cols.is_empty()
    }

    /// The (signed) integer value of the expression for the current witness.
    pub fn value(&self) -> BigInt {
        self.cols.iter().rev().fold(BigInt::zero(), |acc, col| (acc << LIMB_BITS) + fe_to_bigint(col.value()))
    }

    fn max_bound_bits(&self) -> u64 {
        self.bounds.iter().map(|b| b.bits()).max().unwrap_or(0)
    }
}

/// Chip for arithmetic modulo a prime `p` of at most `LIMB_BITS·NUM_LIMBS - 2` bits.
#[derive(Clone, Debug)]
pub struct ForeignFieldChip<'range> {
    range: &'range RangeChip<Fr>,
    modulus: BigUint,
    modulus_limbs: Vec<BigUint>,
    /// `O = 2^(LIMB_BITS·NUM_LIMBS - 1)`, the offset that makes quotients non-negative.
    quotient_offset: BigUint,
    /// Limbs of `O · p` (as many as needed, all `< 2^LIMB_BITS`).
    offset_modulus_limbs: Vec<BigUint>,
}

impl<'range> ForeignFieldChip<'range> {
    /// Creates a chip for arithmetic modulo `modulus`.
    ///
    /// # Panics
    /// If `modulus` is even, smaller than 3, or too large for the limb configuration.
    pub fn new(range: &'range RangeChip<Fr>, modulus: BigUint) -> Self {
        assert!(modulus.is_odd() && modulus > BigUint::from(2u32), "modulus must be an odd prime");
        assert!(modulus.bits() as usize <= LIMB_BITS * NUM_LIMBS - 2, "modulus does not fit the limb configuration");
        assert!(range.lookup_bits() > 0, "the range chip must be configured with a lookup table");
        let modulus_limbs = biguint_to_limbs(&modulus, LIMB_BITS, NUM_LIMBS);
        let quotient_offset = BigUint::one() << (LIMB_BITS * NUM_LIMBS - 1);
        let offset_modulus = &quotient_offset * &modulus;
        let offset_limbs_len = (offset_modulus.bits() as usize).div_ceil(LIMB_BITS);
        let offset_modulus_limbs = biguint_to_limbs(&offset_modulus, LIMB_BITS, offset_limbs_len);
        Self { range, modulus, modulus_limbs, quotient_offset, offset_modulus_limbs }
    }

    /// The underlying range chip.
    pub fn range(&self) -> &RangeChip<Fr> {
        self.range
    }

    /// The gate chip.
    pub fn gate(&self) -> &impl GateInstructions<Fr> {
        self.range.gate()
    }

    /// The modulus `p`.
    pub fn modulus(&self) -> &BigUint {
        &self.modulus
    }

    // ---------------------------------------------------------------------
    // Loading
    // ---------------------------------------------------------------------

    /// Assigns `value mod p` as a private witness with range-checked limbs.
    pub fn load_witness(&self, ctx: &mut Context<Fr>, value: &BigUint) -> AssignedForeign {
        self.load_unreduced(ctx, &(value % &self.modulus))
    }

    /// Assigns `value mod p` as a circuit constant.
    pub fn load_constant(&self, ctx: &mut Context<Fr>, value: &BigUint) -> AssignedForeign {
        let limbs = biguint_to_limbs(&(value % &self.modulus), LIMB_BITS, NUM_LIMBS);
        AssignedForeign { limbs: std::array::from_fn(|i| ctx.load_constant(biguint_to_fe(&limbs[i]))) }
    }

    /// Assigns an integer `< 2^(LIMB_BITS·NUM_LIMBS)` without reducing it modulo `p`
    /// (higher bits are dropped). Limbs are range-checked as usual.
    pub fn load_unreduced(&self, ctx: &mut Context<Fr>, value: &BigUint) -> AssignedForeign {
        let limbs = biguint_to_limbs(value, LIMB_BITS, NUM_LIMBS);
        let limbs: [AssignedValue<Fr>; NUM_LIMBS] = std::array::from_fn(|i| {
            let cell = ctx.load_witness(biguint_to_fe(&limbs[i]));
            self.range.range_check(ctx, cell, LIMB_BITS);
            cell
        });
        AssignedForeign { limbs }
    }

    // ---------------------------------------------------------------------
    // Unreduced polynomial expressions
    // ---------------------------------------------------------------------

    /// Views an element as a polynomial expression.
    pub fn poly(&self, a: &AssignedForeign) -> LimbPoly {
        LimbPoly { cols: a.limbs.to_vec(), bounds: vec![(BigUint::one() << LIMB_BITS) - 1u32; NUM_LIMBS] }
    }

    /// `a + b`, column by column.
    pub fn poly_add(&self, ctx: &mut Context<Fr>, a: &LimbPoly, b: &LimbPoly) -> LimbPoly {
        self.poly_combine(ctx, a, b, false)
    }

    /// `a - b`, column by column.
    pub fn poly_sub(&self, ctx: &mut Context<Fr>, a: &LimbPoly, b: &LimbPoly) -> LimbPoly {
        self.poly_combine(ctx, a, b, true)
    }

    fn poly_combine(&self, ctx: &mut Context<Fr>, a: &LimbPoly, b: &LimbPoly, subtract: bool) -> LimbPoly {
        let gate = self.gate();
        let len = a.len().max(b.len());
        let mut cols = Vec::with_capacity(len);
        let mut bounds = Vec::with_capacity(len);
        for j in 0..len {
            let col = match (a.cols.get(j), b.cols.get(j)) {
                (Some(x), Some(y)) if subtract => gate.sub(ctx, *x, *y),
                (Some(x), Some(y)) => gate.add(ctx, *x, *y),
                (Some(x), None) => *x,
                (None, Some(y)) if subtract => gate.neg(ctx, *y),
                (None, Some(y)) => *y,
                (None, None) => unreachable!(),
            };
            let bound = a.bounds.get(j).cloned().unwrap_or_default() + b.bounds.get(j).cloned().unwrap_or_default();
            cols.push(col);
            bounds.push(bound);
        }
        LimbPoly { cols, bounds }
    }

    /// Schoolbook product `a · b` (no reduction).
    pub fn poly_mul(&self, ctx: &mut Context<Fr>, a: &LimbPoly, b: &LimbPoly) -> LimbPoly {
        assert!(!a.is_empty() && !b.is_empty());
        let gate = self.gate();
        let len = a.len() + b.len() - 1;
        let mut cols = Vec::with_capacity(len);
        let mut bounds = Vec::with_capacity(len);
        for j in 0..len {
            let lo = j.saturating_sub(b.len() - 1);
            let hi = j.min(a.len() - 1);
            let lhs = (lo..=hi).map(|i| Existing(a.cols[i]));
            let rhs = (lo..=hi).map(|i| Existing(b.cols[j - i]));
            cols.push(gate.inner_product(ctx, lhs, rhs));
            bounds.push((lo..=hi).map(|i| &a.bounds[i] * &b.bounds[j - i]).sum());
        }
        LimbPoly { cols, bounds }
    }

    /// `a + c` for a small signed constant `c`.
    pub fn poly_add_constant(&self, ctx: &mut Context<Fr>, a: &LimbPoly, c: i64) -> LimbPoly {
        let mut out = a.clone();
        let constant = bigint_to_fe::<Fr>(&BigInt::from(c));
        out.cols[0] = self.gate().add(ctx, a.cols[0], Constant(constant));
        out.bounds[0] += c.unsigned_abs();
        out
    }

    /// Constrains `expr ≡ 0 (mod p)`.
    ///
    /// The honest prover must supply an expression that really is divisible by `p`;
    /// otherwise the circuit is unsatisfiable (witness generation never panics).
    pub fn assert_zero_mod_p(&self, ctx: &mut Context<Fr>, expr: &LimbPoly) {
        let gate = self.gate();
        let modulus = BigInt::from_biguint(Sign::Plus, self.modulus.clone());

        // Witness the shifted quotient q' = E/p + O.
        let quotient = expr.value().div_floor(&modulus);
        let shifted = quotient + BigInt::from_biguint(Sign::Plus, self.quotient_offset.clone());
        let shifted = shifted.to_biguint().unwrap_or_default();
        let q = self.load_unreduced(ctx, &shifted);

        // Columns of E - q'·p + O·p.
        let len = expr.len().max(2 * NUM_LIMBS - 1).max(self.offset_modulus_limbs.len());
        let limb_max = (BigUint::one() << LIMB_BITS) - 1u32;
        let mut cols = Vec::with_capacity(len);
        let mut bounds = Vec::with_capacity(len);
        for j in 0..len {
            let mut lhs = Vec::new();
            let mut rhs = Vec::new();
            let mut bound = BigUint::zero();
            if let Some(col) = expr.cols.get(j) {
                lhs.push(Existing(*col));
                rhs.push(Constant(Fr::one()));
                bound += &expr.bounds[j];
            }
            for i in j.saturating_sub(NUM_LIMBS - 1)..=j.min(NUM_LIMBS - 1) {
                let p_limb = &self.modulus_limbs[j - i];
                lhs.push(Existing(q.limbs[i]));
                rhs.push(Constant(-biguint_to_fe::<Fr>(p_limb)));
                bound += &limb_max * p_limb;
            }
            let mut col = gate.inner_product(ctx, lhs, rhs);
            if let Some(c) = self.offset_modulus_limbs.get(j) {
                col = gate.add(ctx, col, Constant(biguint_to_fe(c)));
                bound += c;
            }
            cols.push(col);
            bounds.push(bound);
        }
        self.assert_integer_zero(ctx, &LimbPoly { cols, bounds });
    }

    /// Constrains `Σ cols[j] · 2^(LIMB_BITS·j) = 0` over the integers using a signed
    /// carry chain.
    fn assert_integer_zero(&self, ctx: &mut Context<Fr>, expr: &LimbPoly) {
        let gate = self.gate();
        assert!(
            expr.max_bound_bits() <= MAX_COLUMN_BITS,
            "column bound of {} bits exceeds the safe limit of {MAX_COLUMN_BITS} bits",
            expr.max_bound_bits()
        );
        if expr.len() == 1 {
            gate.assert_is_const(ctx, &expr.cols[0], &Fr::zero());
            return;
        }

        // Static bound on every carry: |c_j| <= (bound_j + |c_{j-1}|) / 2^LIMB_BITS.
        let mut carry_bound = BigUint::zero();
        let mut max_carry = BigUint::zero();
        for bound in &expr.bounds[..expr.len() - 1] {
            carry_bound = (bound + &carry_bound) >> LIMB_BITS;
            max_carry = max_carry.max(carry_bound.clone());
        }
        // Carries are range-checked as c + 2^carry_bits ∈ [0, 2^(carry_bits+1)).
        let carry_bits = (max_carry.bits() as usize).max(1);
        let carry_shift = biguint_to_fe::<Fr>(&(BigUint::one() << carry_bits));
        let limb_base = biguint_to_fe::<Fr>(&(BigUint::one() << LIMB_BITS));

        let mut carry_value = BigInt::zero();
        let mut prev_carry: Option<AssignedValue<Fr>> = None;
        for (j, col) in expr.cols.iter().enumerate() {
            let lhs = match prev_carry {
                Some(c) => gate.add(ctx, *col, c),
                None => *col,
            };
            if j == expr.len() - 1 {
                // The top column must cancel exactly.
                gate.assert_is_const(ctx, &lhs, &Fr::zero());
                break;
            }
            carry_value = (fe_to_bigint(col.value()) + &carry_value) >> LIMB_BITS;
            let carry = ctx.load_witness(bigint_to_fe(&carry_value));
            let shifted = gate.add(ctx, carry, Constant(carry_shift));
            self.range.range_check(ctx, shifted, carry_bits + 1);
            let rhs = gate.mul(ctx, carry, Constant(limb_base));
            ctx.constrain_equal(&lhs, &rhs);
            prev_carry = Some(carry);
        }
    }

    // ---------------------------------------------------------------------
    // Field operations
    // ---------------------------------------------------------------------

    /// `a · b mod p`.
    pub fn mul(&self, ctx: &mut Context<Fr>, a: &AssignedForeign, b: &AssignedForeign) -> AssignedForeign {
        let out = self.load_witness(ctx, &(a.value() * b.value()));
        let product = self.poly_mul(ctx, &self.poly(a), &self.poly(b));
        let expr = self.poly_sub(ctx, &product, &self.poly(&out));
        self.assert_zero_mod_p(ctx, &expr);
        out
    }

    /// `a + b mod p`.
    pub fn add(&self, ctx: &mut Context<Fr>, a: &AssignedForeign, b: &AssignedForeign) -> AssignedForeign {
        let out = self.load_witness(ctx, &(a.value() + b.value()));
        let sum = self.poly_add(ctx, &self.poly(a), &self.poly(b));
        let expr = self.poly_sub(ctx, &sum, &self.poly(&out));
        self.assert_zero_mod_p(ctx, &expr);
        out
    }

    /// `a - b mod p`.
    pub fn sub(&self, ctx: &mut Context<Fr>, a: &AssignedForeign, b: &AssignedForeign) -> AssignedForeign {
        let value = (a.value() + &self.modulus * 2u32 - b.value() % &self.modulus) % &self.modulus;
        let out = self.load_witness(ctx, &value);
        let diff = self.poly_sub(ctx, &self.poly(a), &self.poly(b));
        let expr = self.poly_sub(ctx, &diff, &self.poly(&out));
        self.assert_zero_mod_p(ctx, &expr);
        out
    }

    /// `a / b mod p`. Also proves that `b ≢ 0 (mod p)`.
    pub fn div(&self, ctx: &mut Context<Fr>, a: &AssignedForeign, b: &AssignedForeign) -> AssignedForeign {
        let b_inv = self.assert_nonzero(ctx, b);
        self.mul(ctx, a, &b_inv)
    }

    /// Proves `a ≢ 0 (mod p)` and returns `a^{-1} mod p`.
    pub fn assert_nonzero(&self, ctx: &mut Context<Fr>, a: &AssignedForeign) -> AssignedForeign {
        let inv = self.load_witness(ctx, &self.inverse(&a.value()));
        let product = self.poly_mul(ctx, &self.poly(&inv), &self.poly(a));
        let expr = self.poly_add_constant(ctx, &product, -1);
        self.assert_zero_mod_p(ctx, &expr);
        inv
    }

    /// Constrains `a ≡ b (mod p)` (works for non-canonical representations too).
    pub fn assert_equal(&self, ctx: &mut Context<Fr>, a: &AssignedForeign, b: &AssignedForeign) {
        let diff = self.poly_sub(ctx, &self.poly(a), &self.poly(b));
        self.assert_zero_mod_p(ctx, &diff);
    }

    /// Constrains the limbs of `a` to encode an integer in `[0, p)`.
    ///
    /// Witnesses `d = p - 1 - a` with range-checked limbs and proves `a + d = p - 1`
    /// over the integers, which forces `a ≤ p - 1`.
    pub fn assert_canonical(&self, ctx: &mut Context<Fr>, a: &AssignedForeign) {
        let p_minus_one = &self.modulus - 1u32;
        let d_value = if a.value() <= p_minus_one { &p_minus_one - a.value() } else { BigUint::zero() };
        let d = self.load_unreduced(ctx, &d_value);
        let sum = self.poly_add(ctx, &self.poly(a), &self.poly(&d));
        let gate = self.gate();
        let limbs = biguint_to_limbs(&p_minus_one, LIMB_BITS, NUM_LIMBS);
        let cols =
            sum.cols.iter().zip(&limbs).map(|(col, limb)| gate.sub(ctx, *col, Constant(biguint_to_fe(limb)))).collect();
        let bounds = sum.bounds.iter().zip(&limbs).map(|(b, limb)| b + limb).collect();
        self.assert_integer_zero(ctx, &LimbPoly { cols, bounds });
    }

    /// `if bit { a } else { b }`. `bit` must already be constrained to be boolean.
    pub fn select(
        &self,
        ctx: &mut Context<Fr>,
        a: &AssignedForeign,
        b: &AssignedForeign,
        bit: AssignedValue<Fr>,
    ) -> AssignedForeign {
        let gate = self.gate();
        AssignedForeign { limbs: std::array::from_fn(|i| gate.select(ctx, a.limbs[i], b.limbs[i], bit)) }
    }

    /// `x^{-1} mod p`, or `0` if `x ≡ 0`. Off-circuit helper.
    pub fn inverse(&self, x: &BigUint) -> BigUint {
        let x = x % &self.modulus;
        if x.is_zero() {
            return BigUint::zero();
        }
        x.modpow(&(&self.modulus - 2u32), &self.modulus)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_traits::Signed;

    #[test]
    fn signed_values_round_trip_through_native_field() {
        // Carries and columns are signed; make sure the helper interpretation is symmetric.
        for v in [-5i64, -1, 0, 1, 1 << 40] {
            let fe = bigint_to_fe::<Fr>(&BigInt::from(v));
            assert_eq!(fe_to_bigint(&fe), BigInt::from(v));
        }
        assert!(fe_to_bigint(&-Fr::one()).is_negative());
    }
}
