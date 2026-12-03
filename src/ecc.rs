//! In-circuit arithmetic on BLS12-381 G1 (`y² = x³ + 4` over `F_p`).
//!
//! Points are kept in affine coordinates and added with the chord rule. Every
//! formula is enforced as a handful of `≡ 0 (mod p)` identities through
//! [`ForeignFieldChip::assert_zero_mod_p`], which lets subtractions and constants be
//! folded into a single check instead of reducing every intermediate value.

use halo2_base::{
    halo2_proofs::halo2curves::{bls12_381::G1Affine, bn256::Fr},
    AssignedValue, Context,
};
use num_bigint::BigUint;

use crate::{
    encoding::g1_coordinates,
    field::{AssignedForeign, ForeignFieldChip},
};

/// The `b` coefficient of BLS12-381 G1.
pub const BLS12_381_G1_B: u64 = 4;

/// An affine point assigned in the circuit. It never represents the identity.
#[derive(Clone, Debug)]
pub struct AssignedG1 {
    /// x-coordinate.
    pub x: AssignedForeign,
    /// y-coordinate.
    pub y: AssignedForeign,
}

/// Chip for BLS12-381 G1 operations on top of a [`ForeignFieldChip`].
#[derive(Clone, Debug)]
pub struct G1Chip<'a, 'range> {
    field: &'a ForeignFieldChip<'range>,
}

impl<'a, 'range> G1Chip<'a, 'range> {
    /// Creates a G1 chip. `field` must be a chip for the BLS12-381 base field.
    pub fn new(field: &'a ForeignFieldChip<'range>) -> Self {
        Self { field }
    }

    /// The underlying field chip.
    pub fn field(&self) -> &ForeignFieldChip<'range> {
        self.field
    }

    /// Assigns a point as a private witness. Does **not** check that it is on the curve.
    ///
    /// # Panics
    /// If `point` is the identity, which has no affine representation.
    pub fn load_witness(&self, ctx: &mut Context<Fr>, point: &G1Affine) -> AssignedG1 {
        assert!(!bool::from(point.is_identity()), "cannot assign the point at infinity");
        let (x, y) = g1_coordinates(point);
        AssignedG1 { x: self.field.load_witness(ctx, &x), y: self.field.load_witness(ctx, &y) }
    }

    /// Assigns a point as a circuit constant.
    ///
    /// # Panics
    /// If `point` is the identity.
    pub fn load_constant(&self, ctx: &mut Context<Fr>, point: &G1Affine) -> AssignedG1 {
        assert!(!bool::from(point.is_identity()), "cannot assign the point at infinity");
        let (x, y) = g1_coordinates(point);
        AssignedG1 { x: self.field.load_constant(ctx, &x), y: self.field.load_constant(ctx, &y) }
    }

    /// Constrains `y² ≡ x³ + 4 (mod p)`.
    pub fn assert_on_curve(&self, ctx: &mut Context<Fr>, point: &AssignedG1) {
        let f = self.field;
        let x_sq = f.mul(ctx, &point.x, &point.x);
        let y_sq = f.poly_mul(ctx, &f.poly(&point.y), &f.poly(&point.y));
        let x_cube = f.poly_mul(ctx, &f.poly(&x_sq), &f.poly(&point.x));
        let diff = f.poly_sub(ctx, &y_sq, &x_cube);
        let expr = f.poly_add_constant(ctx, &diff, -(BLS12_381_G1_B as i64));
        f.assert_zero_mod_p(ctx, &expr);
    }

    /// Returns `P + Q`, constraining `x_P ≢ x_Q` so that the chord formula is valid.
    ///
    /// Enforced identities, with witnesses `t`, `λ`, `x₃`, `y₃`:
    ///
    /// ```text
    /// t · (x_Q - x_P) - 1        ≡ 0   (x_P ≠ x_Q)
    /// λ · (x_Q - x_P) - (y_Q - y_P) ≡ 0
    /// λ² - x_P - x_Q - x₃         ≡ 0
    /// λ · (x_P - x₃) - y_P - y₃    ≡ 0
    /// ```
    pub fn add_unequal(&self, ctx: &mut Context<Fr>, p: &AssignedG1, q: &AssignedG1) -> AssignedG1 {
        let f = self.field;
        let m = f.modulus();

        // Off-circuit witness computation.
        let (xp, yp, xq, yq) = (p.x.value(), p.y.value(), q.x.value(), q.y.value());
        let dx = (&xq + m - &xp % m) % m;
        let dy = (&yq + m - &yp % m) % m;
        let dx_inv = f.inverse(&dx);
        let lambda = (&dy * &dx_inv) % m;
        let x3 = (&lambda * &lambda + m * 2u32 - &xp % m - &xq % m) % m;
        let y3 = (&lambda * ((&xp + m - &x3) % m) + m - &yp % m) % m;

        let t = f.load_witness(ctx, &dx_inv);
        let lambda = f.load_witness(ctx, &lambda);
        let x3 = f.load_witness(ctx, &x3);
        let y3 = f.load_witness(ctx, &y3);

        let (xp, yp, xq, yq) = (f.poly(&p.x), f.poly(&p.y), f.poly(&q.x), f.poly(&q.y));
        let dx = f.poly_sub(ctx, &xq, &xp);

        // t · (x_Q - x_P) - 1 ≡ 0
        let t_dx = f.poly_mul(ctx, &f.poly(&t), &dx);
        let e = f.poly_add_constant(ctx, &t_dx, -1);
        f.assert_zero_mod_p(ctx, &e);

        // λ · (x_Q - x_P) - (y_Q - y_P) ≡ 0
        let lambda_dx = f.poly_mul(ctx, &f.poly(&lambda), &dx);
        let dy = f.poly_sub(ctx, &yq, &yp);
        let e = f.poly_sub(ctx, &lambda_dx, &dy);
        f.assert_zero_mod_p(ctx, &e);

        // λ² - x_P - x_Q - x₃ ≡ 0
        let lambda_sq = f.poly_mul(ctx, &f.poly(&lambda), &f.poly(&lambda));
        let x_sum = f.poly_add(ctx, &xp, &xq);
        let x_sum = f.poly_add(ctx, &x_sum, &f.poly(&x3));
        let e = f.poly_sub(ctx, &lambda_sq, &x_sum);
        f.assert_zero_mod_p(ctx, &e);

        // λ · (x_P - x₃) - y_P - y₃ ≡ 0
        let dx3 = f.poly_sub(ctx, &xp, &f.poly(&x3));
        let lambda_dx3 = f.poly_mul(ctx, &f.poly(&lambda), &dx3);
        let y_sum = f.poly_add(ctx, &yp, &f.poly(&y3));
        let e = f.poly_sub(ctx, &lambda_dx3, &y_sum);
        f.assert_zero_mod_p(ctx, &e);

        AssignedG1 { x: x3, y: y3 }
    }

    /// `if bit { a } else { b }`. `bit` must already be constrained to be boolean.
    pub fn select(&self, ctx: &mut Context<Fr>, a: &AssignedG1, b: &AssignedG1, bit: AssignedValue<Fr>) -> AssignedG1 {
        AssignedG1 { x: self.field.select(ctx, &a.x, &b.x, bit), y: self.field.select(ctx, &a.y, &b.y, bit) }
    }

    /// Constrains both coordinates to be canonical (`< p`).
    pub fn assert_canonical(&self, ctx: &mut Context<Fr>, point: &AssignedG1) {
        self.field.assert_canonical(ctx, &point.x);
        self.field.assert_canonical(ctx, &point.y);
    }

    /// The witness value of an assigned point as integer coordinates.
    pub fn value(&self, point: &AssignedG1) -> (BigUint, BigUint) {
        let m = self.field.modulus();
        (point.x.value() % m, point.y.value() % m)
    }
}
