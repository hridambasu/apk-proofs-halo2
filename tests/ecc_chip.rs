//! MockProver tests for BLS12-381 G1 arithmetic.

mod common;

use apk_halo2::{
    curves::{BlsFq, BlsG1Affine},
    ecc::G1Chip,
    encoding::{biguint_to_bls_fq, bls12_381_modulus, bls_fq_to_biguint},
    field::ForeignFieldChip,
};
use common::{mock_satisfied, random_points};
use halo2_base::halo2_proofs::{arithmetic::Field, halo2curves::group::Curve};

fn to_affine(chip: &G1Chip, point: &apk_halo2::ecc::AssignedG1) -> (BlsFq, BlsFq) {
    let (x, y) = chip.value(point);
    (biguint_to_bls_fq(&x), biguint_to_bls_fq(&y))
}

#[test]
fn add_unequal_matches_reference() {
    let points = random_points(6, 10);
    assert!(mock_satisfied(|ctx, range| {
        let field = ForeignFieldChip::new(range, bls12_381_modulus());
        let chip = G1Chip::new(&field);
        for pair in points.windows(2) {
            let p = chip.load_witness(ctx, &pair[0]);
            let q = chip.load_witness(ctx, &pair[1]);
            let sum = chip.add_unequal(ctx, &p, &q);
            let expected = (pair[0] + pair[1]).to_affine();
            assert_eq!(to_affine(&chip, &sum), (expected.x, expected.y));
        }
    }));
}

#[test]
fn add_unequal_rejects_equal_x() {
    let p = random_points(1, 11)[0];
    // P + P and P + (-P) share the x-coordinate: the chord formula is undefined.
    for q in [p, -p] {
        assert!(!mock_satisfied(|ctx, range| {
            let field = ForeignFieldChip::new(range, bls12_381_modulus());
            let chip = G1Chip::new(&field);
            let a = chip.load_witness(ctx, &p);
            let b = chip.load_witness(ctx, &q);
            chip.add_unequal(ctx, &a, &b);
        }));
    }
}

#[test]
fn tampered_sum_is_rejected() {
    let points = random_points(2, 12);
    // Shift the claimed y-coordinate by one: still in range, but wrong.
    assert!(!mock_satisfied(|ctx, range| {
        let field = ForeignFieldChip::new(range, bls12_381_modulus());
        let chip = G1Chip::new(&field);
        let p = chip.load_witness(ctx, &points[0]);
        let q = chip.load_witness(ctx, &points[1]);
        let sum = chip.add_unequal(ctx, &p, &q);
        let cell = sum.y.limbs()[0];
        // Limb 0 of a random coordinate is far from 2^104, so +1 stays in range.
        cell.debug_prank(ctx, *cell.value() + halo2_base::halo2_proofs::halo2curves::bn256::Fr::ONE);
    }));
}

#[test]
fn on_curve_check() {
    let point = random_points(1, 13)[0];
    assert!(mock_satisfied(|ctx, range| {
        let field = ForeignFieldChip::new(range, bls12_381_modulus());
        let chip = G1Chip::new(&field);
        let p = chip.load_witness(ctx, &point);
        chip.assert_on_curve(ctx, &p);
    }));

    // (x, y + 1) is not on the curve.
    let bad_y = bls_fq_to_biguint(&(point.y + BlsFq::ONE));
    assert!(!mock_satisfied(|ctx, range| {
        let field = ForeignFieldChip::new(range, bls12_381_modulus());
        let chip = G1Chip::new(&field);
        let p = chip.load_witness(ctx, &point);
        let forged = apk_halo2::ecc::AssignedG1 { x: p.x.clone(), y: field.load_witness(ctx, &bad_y) };
        chip.assert_on_curve(ctx, &forged);
    }));
}

#[test]
fn select_picks_the_right_point() {
    let points = random_points(2, 14);
    for bit in [false, true] {
        assert!(mock_satisfied(|ctx, range| {
            let field = ForeignFieldChip::new(range, bls12_381_modulus());
            let chip = G1Chip::new(&field);
            let a = chip.load_witness(ctx, &points[0]);
            let b = chip.load_witness(ctx, &points[1]);
            let sel = ctx.load_witness(halo2_base::halo2_proofs::halo2curves::bn256::Fr::from(bit as u64));
            let out = chip.select(ctx, &a, &b, sel);
            let expected: BlsG1Affine = if bit { points[0] } else { points[1] };
            assert_eq!(to_affine(&chip, &out), (expected.x, expected.y));
        }));
    }
}
