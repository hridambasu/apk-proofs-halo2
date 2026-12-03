//! MockProver tests for BLS12-381 base-field arithmetic over BN254.

mod common;

use apk_halo2::{
    curves::BlsFq,
    encoding::{biguint_to_bls_fq, bls12_381_modulus, bls_fq_to_biguint},
    field::{ForeignFieldChip, LIMB_BITS, NUM_LIMBS},
};
use common::{mock_satisfied, rng};
use halo2_base::halo2_proofs::{arithmetic::Field, halo2curves::bn256::Fr};
use num_bigint::BigUint;
use num_traits::One;

fn interesting_values() -> Vec<BlsFq> {
    let mut rng = rng(1);
    let mut values = vec![BlsFq::ZERO, BlsFq::ONE, -BlsFq::ONE, BlsFq::from(2u64).invert().unwrap()];
    values.extend((0..6).map(|_| BlsFq::random(&mut rng)));
    values
}

#[test]
fn mul_add_sub_div_match_reference() {
    let values = interesting_values();
    assert!(mock_satisfied(|ctx, range| {
        let chip = ForeignFieldChip::new(range, bls12_381_modulus());
        for a in &values {
            for b in &values {
                let x = chip.load_witness(ctx, &bls_fq_to_biguint(a));
                let y = chip.load_witness(ctx, &bls_fq_to_biguint(b));

                let product = chip.mul(ctx, &x, &y);
                assert_eq!(biguint_to_bls_fq(&product.value()), *a * b);
                let sum = chip.add(ctx, &x, &y);
                assert_eq!(biguint_to_bls_fq(&sum.value()), *a + b);
                let diff = chip.sub(ctx, &x, &y);
                assert_eq!(biguint_to_bls_fq(&diff.value()), *a - b);
                if !bool::from(b.is_zero()) {
                    let quotient = chip.div(ctx, &x, &y);
                    assert_eq!(biguint_to_bls_fq(&quotient.value()), *a * b.invert().unwrap());
                }
                // Results are produced in canonical form.
                for out in [&product, &sum, &diff] {
                    assert!(out.value() < bls12_381_modulus());
                }
            }
        }
    }));
}

#[test]
fn tampered_product_is_rejected() {
    let mut rng = rng(2);
    let (a, b) = (BlsFq::random(&mut rng), BlsFq::random(&mut rng));
    for limb in 0..NUM_LIMBS {
        assert!(!mock_satisfied(|ctx, range| {
            let chip = ForeignFieldChip::new(range, bls12_381_modulus());
            let x = chip.load_witness(ctx, &bls_fq_to_biguint(&a));
            let y = chip.load_witness(ctx, &bls_fq_to_biguint(&b));
            let product = chip.mul(ctx, &x, &y);
            let cell = product.limbs()[limb];
            cell.debug_prank(ctx, *cell.value() + Fr::ONE);
        }));
    }
}

#[test]
fn wrong_quotient_is_rejected() {
    // Claiming a·b ≡ c for a wrong c must be unsatisfiable even though the prover
    // is free to choose the quotient: the chip derives q from the (wrong) expression,
    // which is then not divisible by p.
    let mut rng = rng(3);
    let (a, b) = (BlsFq::random(&mut rng), BlsFq::random(&mut rng));
    let wrong = a * b + BlsFq::ONE;
    assert!(!mock_satisfied(|ctx, range| {
        let chip = ForeignFieldChip::new(range, bls12_381_modulus());
        let x = chip.load_witness(ctx, &bls_fq_to_biguint(&a));
        let y = chip.load_witness(ctx, &bls_fq_to_biguint(&b));
        let c = chip.load_witness(ctx, &bls_fq_to_biguint(&wrong));
        let product = chip.poly_mul(ctx, &chip.poly(&x), &chip.poly(&y));
        let expr = chip.poly_sub(ctx, &product, &chip.poly(&c));
        chip.assert_zero_mod_p(ctx, &expr);
    }));
}

#[test]
fn nonzero_check() {
    assert!(mock_satisfied(|ctx, range| {
        let chip = ForeignFieldChip::new(range, bls12_381_modulus());
        let x = chip.load_witness(ctx, &BigUint::from(12345u32));
        let inv = chip.assert_nonzero(ctx, &x);
        assert_eq!(biguint_to_bls_fq(&inv.value()), BlsFq::from(12345u64).invert().unwrap());
    }));
    // Zero has no inverse; witness generation must not panic, the circuit just fails.
    assert!(!mock_satisfied(|ctx, range| {
        let chip = ForeignFieldChip::new(range, bls12_381_modulus());
        let zero = chip.load_witness(ctx, &BigUint::from(0u32));
        chip.assert_nonzero(ctx, &zero);
    }));
    // p itself is zero modulo p.
    assert!(!mock_satisfied(|ctx, range| {
        let chip = ForeignFieldChip::new(range, bls12_381_modulus());
        let p = chip.load_unreduced(ctx, &bls12_381_modulus());
        chip.assert_nonzero(ctx, &p);
    }));
}

#[test]
fn equality_is_modular() {
    let p = bls12_381_modulus();
    let a = BigUint::from(987654321u64);
    assert!(mock_satisfied(|ctx, range| {
        let chip = ForeignFieldChip::new(range, p.clone());
        let x = chip.load_unreduced(ctx, &a);
        let y = chip.load_unreduced(ctx, &(&a + &p));
        chip.assert_equal(ctx, &x, &y);
    }));
    assert!(!mock_satisfied(|ctx, range| {
        let chip = ForeignFieldChip::new(range, p.clone());
        let x = chip.load_unreduced(ctx, &a);
        let y = chip.load_unreduced(ctx, &(&a + 1u32));
        chip.assert_equal(ctx, &x, &y);
    }));
}

#[test]
fn canonical_form_check() {
    let p = bls12_381_modulus();
    let max_limbs = (BigUint::one() << (LIMB_BITS * NUM_LIMBS)) - 1u32;
    let cases =
        [(BigUint::from(0u32), true), (&p - 1u32, true), (p.clone(), false), (&p + 1u32, false), (max_limbs, false)];
    for (value, canonical) in cases {
        let ok = mock_satisfied(|ctx, range| {
            let chip = ForeignFieldChip::new(range, p.clone());
            let x = chip.load_unreduced(ctx, &value);
            chip.assert_canonical(ctx, &x);
        });
        assert_eq!(ok, canonical, "value {value:x}");
    }
}

#[test]
fn unreduced_inputs_still_multiply_correctly() {
    // Inputs above p (but within the limb range) are valid representatives.
    let p = bls12_381_modulus();
    let a = &p + 5u32;
    let b = &p * 3u32 + 7u32;
    assert!(mock_satisfied(|ctx, range| {
        let chip = ForeignFieldChip::new(range, p.clone());
        let x = chip.load_unreduced(ctx, &a);
        let y = chip.load_unreduced(ctx, &b);
        let product = chip.mul(ctx, &x, &y);
        assert_eq!(product.value(), BigUint::from(35u32));
    }));
}

#[test]
fn out_of_range_limb_is_rejected() {
    // A limb of 2^104 would let the prover encode the same integer differently and
    // break the column bounds; the range check must catch it.
    assert!(!mock_satisfied(|ctx, range| {
        let chip = ForeignFieldChip::new(range, bls12_381_modulus());
        let x = chip.load_witness(ctx, &BigUint::from(1u32));
        let cell = x.limbs()[0];
        let too_big = halo2_base::utils::biguint_to_fe::<Fr>(&(BigUint::one() << LIMB_BITS));
        cell.debug_prank(ctx, too_big);
    }));
}
