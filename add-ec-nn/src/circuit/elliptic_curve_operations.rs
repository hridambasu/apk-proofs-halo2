use crate::circuit::modular_inversion_chip::ModularInversionChip;
use halo2_proofs::arithmetic::FieldExt;
use halo2_proofs::plonk::ConstraintSystem;
use halo2_proofs::poly::Rotation;

#[derive(Debug, Clone)]
pub struct EllipticCurveOperationsCircuit<F: FieldExt> {
    pub x1: [F; 3],      // x1 limbs
    pub y1: [F; 3],      // y1 limbs
    pub x2: [F; 3],      // x2 limbs
    pub y2: [F; 3],      // y2 limbs
    pub modulus: [F; 3], // p limbs
}

impl<F: FieldExt> EllipticCurveOperationsCircuit<F> {
    pub fn configure(cs: &mut ConstraintSystem<F>, modulus: F) {
        let x1 = cs.advice_column();
        let y1 = cs.advice_column();
        let x2 = cs.advice_column();
        let y2 = cs.advice_column();
        let x3 = cs.advice_column();
        let y3 = cs.advice_column();
        let lambda = cs.advice_column();

        let inv_chip = ModularInversionChip { modulus };

        // Point Addition: Slope (lambda) calculation
        cs.create_gate("lambda calculation", |meta| {
            let x1 = meta.query_advice(x1, Rotation::cur());
            let y1 = meta.query_advice(y1, Rotation::cur());
            let x2 = meta.query_advice(x2, Rotation::cur());
            let y2 = meta.query_advice(y2, Rotation::cur());

            let dx = x2 - x1;
            let dy = y2 - y1;
            let dx_inv = inv_chip.load_inverse(&mut cs.region(), dx);

            let lambda = dy * dx_inv;
            vec![lambda]
        });

        // Point Addition: x3 and y3 calculation
        cs.create_gate("x3 calculation", |meta| {
            let lambda = meta.query_advice(lambda, Rotation::cur());
            let x1 = meta.query_advice(x1, Rotation::cur());
            let x2 = meta.query_advice(x2, Rotation::cur());
            let x3 = meta.query_advice(x3, Rotation::cur());

            let x3_computed = lambda * lambda - x1 - x2;
            vec![x3_computed - x3]
        });

        cs.create_gate("y3 calculation", |meta| {
            let lambda = meta.query_advice(lambda, Rotation::cur());
            let x1 = meta.query_advice(x1, Rotation::cur());
            let x3 = meta.query_advice(x3, Rotation::cur());
            let y1 = meta.query_advice(y1, Rotation::cur());
            let y3 = meta.query_advice(y3, Rotation::cur());

            let y3_computed = lambda * (x1 - x3) - y1;
            vec![y3_computed - y3]
        });

        // Point Doubling: Slope (lambda) calculation for doubling
        cs.create_gate("doubling lambda calculation", |meta| {
            let x1 = meta.query_advice(x1, Rotation::cur());
            let y1 = meta.query_advice(y1, Rotation::cur());

            let lambda = (x1 * x1 * F::from(3)) / (y1 * F::from(2));
            vec![lambda]
        });

        // Point Doubling: x3 and y3 calculation for doubling
        cs.create_gate("doubling x3 calculation", |meta| {
            let lambda = meta.query_advice(lambda, Rotation::cur());
            let x1 = meta.query_advice(x1, Rotation::cur());
            let x3 = meta.query_advice(x3, Rotation::cur());

            let x3_computed = lambda * lambda - x1 - x1;
            vec![x3_computed - x3]
        });

        cs.create_gate("doubling y3 calculation", |meta| {
            let lambda = meta.query_advice(lambda, Rotation::cur());
            let x1 = meta.query_advice(x1, Rotation::cur());
            let x3 = meta.query_advice(x3, Rotation::cur());
            let y1 = meta.query_advice(y1, Rotation::cur());
            let y3 = meta.query_advice(y3, Rotation::cur());

            let y3_computed = lambda * (x1 - x3) - y1;
            vec![y3_computed - y3]
        });
    }
}
