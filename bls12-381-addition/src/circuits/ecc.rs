use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{Advice, Circuit, Column, ConstraintSystem, Error},
    poly::Rotation,
};
use halo2_proofs::arithmetic::FieldExt;

use super::fields::{NonNativeFieldChip, NonNativeFieldInstructions};
use super::params::{BLS12_381_A, BLS12_381_B};

#[derive(Clone, Debug)]
pub struct EccConfig {
    x1: Column<Advice>,
    y1: Column<Advice>,
    x2: Column<Advice>,
    y2: Column<Advice>,
    x3: Column<Advice>,
    y3: Column<Advice>,
    lambda: Column<Advice>,
}

impl EccConfig {
    pub fn configure<F: FieldExt>(meta: &mut ConstraintSystem<F>) -> Self {
        let x1 = meta.advice_column();
        let y1 = meta.advice_column();
        let x2 = meta.advice_column();
        let y2 = meta.advice_column();
        let x3 = meta.advice_column();
        let y3 = meta.advice_column();
        let lambda = meta.advice_column();

        for col in &[x1, y1, x2, y2, x3, y3, lambda] {
            meta.enable_equality(*col);
        }

        // Constraints for lambda and ECC addition logic
        meta.create_gate("ECC addition constraints", |meta| {
            let x1 = meta.query_advice(x1, Rotation::cur());
            let y1 = meta.query_advice(y1, Rotation::cur());
            let x2 = meta.query_advice(x2, Rotation::cur());
            let y2 = meta.query_advice(y2, Rotation::cur());
            let x3 = meta.query_advice(x3, Rotation::cur());
            let y3 = meta.query_advice(y3, Rotation::cur());
            let lambda = meta.query_advice(lambda, Rotation::cur());

            let slope = lambda * (x2 - x1) - (y2 - y1);
            let x3_constraint = x3 - (lambda.clone() * lambda.clone() - x1 - x2);
            let y3_constraint = y3 - (lambda * (x1 - x3) - y1);

            vec![slope, x3_constraint, y3_constraint]
        });

        Self { x1, y1, x2, y2, x3, y3, lambda }
    }
}

#[derive(Default)]
pub struct EccCircuit<F: FieldExt> {
    pub x1: F,
    pub y1: F,
    pub x2: F,
    pub y2: F,
}

impl<F: FieldExt> Circuit<F> for EccCircuit<F> {
    type Config = EccConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn configure(meta: &mut ConstraintSystem<F>) -> Self::Config {
        EccConfig::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<F>,
    ) -> Result<(), Error> {
        layouter.assign_region(
            || "Assign ECC points and compute addition",
            |mut region| {
                // Assign witness values for x1, y1, x2, y2
                region.assign_advice(|| "x1", config.x1, 0, || Value::known(self.x1))?;
                region.assign_advice(|| "y1", config.y1, 0, || Value::known(self.y1))?;
                region.assign_advice(|| "x2", config.x2, 0, || Value::known(self.x2))?;
                region.assign_advice(|| "y2", config.y2, 0, || Value::known(self.y2))?;

                // Compute intermediate values and outputs
                let lambda = (self.y2 - self.y1) / (self.x2 - self.x1); // Simplified
                let x3 = lambda.square() - self.x1 - self.x2;
                let y3 = lambda * (self.x1 - x3) - self.y1;

                region.assign_advice(|| "lambda", config.lambda, 0, || Value::known(lambda))?;
                region.assign_advice(|| "x3", config.x3, 0, || Value::known(x3))?;
                region.assign_advice(|| "y3", config.y3, 0, || Value::known(y3))?;

                Ok(())
            },
        )
    }
}
