use halo2_proofs::{
    dev::MockProver,
    plonk::{Circuit, ConstraintSystem, Error},
    circuit::{SimpleFloorPlanner, Value},
};
use bls12_381::Scalar;

use crate::circuits::fields::{NonNativeFieldChip, NonNativeFieldInstructions};

#[derive(Default)]
struct NonNativeFieldCircuit {
    a: Scalar,
    b: Scalar,
}

impl Circuit<Scalar> for NonNativeFieldCircuit {
    type Config = NonNativeFieldChip<Scalar>;
    type FloorPlanner = SimpleFloorPlanner;

    fn configure(meta: &mut ConstraintSystem<Scalar>) -> Self::Config {
        NonNativeFieldChip {
            advice: meta.advice_column(),
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl halo2_proofs::circuit::Layouter<Scalar>,
    ) -> Result<(), Error> {
        let sum = config.add(&mut layouter, self.a, self.b)?;
        let product = config.multiply(&mut layouter, self.a, self.b)?;

