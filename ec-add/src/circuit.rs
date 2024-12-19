use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{Circuit, ConstraintSystem, Error},
};

use 

#[derive(Clone)]
pub struct PointAdditionConfig {
    pub x1: halo2_proofs::plonk::Column<halo2_proofs::plonk::Advice>,
    pub y1: halo2_proofs::plonk::Column<halo2_proofs::plonk::Advice>,
    pub x2: halo2_proofs::plonk::Column<halo2_proofs::plonk::Advice>,
    pub y2: halo2_proofs::plonk::Column<halo2_proofs::plonk::Advice>,
    pub x3: halo2_proofs::plonk::Column<halo2_proofs::plonk::Advice>,
    pub y3: halo2_proofs::plonk::Column<halo2_proofs::plonk::Advice>,
    pub lambda: halo2_proofs::plonk::Column<halo2_proofs::plonk::Advice>,
}

#[derive(Default)]
pub struct PointAdditionCircuit {
    pub x1: Option<Fp>,
    pub y1: Option<Fp>,
    pub x2: Option<Fp>,
    pub y2: Option<Fp>,
}

impl Circuit<Fp> for PointAdditionCircuit {
    type Config = PointAdditionConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let x1 = meta.advice_column();
        let y1 = meta.advice_column();
        let x2 = meta.advice_column();
        let y2 = meta.advice_column();
        let x3 = meta.advice_column();
        let y3 = meta.advice_column();
        let lambda = meta.advice_column();

        meta.enable_equality(x1);
        meta.enable_equality(y1);
        meta.enable_equality(x2);
        meta.enable_equality(y2);
        meta.enable_equality(x3);
        meta.enable_equality(y3);

        meta.create_gate("Point addition constraints", |meta| {
            let x1 = meta.query_advice(x1, halo2_proofs::plonk::Rotation::cur());
            let y1 = meta.query_advice(y1, halo2_proofs::plonk::Rotation::cur());
            let x2 = meta.query_advice(x2, halo2_proofs::plonk::Rotation::cur());
            let y2 = meta.query_advice(y2, halo2_proofs::plonk::Rotation::cur());
            let x3 = meta.query_advice(x3, halo2_proofs::plonk::Rotation::cur());
            let y3 = meta.query_advice(y3, halo2_proofs::plonk::Rotation::cur());
            let lambda = meta.query_advice(lambda, halo2_proofs::plonk::Rotation::cur());

            let slope_condition = (y2 - y1) * (x2 - x1) - lambda;
            let x3_calc = lambda.clone() * lambda.clone() - x1 - x2 - x3;
            let y3_calc = lambda * (x1 - x3) - y1 - y3;

            vec![slope_condition, x3_calc, y3_calc]
        });

        PointAdditionConfig { x1, y1, x2, y2, x3, y3, lambda }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        layouter.assign_region(
            || "Point addition",
            |mut region| {
                let x1 = self.x1.unwrap_or(Fp::zero());
                let y1 = self.y1.unwrap_or(Fp::zero());
                let x2 = self.x2.unwrap_or(Fp::zero());
                let y2 = self.y2.unwrap_or(Fp::zero());

                let lambda = if x1 != x2 {
                    (y2 - y1) * (x2 - x1).invert().unwrap()
                } else {
                    (Fp::from(3) * x1.square()) * (Fp::from(2) * y1).invert().unwrap()
                };

                let x3 = lambda.square() - x1 - x2;
                let y3 = lambda * (x1 - x3) - y1;

                region.assign_advice(|| "x1", config.x1, 0, || Value::known(x1))?;
                region.assign_advice(|| "y1", config.y1, 0, || Value::known(y1))?;
                region.assign_advice(|| "x2", config.x2, 0, || Value::known(x2))?;
                region.assign_advice(|| "y2", config.y2, 0, || Value::known(y2))?;
                region.assign_advice(|| "x3", config.x3, 0, || Value::known(x3))?;
                region.assign_advice(|| "y3", config.y3, 0, || Value::known(y3))?;
                region.assign_advice(|| "lambda", config.lambda, 0, || Value::known(lambda))?;

                Ok(())
            },
        )
    }
}
