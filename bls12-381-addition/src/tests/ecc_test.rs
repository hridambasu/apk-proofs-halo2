use super::super::circuits::ecc::EccCircuit;
use halo2_proofs::dev::MockProver;

#[test]
fn test_ecc_addition() {
    use bls12_381::{G1Affine, Scalar};

    let x1 = Scalar::from(1);
    let y1 = Scalar::from(2);
    let x2 = Scalar::from(3);
    let y2 = Scalar::from(4);

    let circuit = EccCircuit {
        x1,
        y1,
        x2,
        y2,
    };

    let prover = MockProver::run(12, &circuit, vec![]).unwrap();
    assert_eq!(prover.verify(), Ok(()));
}
