use halo2_proofs::{
    circuit::Value,
    dev::MockProver,
    pasta::Fp,
};
use halo2_point_addition::circuit::PointAdditionCircuit;

#[test]
fn test_point_addition() {
    let x1 = Fp::from(2);
    let y1 = Fp::from(3);
    let x2 = Fp::from(5);
    let y2 = Fp::from(8);

    let circuit = PointAdditionCircuit {
        x1: Some(x1),
        y1: Some(y1),
        x2: Some(x2),
        y2: Some(y2),
    };

    let k = 6;
    let prover = MockProver::run(k, &circuit, vec![]).unwrap();
    assert_eq!(prover.verify(), Ok(()));
}
