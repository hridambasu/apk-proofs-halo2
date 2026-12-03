# apk-halo2

[![CI](https://github.com/hridambasu/apk-halo2/actions/workflows/ci.yml/badge.svg)](https://github.com/hridambasu/apk-halo2/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Halo2 circuits that prove the **aggregate public key (APK)** of a subset of a
committed BLS12-381 validator set, with BLS12-381 field and curve arithmetic
emulated inside a BN254 circuit.

BLS-based light clients (Ethereum sync committees, Polkadot BEEFY, bridges)
verify one aggregate signature against

```
apk = Σ bᵢ · pkᵢ
```

where `b` is the participation bitmask. Doing that sum on-chain or in a
constrained verifier costs one G1 addition per validator. `apk-halo2` replaces it
with a constant-size SNARK. The verifier only needs:

* a Poseidon commitment to the validator set (computed once per set),
* the bitmask and the signer count,
* the claimed `apk`, and
* a ~1.5 KB proof that verifies in milliseconds.

## Features

* **Non-native BLS12-381 arithmetic** over the BN254 scalar field. It uses
  4 × 104-bit limbs, lookup-based range checks, and an exact integer carry check
  for every reduction, with no CRT shortcut, so soundness is easy to argue.
* **G1 chip** with a strict-inequality chord addition and an on-curve check.
* **APK circuit** that binds the key set (Poseidon), packs the bitmask into public
  words, exposes the signer count for quorum checks, and outputs a canonical `apk`.
* **Prover / verifier API** for KZG with SHPLONK on BN254, built on
  [`halo2-base`](https://github.com/axiom-crypto/halo2-lib).
* **Negative tests** for every public input, tampered witnesses, wrong
  quotients, non-canonical encodings and exceptional curve cases.

## Quick start

```bash
cargo test --release                                   # unit, MockProver and end-to-end tests
cargo run --release --example prove -- --keys 16 --k 17
```

```text
circuit
  keys                 16
  rows                 2^17
  advice cells         142925
  advice columns       2
statement
  signers              12 / 16
  apk (compressed)     f5596a43711745a2…
timings
  keygen               2.37s
  prove                7.74s
  verify               13.14ms
  proof size           1504 bytes
proof verified
```

## Usage

```rust
use apk_halo2::{unsafe_setup, ApkCircuitConfig, ApkProver, ApkWitness, PublicInputs};
use rand::rngs::OsRng;

// Validator keys (BLS12-381 G1, prime-order subgroup) and who signed.
let witness = ApkWitness::new(keys, bitmask)?;

// One circuit per validator-set size. 2^k rows must fit the circuit (see below).
let config = ApkCircuitConfig::new(witness.num_keys(), 17);

let params = unsafe_setup(config.k, OsRng); // testing only: use a ceremony in production
let prover = ApkProver::setup(&params, config)?;
let proof = prover.prove(&params, &witness, OsRng)?;

// Verifier side: the statement can also be rebuilt from raw instances.
let verifier = prover.verifier();
verifier.verify(&params, &proof.public_inputs, &proof.proof)?;

let instances = proof.public_inputs.to_instances();
let decoded = PublicInputs::from_instances(&instances, verifier.num_keys())?;
assert_eq!(decoded.apk, proof.public_inputs.apk);
```

Use `ApkCircuit::build(CircuitBuilderStage::Mock, …)` with `halo2_proofs::dev::MockProver`
to debug constraints without generating keys.

### Public inputs

| index                | value                                         |
|----------------------|-----------------------------------------------|
| `0`                  | Poseidon commitment to the ordered key set    |
| `1`                  | number of signers                             |
| `2 .. 6`             | `apk.x`, four 104-bit limbs, little-endian    |
| `6 .. 10`            | `apk.y`, four 104-bit limbs, little-endian    |
| `10 ..`              | participation bitmask, 248 bits per word      |

## Performance

Single proof, `lookup_bits = k - 1`, on a 2-vCPU cloud VM (release build):

| keys | k  | advice cells | advice cols | keygen | prove  | verify | proof size |
|-----:|---:|-------------:|------------:|-------:|-------:|-------:|-----------:|
| 4    | 16 | 41,849       | 1           | 0.8 s  | 3.0 s  | 6 ms   | 992 B      |
| 16   | 17 | 142,925      | 2           | 2.4 s  | 7.7 s  | 13 ms  | 1,504 B    |
| 64   | 19 | 533,156      | 2           | 9.4 s  | 31.7 s | 44 ms  | 1,504 B    |
| 128  | 20 | 1,055,489    | 2           | 19.5 s | 64.5 s | 80 ms  | 1,504 B    |

The circuit costs about 8.4k advice cells per key (7.1k with
`with_key_validation(false)`), and proving time grows roughly linearly. Pick `k`
so the circuit spreads over a handful of advice columns. A 512-key Ethereum sync
committee needs about 4.2M advice cells, which fits `k = 20` with five advice
columns and one lookup column.

Criterion benchmarks: `cargo bench --bench apk`.

## Project layout

```
src/
  field.rs      BLS12-381 Fq over BN254: limbs, expressions, carry-checked reduction
  ecc.rs        G1 addition (x_P ≠ x_Q enforced), on-curve check, select
  apk/          the APK relation, Poseidon key-set commitment, bitmask packing
  circuit.rs    building the circuit for mock / keygen / prover stages
  prover.rs     KZG (SHPLONK) key generation, proving, verification
  encoding.rs   limb and public-input encodings
tests/          MockProver and end-to-end tests
examples/       prove.rs: random validator set → proof → verification
benches/        criterion benchmarks
docs/DESIGN.md  constraint system and soundness argument
```

## How it works

1. Every BLS12-381 coordinate becomes four range-checked 104-bit limbs.
2. Each field operation is an identity `E ≡ 0 (mod p)`. The prover supplies the
   quotient, and the circuit checks `E - q·p = 0` *over the integers* with a
   carry chain whose bounds are tracked statically and asserted when the circuit
   is built.
3. Point additions use the chord rule and prove `x_P ≠ x_Q` with an inverse
   witness, so the incomplete formula can never be abused.
4. The sum starts at a nothing-up-my-sleeve offset point `H`, conditionally adds
   each key, then subtracts `H`, which avoids every exceptional case for honest
   keys.

See [`docs/DESIGN.md`](docs/DESIGN.md) for the full constraint system, the
soundness argument and the trust assumptions.

## Security notes

* **Not audited.** This is research-grade code. Do not use it to secure funds
  without an independent review.
* The verifier must compute the key-set commitment from **validated** keys
  (subgroup checks, proofs of possession). The circuit binds proofs to that
  commitment but does not perform subgroup checks itself.
* `unsafe_setup` is for testing. Production deployments need KZG parameters from
  a trusted setup ceremony.

## License

[MIT](LICENSE) © Hridam Basu
