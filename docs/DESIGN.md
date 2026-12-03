# Design

This document describes the statement proved by `apk-halo2`, how BLS12-381
arithmetic is emulated inside a BN254 circuit, and why the constraints are sound.

## 1. Statement

Public inputs (one instance column):

| index                  | value                                          |
|------------------------|------------------------------------------------|
| `0`                    | `C`: Poseidon commitment to the key set        |
| `1`                    | `count`: number of signers                     |
| `2 .. 6`               | `apk.x`, four 104-bit limbs, little-endian     |
| `6 .. 10`              | `apk.y`, four 104-bit limbs, little-endian     |
| `10 .. 10 + ⌈n/248⌉`   | participation bitmask, 248 bits per word       |

Private inputs: the ordered key set `pk₀ … pk_{n-1}` (affine BLS12-381 G1 points)
and the bitmask bits `b₀ … b_{n-1}`.

Relation:

```
C     = Poseidon(n, enc(pk₀), …, enc(pk_{n-1}))
count = Σ bᵢ
apk   = Σ bᵢ · pkᵢ          (in G1, with apk ≠ O)
bᵢ ∈ {0, 1}, the words are the little-endian packing of b, apk coordinates are canonical
```

The number of keys `n` is fixed per circuit (it changes the verifying key) and is
also absorbed into the commitment for domain separation.

### Intended use

A light client stores `C` for the current validator set (it computes it once, from
keys it has validated, for example on each set rotation). For every finality
update it receives a bitmask, an aggregate signature and an APK proof, checks the
proof against `(C, count, apk, bitmask)`, checks `count` against its quorum
threshold, and then verifies the BLS signature against `apk` with a single
pairing check. The per-update cost no longer depends on `n` G1 additions.

## 2. Non-native field arithmetic

### Representation

The native field is the BN254 scalar field `r ≈ 2^253.6`. An element of the
BLS12-381 base field `F_p` (`p ≈ 2^380.6`) is stored as four limbs of 104 bits:

```
a = a₀ + a₁·2^104 + a₂·2^208 + a₃·2^312,   0 ≤ aᵢ < 2^104
```

Every limb of every witness element is range-checked with the `halo2-base`
lookup table. Elements are *not* required to be reduced below `p`; any integer
below `2^416` is a valid representative. Canonical form is only enforced where it
matters (the public `apk`).

### Expressions and the divisibility check

All operations reduce to proving that an integer expression `E` built from
witness limbs is divisible by `p`. For example, `c = a · b mod p` is the claim
`a·b - c ≡ 0 (mod p)`.

`E` is kept as a `LimbPoly`: native cells `e₀ … e_{L-1}` with
`E = Σ eⱼ · 2^(104·j)`. Addition, subtraction and schoolbook multiplication act
column-wise without carries. Alongside each column the chip tracks a *static*
bound `|eⱼ| ≤ Bⱼ`, derived only from the range checks on the inputs, never from
witness values. A product of two four-limb elements has seven columns each
bounded by `4 · (2^104)² = 2^210`.

To prove `p | E`, the prover supplies a quotient `q` and the chip checks the
**integer** identity `E - q·p = 0`:

1. **Signed quotient.** `q` may be negative. The chip witnesses
   `q' = q + O` with `O = 2^415` using four range-checked limbs, so
   `q ∈ [-2^415, 2^415)`.

2. **Columns.** It computes the columns of `E - q'·p + O·p` with native gates.
   `p` and `O·p` are constants. Column bounds stay below `2^213`.

3. **Carry chain.** With `c₋₁ = 0` it witnesses carries and enforces

   ```
   colⱼ + c_{j-1} = cⱼ · 2^104      for j < L - 1
   col_{L-1} + c_{L-2} = 0
   ```

   Each carry is range-checked to `[-2^t, 2^t)`, where `t` is computed from the
   column bounds.

**Soundness.** All terms in each carry equation are below `2^215` in absolute
value, far less than `r/2`, so an equality in `F_r` is also an equality over
`Z`. Telescoping the carry equations gives `Σ colⱼ · 2^(104j) = 0` over `Z`, so
`E = (q' - O)·p` and `p | E`. The chip asserts at circuit-construction time that
no column bound exceeds `2^240`, so a future change that breaks this margin fails
loudly instead of silently becoming unsound.

This proves the identity exactly over the integers. There is no need for a CRT
argument with the native modulus, and the soundness argument does not depend on
the size of the quotient.

**Completeness.** The honest prover always produces reduced values, and for
reduced inputs every expression used has `|E| < 2p²`, so `|q| < 2^382`, well
inside the quotient range.

### Operations

| operation               | identity enforced                         |
|-------------------------|-------------------------------------------|
| `mul(a, b) → c`         | `a·b - c ≡ 0`                             |
| `add`, `sub`            | `a ± b - c ≡ 0`                           |
| `assert_nonzero(a) → t` | `t·a - 1 ≡ 0`                             |
| `div(a, b)`             | `assert_nonzero(b)` followed by `mul`     |
| `assert_equal(a, b)`    | `a - b ≡ 0`                               |
| `assert_canonical(a)`   | witness `d ≥ 0` with `a + d = p - 1` over `Z` |

## 3. G1 arithmetic

BLS12-381 G1 is `y² = x³ + 4` over `F_p`. Points are affine and never the
identity.

**Addition (`add_unequal`).** Given `P`, `Q`, the chip witnesses `t, λ, x₃, y₃`
and enforces four divisibility checks, folding subtractions into the
expressions so that no intermediate value is reduced:

```
t · (x_Q - x_P) - 1           ≡ 0      ⇒ x_P ≢ x_Q
λ · (x_Q - x_P) - (y_Q - y_P) ≡ 0      ⇒ λ is the chord slope
λ² - x_P - x_Q - x₃            ≡ 0
λ · (x_P - x₃) - y_P - y₃      ≡ 0
```

The first check matters: without it, `P = Q` would leave `λ` unconstrained and
let a prover choose `x₃, y₃` freely.

**On-curve check.** `x² ` is computed with one `mul`, then
`y² - x²·x - 4 ≡ 0` is checked as a single expression.

## 4. Aggregation

The chord formula is incomplete: it cannot add a point to itself, to its
negation, or to the identity. The circuit therefore accumulates from a fixed
**offset point** `H`:

```
acc ← H
for i in 0..n:
    s   ← acc + pkᵢ          (always computed, so the layout is data-independent)
    acc ← bᵢ ? s : acc
apk ← acc + (-H)
assert apk is canonical
```

`H` is sampled from a ChaCha20 stream seeded with the public string
`apk-halo2/aggregation-offset/v1`, followed by cofactor clearing. Nobody knows its
discrete logarithm with respect to the validator keys, so for honestly generated
keys an exceptional case (`acc = ±pkᵢ`, or `acc = ±H` at the end) happens with
negligible probability.

Exceptional cases can only hurt **completeness**, never soundness: the
`x_P ≢ x_Q` check makes them unsatisfiable. `ApkWitness::new` replays the
accumulation off-circuit and reports `DegenerateKeySet` up front instead of
producing an unprovable witness. An empty signer set would make `apk` the
identity, which has no affine form, so at least one signer is required. The
final addition enforces this too.

## 5. Key-set commitment

Each coordinate is packed into two native elements, `lo = l₀ + l₁·2^104` and
`hi = l₂ + l₃·2^104`. Both are below `2^208 < r`, and the packing is injective
because the limbs are range-checked. The commitment is

```
C = Poseidon_{t=3, rate=2, R_F=8, R_P=57}(n, x₀ˡᵒ, x₀ʰⁱ, y₀ˡᵒ, y₀ʰⁱ, …)
```

computed with the `halo2-base` Poseidon gadget. The off-circuit
`keyset_commitment` runs the same gadget in a witness-only context, so the two
cannot diverge.

## 6. Key validation and trust assumptions

* The verifier must compute `C` from keys it has validated: correct encoding,
  on the curve, in the prime-order subgroup, and with proofs of possession to
  rule out rogue-key attacks. The circuit binds the proof to exactly those keys.
* With `validate_keys = true` (the default) the circuit also constrains every key
  to lie on the curve. This is defence in depth and costs about 18% more
  advice cells per key. Subgroup membership is not checked in-circuit.
* `unsafe_setup` produces KZG parameters from local randomness and is for
  testing only. Production use needs parameters from a trusted-setup ceremony
  (e.g. the Perpetual Powers of Tau transcripts for BN254).
* BLS12-381 reference arithmetic comes from `halo2curves-axiom`, whose README
  notes it has not been independently audited.

## 7. Cost

Measured with `lookup_bits = k - 1`:

| component                         | advice cells |
|-----------------------------------|-------------:|
| fixed overhead (Poseidon setup, offset, final addition) | ~7,400 |
| per key, with on-curve validation | ~8,400       |
| per key, without validation       | ~7,100       |

Each divisibility check range-checks a four-limb quotient and up to seven
carries, and every new element adds four limb range checks. Fewer, wider carries
and lazier reduction across consecutive additions are the natural next
optimisations.
