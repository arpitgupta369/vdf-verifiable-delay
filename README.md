# VDF: Verifiable Delay Function (Wesolowski)

**A Wesolowski-style Verifiable Delay Function over an RSA group in pure Python: slow to evaluate (T sequential squarings), instant to verify, impossible to fake.**

## What this is

A **Verifiable Delay Function** is a function that *provably* takes a prescribed amount of *sequential* wall-clock work to evaluate - you cannot speed it up by throwing more cores at it - yet whose result comes with a tiny proof that anyone can check in milliseconds. VDFs are a building block in blockchains: they turn "elapsed time" into something a network can agree on, powering **unbiasable randomness beacons** (the design proposed for Ethereum's RANDAO), leader election, proofs of elapsed time, and resource-efficient consensus.

This repo implements the **Wesolowski (2018)** VDF over an RSA group of *unknown order*. It evaluates `y = x^(2^T) mod N` with T sequential squarings, produces a short proof `pi`, and verifies it with a Fiat-Shamir prime challenge in time independent of T. The demo shows evaluation taking seconds while verification takes milliseconds, and rejects any forged output.

## How it works

Everything lives in the multiplicative group `(Z/NZ)*` where `N = P*Q` is an RSA modulus. The **order** of that group, `phi(N) = (P-1)(Q-1)`, is unknown to anyone who does not know the factorization. That hidden order is the source of the delay: without `phi(N)` you cannot reduce the exponent `2^T mod phi(N)`, so the only way to compute `x^(2^T)` is to actually square T times.

**Evaluate** (the deliberate delay - inherently sequential, T squarings):

```
y = x^(2^T) mod N        # x -> x^2 -> x^4 -> ... -> x^(2^T)
```

**Prove.** Derive a prime challenge by Fiat-Shamir, then divide the exponent by it:

```
l  = HashToPrime(x, y, T, N)     # deterministic prime from the transcript
q  = floor(2^T / l)              # so that  2^T = q*l + r
pi = x^q mod N                   # the Wesolowski proof
```

**Verify** (fast - two small exponentiations, cost independent of T):

```
r = 2^T mod l                    # pow(2, T, l), an O(log T) computation
accept  iff  pi^l * x^r == y  (mod N)
```

**Why it's correct.** By construction `2^T = q*l + r`, so

```
pi^l * x^r = (x^q)^l * x^r = x^(q*l + r) = x^(2^T) = y.
```

**Why verify is cheap.** `l` and `r < l` are only ~128 bits, so verification is two ~128-bit modular exponentiations (~256 multiplications) plus recomputing the prime - regardless of whether T is a thousand or a trillion. Evaluation is T squarings. That asymmetry *is* the VDF.

**Why you can't cheat.** The challenge `l` is bound by hash to the exact statement `(x, y, T, N)`. The prover must commit to `y` *before* learning `l`, so it cannot cook up a `y` that happens to pass with a chosen `l`; and Wesolowski's soundness (under the low-order / adaptive-root assumption in a hidden-order group) means finding a passing `pi` for a wrong `y` is as hard as breaking the group. A cheating prover also cannot skip the T squarings, because the group order is hidden.

The proof is built two ways in `vdf.py`: `prove_naive` literally forms `q = floor(2^T / l)` then `pi = x^q` (so the math above is visible in code), while `prove` uses Wesolowski's **streaming long-division** so it never materializes the ~T-bit integer `2^T` - the tests check the two agree.

## Features

- Full Wesolowski pipeline: `evaluate` (T sequential squarings), `prove`, `verify`.
- **Fiat-Shamir prime challenge** `HashToPrime(x, y, T, N)`, deterministic so prover and verifier agree, and bound to the whole statement.
- Two proof implementations - a **naive** `x^floor(2^T/l)` and Wesolowski's **streaming** long-division variant - cross-checked for equality.
- Deterministic (fixed-base) **Miller-Rabin** primality test, required for a reproducible Fiat-Shamir challenge.
- Demonstrated **delay/verify asymmetry**: the demo times evaluation vs. verification and prints the speedup (~hundreds to ~1500x here).
- **Soundness demo**: rejects a wrong output, a tampered proof, a fabricated random `(y, pi)`, and a mismatched/stale challenge.
- 17-test `unittest` suite verifying the algebraic identity, evaluation against `pow(x, 2**T, N)`, and every rejection path.
- Pure Python standard library - no third-party dependencies.
- `secrets` / `os.urandom` (CSPRNG) for all seed material; the `random` module is never used for anything security-relevant.

## Tech stack

- Python 3.8+ (uses `pow(base, exp, mod)` and 3-arg `pow`).
- Standard library only: `hashlib` (SHA-256), `secrets`, `dataclasses`, `argparse`.
- A documented 1024-bit RSA modulus as the public parameter (see disclaimer).

## Installation

```bash
git clone https://github.com/arpitgupta369/vdf-verifiable-delay.git
cd vdf-verifiable-delay
python --version          # 3.8 or newer; no pip install needed (stdlib only)
```

## Usage

Run the end-to-end demo (default delay `T = 2^19 = 524288` squarings):

```bash
python demo.py --demo
```

Expected output (values are random per run; timings depend on your machine):

```
==================================================================
3. EVALUATE  y = x^(2^T) mod N   (the deliberate delay)
==================================================================
output y (head) : 932823788379749042924882231826...
evaluation time : 3.328 s

==================================================================
4. PROVE  l = HashToPrime(x,y,T,N),  pi = x^floor(2^T/l) mod N
==================================================================
challenge l     : 252931248297608068276950364649659118351  (prime? True)
proof pi (head) : 818345702157620872916512203740...
proving time    : 5.016 s   (~same order as evaluation)

==================================================================
5. VERIFY  accept iff  pi^l * x^r == y (mod N),  r = 2^T mod l
==================================================================
verifies        : True
verification time: 4.2027 ms
SPEEDUP         : verification is ~792x faster than evaluation
(verify does two 128-bit exponentiations; cost is independent of T)

==================================================================
6. REJECT forgeries (soundness)
==================================================================
wrong output y+1         accepted? False (want False)
tampered proof pi+1      accepted? False (want False)
fabricated (y,pi) random accepted? False (want False)
mismatched challenge l   accepted? False (want False)
```

Use a smaller delay for a faster run:

```bash
python demo.py --demo --T 16
```

Run the test suite:

```bash
python -m unittest -v test_vdf
```

Expected:

```
test_matches_direct_pow (test_vdf.EvaluateTests.test_matches_direct_pow) ... ok
test_algebraic_identity (test_vdf.ProofTests.test_algebraic_identity) ... ok
test_streaming_equals_naive (test_vdf.ProofTests.test_streaming_equals_naive) ... ok
test_honest_verifies (test_vdf.VerifyTests.test_honest_verifies) ... ok
test_reject_wrong_output (test_vdf.VerifyTests.test_reject_wrong_output) ... ok
test_reject_tampered_proof (test_vdf.VerifyTests.test_reject_tampered_proof) ... ok
...
----------------------------------------------------------------------
Ran 17 tests in 0.7s

OK
```

## Project structure

```
vdf-verifiable-delay/
├── vdf.py          # core: params, primality, HashToPrime, evaluate, prove, verify
├── demo.py         # narrated walkthrough with timing (python demo.py --demo)
├── test_vdf.py     # 17 correctness tests (unittest)
├── README.md
├── LICENSE
└── .gitignore
```

## Security / Educational disclaimer

**This is an educational / reference implementation. It is NOT audited, NOT constant-time, and NOT for production or real funds.**

Deliberate simplifications, stated plainly so the demonstrated pipeline stays correct while the code stays readable:

- **The modulus factorization is known.** `N = P*Q` was generated here with `secrets`, and `P`, `Q` are printed in `vdf.py` for honesty. Anyone who knows the factors knows `phi(N)`, can reduce `2^T mod phi(N)`, and forge a result instantly - so the delay guarantee only holds against someone who does *not* know the factors. A real VDF uses a modulus of genuinely **unknown order**: an "RSA UFO" sampled so nobody learns the factors, or a **class group** of unknown order (which needs no trusted setup at all).
- **Small parameters.** A 1024-bit modulus and a 128-bit challenge are chosen for speed of the demo, not for the security margins (2048-bit+ modulus, 256-bit challenge) a deployment would use.
- **Not constant-time.** The squaring loop, `pow`, and the Miller-Rabin test leak timing and are trivially side-channel-vulnerable.
- **Primality is probabilistic.** `is_probable_prime` uses fixed Miller-Rabin bases (deterministic, as Fiat-Shamir demands) but is not a rigorous primality *proof*; for the sizes here the error probability is negligible in practice.
- **The group quotient is skipped.** Proper Wesolowski works in `(Z/NZ)* / {+/-1}` to remove the order-2 element `-1`; this code works directly mod `N` for clarity. It also does not implement the aggregation/watchtower optimizations real deployments use to make proving cheaper.

Use it to learn how VDFs turn sequential work into a fast-to-check proof. Do not use it to secure anything valuable.

---

Built by **Arpit Gupta** - [GitHub](https://github.com/arpitgupta369) . [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/)
