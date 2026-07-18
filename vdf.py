"""
vdf.py - Wesolowski Verifiable Delay Function over an RSA group.

A Verifiable Delay Function (VDF) is a function whose evaluation REQUIRES a
prescribed number of *sequential* steps (it cannot be sped up by parallelism),
yet whose result can be VERIFIED almost instantly. VDFs are used in blockchains
for unbiasable randomness beacons (e.g. Ethereum's proposed RANDAO+VDF),
leader election, and proofs of elapsed time.

This module implements the Wesolowski (2018) construction:

    Evaluation:   y  = x^(2^T) mod N           (T sequential squarings)
    Proof:        l  = HashToPrime(x, y, T)     (Fiat-Shamir challenge)
                  q  = floor(2^T / l)
                  pi = x^q mod N
    Verify:       r  = 2^T mod l
                  accept iff  pi^l * x^r == y (mod N)

Correctness:  pi^l * x^r = x^(q*l) * x^r = x^(q*l + r) = x^(2^T) = y.

Verification cost is two exponentiations with ~128-bit exponents (l and r),
i.e. O(log l) multiplications, INDEPENDENT of the delay T. Evaluation costs T
squarings. That asymmetry is the whole point of a VDF.

All challenge / key material that must be unpredictable uses the `secrets`
CSPRNG or is derived deterministically by Fiat-Shamir hashing. The `random`
module is never used for anything security-relevant.

EDUCATIONAL / REFERENCE CODE. Not audited, not constant-time, small modulus.
See README.md.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass


# ---------------------------------------------------------------------------
# Public parameters: the RSA group modulus N.
# ---------------------------------------------------------------------------
# A Wesolowski VDF lives in the group (Z/NZ)* where the group ORDER is unknown.
# That hidden order is what forces 2^T sequential squarings: without knowing
# phi(N) you cannot reduce the exponent 2^T mod phi(N) and shortcut the work.
#
# This documented 1024-bit modulus N = P * Q was generated once with the
# `secrets` CSPRNG. P and Q are recorded below FOR HONESTY ONLY: a real VDF
# needs a modulus whose factorization NOBODY knows (an "RSA UFO" sampled so no
# one learns the factors, or a class group of unknown order, which needs no
# trusted setup at all). Anyone who knows P and Q can compute phi(N) and forge
# a result instantly, so this exact N is for demonstration, never for security.
_P = 12392136809463869236794075429441789708405882658111670244774144097239487345368446710736774564779142682045529986236856548685062410462664098004598185952588617
_Q = 11109347997121651333933439641761953042431610734663970888940406026349570975777073728723245111400785997482802721783972444856730225824225867816147691603045639
N = _P * _Q  # 1024-bit RSA modulus, the public VDF parameter.

# Bit length of the Fiat-Shamir prime challenge l. In production this is ~2*lambda
# (e.g. 128-256 bits) so that a cheating prover cannot guess/steer l. Small here
# only to keep the demo fast; verification cost scales with this, not with T.
CHALLENGE_BITS = 128


# ---------------------------------------------------------------------------
# Deterministic primality test (Miller-Rabin with a FIXED base set).
# ---------------------------------------------------------------------------
# Fiat-Shamir requires prover and verifier to derive the SAME prime l from the
# same transcript, so the primality test must be deterministic. We therefore use
# a fixed list of small prime bases (never random bases). For the ~128-bit sizes
# used here this is overwhelmingly reliable; it is not a rigorous prime-proving
# routine (see the disclaimer in the README).
_MR_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def is_probable_prime(n: int) -> bool:
    """Deterministic (fixed-base) Miller-Rabin primality test."""
    if n < 2:
        return False
    for p in _MR_BASES:
        if n % p == 0:
            return n == p
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in _MR_BASES:
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


# ---------------------------------------------------------------------------
# Hashing helpers.
# ---------------------------------------------------------------------------
def _h_int(*chunks: int, domain: bytes = b"", counter: int = 0) -> int:
    """SHA-256 over a domain tag plus length-prefixed big integers -> int."""
    h = hashlib.sha256()
    h.update(domain)
    h.update(counter.to_bytes(8, "big"))
    for c in chunks:
        b = c.to_bytes((c.bit_length() + 7) // 8 or 1, "big")
        h.update(len(b).to_bytes(4, "big"))  # length prefix -> no ambiguity
        h.update(b)
    return int.from_bytes(h.digest(), "big")


def hash_to_group(seed: bytes, modulus: int = N) -> int:
    """Deterministically map a seed to a VDF input x in [2, modulus-1].

    Squeezes SHA-256 blocks until we have more bits than the modulus, then
    reduces. Real constructions work in (Z/NZ)*/{+/-1}; we skip that quotient
    for clarity (see disclaimer).
    """
    need = (modulus.bit_length() + 7) // 8 + 16
    out = b""
    ctr = 0
    while len(out) < need:
        out += hashlib.sha256(b"VDF-input" + seed + ctr.to_bytes(4, "big")).digest()
        ctr += 1
    x = int.from_bytes(out, "big") % modulus
    if x < 2:
        x += 2
    return x


def hash_to_prime(x: int, y: int, T: int, modulus: int = N,
                  bits: int = CHALLENGE_BITS) -> int:
    """Fiat-Shamir challenge: derive a prime l from the transcript (x, y, T, N).

    Binding l to the full statement is what makes the interactive Wesolowski
    proof non-interactive and sound: the prover commits to y BEFORE l is known,
    so it cannot tailor y to a chosen l.
    """
    ctr = 0
    while True:
        cand = _h_int(x, y, T, modulus, domain=b"VDF-prime", counter=ctr)
        cand = (cand % (1 << bits)) | (1 << (bits - 1)) | 1  # top bit set, odd
        if is_probable_prime(cand):
            return cand
        ctr += 1


# ---------------------------------------------------------------------------
# VDF: evaluate, prove, verify.
# ---------------------------------------------------------------------------
@dataclass
class VDFProof:
    """A self-contained Wesolowski VDF output + proof."""
    x: int      # input
    y: int      # claimed output  x^(2^T) mod N
    pi: int     # Wesolowski proof x^floor(2^T/l) mod N
    l: int      # Fiat-Shamir prime challenge
    T: int      # delay parameter
    N: int      # modulus


def evaluate(x: int, T: int, modulus: int = N) -> int:
    """Compute y = x^(2^T) mod N with T *sequential* squarings.

    This is the deliberately slow, inherently non-parallelizable step. Each
    squaring depends on the previous result, so N squaring circuits cannot be
    spread across cores to go faster.
    """
    y = x % modulus
    for _ in range(T):
        y = y * y % modulus
    return y


def prove(x: int, T: int, l: int, modulus: int = N) -> int:
    """Compute the proof pi = x^floor(2^T / l) mod N.

    Uses Wesolowski's streaming long-division so we never materialize the
    ~T-bit integer 2^T // l. Invariant after k iterations:
        pi = x^floor(2^k / l) mod N,   r = 2^k mod l.
    Derivation: 2^(k+1) = 2*(q_k*l + r_k) = (2*q_k + b)*l + r',
    where b = floor(2*r_k / l) in {0,1} and r' = 2*r_k mod l; hence
        q_(k+1) = 2*q_k + b   and   pi <- pi^2 * x^b.
    """
    x %= modulus
    pi = 1
    r = 1
    for _ in range(T):
        b = (2 * r) // l          # next quotient bit, 0 or 1
        r = (2 * r) % l
        pi = pi * pi % modulus    # pi^2
        if b:
            pi = pi * x % modulus  # * x^b
    return pi


def prove_naive(x: int, T: int, l: int, modulus: int = N) -> int:
    """Reference proof: build q = floor(2^T/l) as a big int, then pi = x^q.

    Mathematically identical to `prove`; kept to make the "pi = x^q" step in the
    README literally visible. Materializes the huge exponent, so only use for
    cross-checking on modest T.
    """
    q = (1 << T) // l
    return pow(x, q, modulus)


def eval_and_prove(x: int, T: int, modulus: int = N,
                   fast_proof: bool = True) -> VDFProof:
    """Full prover path: evaluate the VDF and build its Wesolowski proof."""
    y = evaluate(x, T, modulus)
    l = hash_to_prime(x, y, T, modulus)
    pi = prove(x, T, l, modulus) if fast_proof else prove_naive(x, T, l, modulus)
    return VDFProof(x=x, y=y, pi=pi, l=l, T=T, N=modulus)


def verify(proof: VDFProof) -> bool:
    """Fast verification: accept iff pi^l * x^r == y (mod N), r = 2^T mod l.

    Cost is two exponentiations with exponents l and r < l (each ~CHALLENGE_BITS
    bits) plus recomputing the prime challenge -- independent of the delay T.
    """
    x, y, pi, l, T, mod = proof.x, proof.y, proof.pi, proof.l, proof.T, proof.N
    # The challenge must be the honestly derived prime for THIS (x, y, T, N).
    if l != hash_to_prime(x, y, T, mod):
        return False
    if not (0 < y < mod) or not (0 <= pi < mod):
        return False
    r = pow(2, T, l)                       # 2^T mod l, O(log T) work
    lhs = pow(pi, l, mod) * pow(x, r, mod) % mod
    return lhs == y
