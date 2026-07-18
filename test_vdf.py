"""
test_vdf.py - correctness tests for the Wesolowski VDF.

Run:  python -m unittest -v test_vdf

Covers: primality test, hash-to-prime determinism, the algebraic identity
pi^l * x^r == y, streaming-vs-naive proof agreement, honest proofs verifying,
and every tampering / forgery path being rejected.
"""

import unittest

import vdf

N = vdf.N
SMALL_T = 1 << 12   # small delay so the whole suite runs in well under a second


def make_proof(seed=b"unit-test", T=SMALL_T):
    x = vdf.hash_to_group(seed)
    return x, vdf.eval_and_prove(x, T)


class PrimalityTests(unittest.TestCase):
    def test_known_primes(self):
        for p in (2, 3, 5, 7, 97, 7919, (1 << 127) - 1):  # Mersenne prime
            self.assertTrue(vdf.is_probable_prime(p), p)

    def test_known_composites(self):
        for c in (0, 1, 4, 9, 15, 100, 7919 * 7919, (1 << 128)):
            self.assertFalse(vdf.is_probable_prime(c), c)


class HashToPrimeTests(unittest.TestCase):
    def test_is_prime_and_sized(self):
        l = vdf.hash_to_prime(123, 456, 789)
        self.assertTrue(vdf.is_probable_prime(l))
        self.assertEqual(l.bit_length(), vdf.CHALLENGE_BITS)

    def test_deterministic(self):
        # Fiat-Shamir must be reproducible for the verifier.
        self.assertEqual(vdf.hash_to_prime(1, 2, 3), vdf.hash_to_prime(1, 2, 3))

    def test_binds_to_transcript(self):
        base = vdf.hash_to_prime(1, 2, 3)
        self.assertNotEqual(base, vdf.hash_to_prime(1, 2, 4))   # different T
        self.assertNotEqual(base, vdf.hash_to_prime(1, 9, 3))   # different y


class EvaluateTests(unittest.TestCase):
    def test_matches_direct_pow(self):
        # y = x^(2^T) mod N must equal pow(x, 2**T, N).
        x = vdf.hash_to_group(b"eval")
        T = 20
        self.assertEqual(vdf.evaluate(x, T), pow(x, 1 << T, N))

    def test_sequential_squaring_small(self):
        # By hand: x^(2^3) = x^8.
        x = 5
        self.assertEqual(vdf.evaluate(x, 3), pow(5, 8, N))


class ProofTests(unittest.TestCase):
    def test_streaming_equals_naive(self):
        x = vdf.hash_to_group(b"proofs")
        T = SMALL_T
        l = vdf.hash_to_prime(x, vdf.evaluate(x, T), T)
        self.assertEqual(vdf.prove(x, T, l), vdf.prove_naive(x, T, l))

    def test_algebraic_identity(self):
        # pi^l * x^r == y (mod N) with r = 2^T mod l.
        x, p = make_proof()
        r = pow(2, p.T, p.l)
        lhs = pow(p.pi, p.l, N) * pow(p.x, r, N) % N
        self.assertEqual(lhs, p.y)


class VerifyTests(unittest.TestCase):
    def test_honest_verifies(self):
        _, p = make_proof()
        self.assertTrue(vdf.verify(p))

    def test_fast_and_naive_proofs_both_verify(self):
        x = vdf.hash_to_group(b"both")
        pf = vdf.eval_and_prove(x, SMALL_T, fast_proof=True)
        pn = vdf.eval_and_prove(x, SMALL_T, fast_proof=False)
        self.assertTrue(vdf.verify(pf))
        self.assertTrue(vdf.verify(pn))
        self.assertEqual(pf.pi, pn.pi)

    def test_reject_wrong_output(self):
        _, p = make_proof()
        bad = vdf.VDFProof(p.x, (p.y + 1) % N, p.pi, p.l, p.T, N)
        self.assertFalse(vdf.verify(bad))

    def test_reject_tampered_proof(self):
        _, p = make_proof()
        bad = vdf.VDFProof(p.x, p.y, (p.pi + 1) % N, p.l, p.T, N)
        self.assertFalse(vdf.verify(bad))

    def test_reject_mismatched_challenge(self):
        _, p = make_proof()
        bad = vdf.VDFProof(p.x, p.y, p.pi, vdf.hash_to_prime(p.x, p.y, p.T + 1),
                           p.T, N)
        self.assertFalse(vdf.verify(bad))

    def test_reject_wrong_delay(self):
        # Same (x, y, pi) but claiming a different T must fail.
        _, p = make_proof()
        bad = vdf.VDFProof(p.x, p.y, p.pi, p.l, p.T + 1, N)
        self.assertFalse(vdf.verify(bad))

    def test_reject_fabricated_random(self):
        import secrets
        x = vdf.hash_to_group(b"fab")
        y = secrets.randbelow(N - 2) + 2
        p = vdf.VDFProof(x, y, secrets.randbelow(N - 2) + 2,
                         vdf.hash_to_prime(x, y, SMALL_T), SMALL_T, N)
        self.assertFalse(vdf.verify(p))

    def test_different_seeds_differ(self):
        _, p1 = make_proof(b"seed-a")
        _, p2 = make_proof(b"seed-b")
        self.assertNotEqual(p1.y, p2.y)
        self.assertTrue(vdf.verify(p1))
        self.assertTrue(vdf.verify(p2))


if __name__ == "__main__":
    unittest.main(verbosity=2)
