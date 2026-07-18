"""
demo.py - narrated end-to-end walkthrough of the Wesolowski VDF.

Run:
    python demo.py --demo            # default delay T = 2^19
    python demo.py --demo --T 18     # use T = 2^18 (faster)

It evaluates the VDF, builds the proof, verifies it, times evaluation vs.
verification to show the delay/verify asymmetry, and then rejects a forged
output. All ASCII output (Windows cp1252 safe).
"""

import argparse
import secrets
import time

import vdf


def line(title=""):
    print("=" * 66)
    if title:
        print(title)
        print("=" * 66)


def main():
    ap = argparse.ArgumentParser(description="Wesolowski VDF demo")
    ap.add_argument("--demo", action="store_true", help="run the walkthrough")
    ap.add_argument("--T", type=int, default=19,
                    help="delay exponent; VDF does 2^T squarings (default 19)")
    args = ap.parse_args()
    if not args.demo:
        ap.print_help()
        return

    T = 1 << args.T
    N = vdf.N

    line("1. Public parameters (RSA group of UNKNOWN order)")
    print("modulus N       : %d bits" % N.bit_length())
    print("delay T         : 2^%d = %d sequential squarings" % (args.T, T))
    print("challenge l size: %d bits (Fiat-Shamir prime)" % vdf.CHALLENGE_BITS)
    print("Because the order of (Z/NZ)* is hidden, the exponent 2^T cannot be")
    print("reduced, so y = x^(2^T) demands all T squarings in sequence.")
    print()

    # -- input: hash a fresh random seed into the group -----------------------
    line("2. Derive the VDF input x by hashing a random seed into the group")
    seed = secrets.token_bytes(16)          # CSPRNG, never the `random` module
    x = vdf.hash_to_group(seed)
    print("seed (hex)      : %s" % seed.hex())
    print("input x (head)  : %d..." % (x % 10**30))
    print()

    # -- evaluate (the slow, sequential part) ---------------------------------
    line("3. EVALUATE  y = x^(2^T) mod N   (the deliberate delay)")
    t0 = time.perf_counter()
    y = vdf.evaluate(x, T)
    t_eval = time.perf_counter() - t0
    print("output y (head) : %d..." % (y % 10**30))
    print("evaluation time : %.3f s" % t_eval)
    print()

    # -- prove ----------------------------------------------------------------
    line("4. PROVE  l = HashToPrime(x,y,T,N),  pi = x^floor(2^T/l) mod N")
    t0 = time.perf_counter()
    l = vdf.hash_to_prime(x, y, T)
    pi = vdf.prove(x, T, l)
    t_prove = time.perf_counter() - t0
    proof = vdf.VDFProof(x=x, y=y, pi=pi, l=l, T=T, N=N)
    print("challenge l     : %d  (prime? %s)" % (l, vdf.is_probable_prime(l)))
    print("proof pi (head) : %d..." % (pi % 10**30))
    print("proving time    : %.3f s   (~same order as evaluation)" % t_prove)
    print()

    # -- verify (the fast part) -----------------------------------------------
    line("5. VERIFY  accept iff  pi^l * x^r == y (mod N),  r = 2^T mod l")
    t0 = time.perf_counter()
    ok = vdf.verify(proof)
    t_verify = time.perf_counter() - t0
    print("verifies        : %s" % ok)
    print("verification time: %.4f ms" % (t_verify * 1000))
    print("SPEEDUP         : verification is ~%.0fx faster than evaluation"
          % (t_eval / t_verify))
    print("(verify does two %d-bit exponentiations; cost is independent of T)"
          % vdf.CHALLENGE_BITS)
    print()

    # -- reject a wrong / forged output ---------------------------------------
    line("6. REJECT forgeries (soundness)")
    # (a) claim a different output y' without doing the work
    forged_y = vdf.VDFProof(x=x, y=(y + 1) % N, pi=pi, l=l, T=T, N=N)
    print("wrong output y+1         accepted? %s (want False)"
          % vdf.verify(forged_y))
    # (b) tamper the proof pi
    forged_pi = vdf.VDFProof(x=x, y=y, pi=(pi + 1) % N, l=l, T=T, N=N)
    print("tampered proof pi+1      accepted? %s (want False)"
          % vdf.verify(forged_pi))
    # (c) attacker fabricates a random pi for a made-up output
    fake_y = secrets.randbelow(N - 2) + 2
    fake_l = vdf.hash_to_prime(x, fake_y, T)
    fake_pi = secrets.randbelow(N - 2) + 2
    fake = vdf.VDFProof(x=x, y=fake_y, pi=fake_pi, l=fake_l, T=T, N=N)
    print("fabricated (y,pi) random accepted? %s (want False)"
          % vdf.verify(fake))
    # (d) swap in a stale challenge (not the Fiat-Shamir prime for this y)
    stale = vdf.VDFProof(x=x, y=y, pi=pi, l=vdf.hash_to_prime(x, y, T + 1),
                         T=T, N=N)
    print("mismatched challenge l   accepted? %s (want False)"
          % vdf.verify(stale))
    print()

    line()
    print("Only the honestly evaluated (y, pi) verifies. A prover cannot")
    print("shortcut the %d sequential squarings, and cannot fake a proof for" % T)
    print("an output it did not actually compute.")


if __name__ == "__main__":
    main()
