"""Micro-benchmark: cost of each individual operation, mirroring
docs/report/building-blocks.md section 3. Run from the repo root with the
project's venv:

    .venv/bin/python3 benchmark/scripts/micro_bench.py

Prints a markdown table you can paste straight into the report / give to
Claude to update the slides.
"""
import statistics
import time

from twoparty import ec, ec_libsecp, paillier
from twoparty.paillier import Key, Ops, keygen
from twoparty.ec import CURVES

N_RUNS = 30


def timeit(fn, *args, n=N_RUNS):
    times = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn(*args)
        times.append((time.perf_counter() - t0) * 1000)
    return statistics.fmean(times)


def main():
    print("# Building the 2048-bit Paillier key...")
    key: Key = keygen(2048)
    N = key.N

    m = 12345
    c_naive = paillier.encrypt(N, m)

    rows = []

    for bignum in ("int", "gmpy2"):
        alice = Ops(N, key, bignum=bignum)
        bob = Ops(N, None, bignum=bignum)

        enc_naive_ms = timeit(lambda: alice.encrypt(m))

        alice_crt = Ops(N, key, bignum=bignum, enc="crt")
        enc_crt_ms = timeit(lambda: alice_crt.encrypt(m))

        alice_pre = Ops(N, key, bignum=bignum, enc="precomputed")
        alice_pre.precompute(40)
        enc_pre_ms = timeit(lambda: alice_pre.encrypt(m) if alice_pre.pool else alice_pre.precompute(1))

        pre_offline_ms = timeit(lambda: Ops(N, key, bignum=bignum).precompute(1))

        dec_naive_ms = timeit(lambda: alice.decrypt(c_naive))

        alice_dcrt = Ops(N, key, bignum=bignum, dec="crt")
        dec_crt_ms = timeit(lambda: alice_dcrt.decrypt(c_naive))

        b_256 = (1 << 255) + 12345  # a representative 256-bit exponent
        exp_bob_ms = timeit(lambda: bob.mul_const(c_naive, b_256))

        add_ms = timeit(lambda: alice.add(c_naive, c_naive))

        rows.append((bignum, enc_naive_ms, enc_crt_ms, enc_pre_ms, pre_offline_ms,
                     dec_naive_ms, dec_crt_ms, exp_bob_ms, add_ms))

    print("\n| Operation | Python `int` | gmpy2 |")
    print("|---|---|---|")
    labels = ["Encryption, naive", "Encryption, CRT (Alice)", "Encryption, precomputed: online",
              "Precomputing one r^N (offline)", "Decryption, naive", "Decryption, CRT",
              "c_A^b (Bob, 256-bit exponent)", "Homomorphic addition"]
    int_row, gmp_row = rows
    for i, label in enumerate(labels):
        print(f"| {label} | {int_row[i+1]:.4g} | {gmp_row[i+1]:.4g} |")

    # Curve + network
    curve = CURVES["secp256k1"]
    libsecp = ec_libsecp.LIBSECP
    k = (1 << 200) + 999

    kG_pure_ms = timeit(lambda: curve.base_mul(k))
    kG_lib_ms = timeit(lambda: libsecp.base_mul(k))
    P = curve.base_mul(k)
    kP_pure_ms = timeit(lambda: curve.mul(k, P))
    P_lib = libsecp.base_mul(k)
    kP_lib_ms = timeit(lambda: libsecp.mul(k, P_lib))

    from twoparty.net import encode, decode
    json_rt_ms = timeit(lambda: __import__("json").loads(__import__("json").dumps({"c": c_naive})))
    bin_enc = encode(c_naive)
    bin_rt_ms = timeit(lambda: decode(encode(c_naive)))

    print("\n| Curve and network | Time |")
    print("|---|---|")
    print(f"| k * G, pure Python / libsecp256k1 | {kG_pure_ms:.4g} ms / {kG_lib_ms:.4g} ms |")
    print(f"| k * P, pure Python / libsecp256k1 | {kP_pure_ms:.4g} ms / {kP_lib_ms:.4g} ms |")
    print(f"| One ciphertext through JSON / binary (encode and decode) | {json_rt_ms:.4g} ms / {bin_rt_ms:.4g} ms |")


if __name__ == "__main__":
    main()
