# Building blocks: variants, why they help, what we measured

> Draft for the final documentation. Code: `src/twoparty/config.py` (one field
> per building block), `paillier.Ops`, `ec_libsecp.py`, `net.py`.
> Raw numbers: `benchmark/results/matrix-local-same-host.csv` and
> `benchmark/scripts/micro_bench.py`.

## 1. Methodology

- **Machine:** MacBook Air 2024, Apple M3, 16 GB RAM, macOS. coincurve 21.0.0
  (libsecp256k1), gmpy2 2.3.2.
- **Setup:** Alice and Bob run as two separate processes on the same machine
  and talk over a TCP socket on localhost. `python -m twoparty --task matrix
  --rounds 100` starts its own Bob.
- **Per row:** 100 signatures of the messages `tx-0` … `tx-99` on secp256k1
  with a 2048-bit Paillier key, unless the row says otherwise. One key per size
  is generated once and reused, so the prime search does not distort the
  comparison.
- **What is timed:** signing is timed on Alice's side, from her first message
  to the finished signature $(r, s)$. Because the protocol is strictly
  sequential, this includes Bob's computation and all 14 messages.
- **Timed apart:** Paillier key generation, setup (key shares, 2 messages)
  and the offline phase of precomputed encryption (filling the $r^N$ pools on
  both sides before signing).
- **Verification:** each finished signature is verified once with the
  chosen curve variant. That time is reported as "verification". Each
  signature is also checked once more, outside the timing; a wrong one would
  stop the run.
- **Reported:** mean, median and 95th percentile of the signing time,
  signatures per second ($100 / \sum t_i$, sequential), verification time,
  messages and bytes per signature.
- **Caveats:** this page's matrix (section 4) is localhost only; the
  Docker/netem sweep and the real Wi-Fi measurement are reported separately
  in section 5, on different machines, so they are not directly comparable
  to the speed-up column above. The machine was not otherwise idle. 100 runs
  resolves differences down to a few percent on localhost; the real Wi-Fi
  numbers have much higher variance (see section 5) and should be read as
  one noisy real-world data point, not a precise measurement.

## 2. The building blocks and their variants

| Building block (`--set`) | Variants (first = original) |
|---|---|
| Curve arithmetic in the protocol (`curve`) | `pure`: our pure-Python curve (`ec.py`). `libsecp256k1`: the same calls through coincurve (`ec_libsecp.py`) |
| Big-number arithmetic (`bignum`) | `int`: Python integers. `gmpy2`: `pow` from GMP |
| Paillier decryption (`paillier_dec`) | `naive`, `crt` |
| Paillier encryption (`paillier_enc`) | `naive`, `crt` (Alice only), `precomputed` |
| Paillier key size (`paillier_bits`) | 2048, 3072 |
| Message format (`wire`) | `json`: numbers as decimal text. `binary`: numbers as raw bytes, with a small tag-length-value encoding |
| Safety experiment (`mask`) | with $\beta'$, without $\beta'$ (see `threat-model.md`) |
| Use of MtA | `separate`: 4 separate MtAs. `reuse`: $\mathrm{Enc}(d_1)$ once at setup, $\mathrm{Enc}(k_1)$ sent once and used for both MtAs with $k_1$ |
| Message flow | `sequential`: 14 messages. `batched`: 4 messages per signature |
| Network | localhost, Docker with added delay, two devices over Wi-Fi (see section 5) |

### Paillier, naive

$$\mathrm{Enc}(m) = (1 + mN)\, r^N \bmod N^2, \qquad \mathrm{Dec}(c) = L\!\left(c^{\lambda} \bmod N^2\right) \mu \bmod N, \quad L(x) = \tfrac{x-1}{N}.$$

Both are one exponentiation modulo $N^2$ (4096 bits) with a 2048-bit
exponent. Everything else (the $(1 + mN)$ factor, the homomorphic addition
$c_1 c_2$) is a single multiplication and costs almost nothing.

### Decryption with the Chinese remainder theorem (CRT)

Alice knows $p$ and $q$. She decrypts modulo $p^2$ and $q^2$ separately,
with exponents $p - 1$ and $q - 1$:

$$m_p = L_p\!\left(c^{\,p-1} \bmod p^2\right) h_p \bmod p, \quad h_p = L_p\!\left((N+1)^{p-1} \bmod p^2\right)^{-1} \bmod p, \quad L_p(x) = \tfrac{x-1}{p},$$

and the same for $q$. She then combines with $m = m_p + p\,\big((m_q - m_p)\, p^{-1} \bmod q\big)$.
The values $h_p$, $h_q$ and $p^{-1} \bmod q$ are computed once per key.

**Expected speed-up:** each exponentiation has half the modulus size (2048
instead of 4096 bits) and half the exponent length (1024 instead of 2048
bits). With multiplication cost roughly quadratic in the size, one
exponentiation costs about $\tfrac12 \cdot \tfrac14 = \tfrac18$, and two cost
$\tfrac14$: about **4×** in theory.

### Encryption with CRT (Alice only)

$r^N \bmod N^2$ is computed as $r^{\,N \bmod p(p-1)} \bmod p^2$ and
$r^{\,N \bmod q(q-1)} \bmod q^2$, then combined. Here the exponent is **not**
shorter, because $p(p-1) \approx N$. Only the modulus halves. Expected speed-up:
$2 \cdot \tfrac14 = \tfrac12$, about **2×**. Bob does not know $p$ and $q$ and
falls back to naive encryption (`Ops.enc_used`).

### Precomputed $r^N$ (offline/online)

$r^N \bmod N^2$ does not depend on the message. Both parties fill a pool of
these values before signing (the offline phase). Online, encryption is one
multiplication, $(1 + mN)\cdot r^N \bmod N^2$. This moves the cost, it does
not remove it: the offline phase costs as much as the encryptions it replaces.
It pays off when there is idle time before a signature is needed.

### gmpy2

The same numbers and the same formulas. Only `pow(b, e, m)` runs in GMP
(C and assembly, with faster multiplication and Montgomery reduction)
instead of Python's own big-integer code.

### libsecp256k1 in the protocol

`ec_libsecp.LIBSECP` has the same interface as `ec.Curve` (`base_mul`,
`mul`, `add`), so `protocol.py` is unchanged. The conversion of $(x, y)$
tuples to coincurve objects and back is included in the measured time.

### Binary messages

Ciphertexts are numbers below $N^2$, about 4096 bits. As decimal text in JSON
they take about 1240 bytes; as raw bytes, about 520.

## 3. Cost of each operation (micro-benchmark)

Mean of 30 runs on the same machine, 2048-bit Paillier key, ms per operation:

| Operation | Python `int` | gmpy2 |
|---|---|---|
| Encryption, naive | 95.5 | 6.46 |
| Encryption, CRT (Alice) | 51.1 (1.87×) | 2.85 (2.27×) |
| Encryption, precomputed: online | 0.026 | 0.028 |
| Precomputing one $r^N$ (offline) | 97.4 | 4.75 |
| Decryption, naive | 96.1 | 4.74 |
| Decryption, CRT | 25.5 (3.76×) | 1.44 (3.30×) |
| $c_A^{\,b}$ (Bob, 256-bit exponent) | 10.8 | 0.55 |
| Homomorphic addition | 0.039 | 0.042 |

| Curve and network | Time |
|---|---|
| $k \cdot G$, pure Python / libsecp256k1 | 2.72 ms / 0.013 ms |
| $k \cdot P$, pure Python / libsecp256k1 | 2.66 ms / 0.068 ms |
| One ciphertext through JSON / binary (encode and decode) | 0.029 ms / 0.002 ms |

The CRT factors match the theory: 3.8× for decryption (theory about 4×) and
about 2× for encryption (theory about 2×). Bob's $c_A^{\,b}$ is cheap because
$b$ has only 256 bits instead of 2048.

## 4. Results of the matrix and how to read them

| Variant | Signing, mean | Speed-up | Signatures/s | Verification | Bytes/signature | Offline |
|---|---|---|---|---|---|---|
| original | 1221 ms | 1.00× | 0.82 | 9.96 ms | 10'657 | – |
| libsecp256k1 in the protocol | 1211 ms | 1.01× | 0.83 | 0.11 ms | 10'657 | – |
| gmpy2 | 70.6 ms | 17.3× | 14.16 | 9.34 ms | 10'658 | – |
| CRT decryption | 939 ms | 1.30× | 1.07 | 9.35 ms | 10'657 | – |
| CRT encryption (Alice) | 1044 ms | 1.17× | 0.96 | 9.34 ms | 10'657 | – |
| precomputed $r^N$ | 462 ms | 2.64× | 2.17 | 9.33 ms | 10'657 | 42.0 s |
| 3072-bit Paillier key | 3704 ms | 0.33× | 0.27 | 9.36 ms | 15'588 | – |
| binary messages | 1266 ms | 0.96× | 0.79 | 9.35 ms | 4'540 | – |
| MtA reuse | 867 ms | 1.41× | 1.15 | 9.34 ms | 8'167 | – |
| batched messages (4) | 1264 ms | 0.97× | 0.79 | 9.37 ms | 10'575 | – |
| all speed-ups together (incl. reuse and batched) | 9.07 ms | 135× | 110.2 | 0.03 ms | 3'430 | 1.93 s |
| two devices over Wi-Fi | see section 5 — different network, not directly comparable to the speed-up column | | | | | |

This run measured the full combined configuration (libsecp256k1 + gmpy2 +
CRT + precomputed encryption + binary wire + MtA reuse + batched messages) as
a single row rather than two steps, so the in-between "all speed-ups before
reuse/batching" row from the first measurement round is not repeated here.

**The operation counts explain the matrix.** One signature has 4 MtAs. Alice
does 4 encryptions and 4 decryptions, and Bob 4 encryptions and 4
exponentiations $c_A^{\,b}$. Each party also does 2 curve multiplications,
$\Gamma_i$ and $R$. With the numbers from section 3:

- **Original:** $4(95.5 + 96.1) + 4(95.5 + 10.8) + 4 \cdot 2.7 \approx 1203$ ms. Measured: 1221 ms.
- **CRT decryption** saves $4 \cdot (96.1 - 25.5) = 282$ ms. Predicted 939 ms, measured 939 ms.
- **Precomputed $r^N$** removes 8 encryptions of about 95 ms each. Predicted
  about 456 ms, measured 462 ms. The offline phase (42.0 s, pool sized for 100
  signatures) is the same work, done earlier.

What this means:

1. **Paillier dominates.** In the original protocol, curve arithmetic is
   about 11 ms of 1221 ms (0.9 %). Messages take less than 1 ms. That is why
   libsecp256k1 does not speed up signing (1.01×). It only speeds up
   verification, from 9.96 ms to 0.11 ms: plain ECDSA verification is pure
   curve arithmetic.
2. **gmpy2 is the largest single factor (~17×).** Every Paillier
   exponentiation gets about 18× faster on average. The curve, still in pure
   Python, then becomes a visible part of the remaining 71 ms.
3. **Binary messages save bytes, not time, on localhost:** 4540 instead of
   10657 bytes per signature (−57 %), with the same time. On a slow link this
   changes — on the real Wi-Fi hotspot (section 5), binary cut the time
   itself by 27 %.
4. **3072-bit keys** make Paillier about 3× slower (3704 ms), as expected for
   exponentiation (cost grows roughly with the cube of the size:
   $1.5^3 \approx 3.4$). Messages grow by 46 %.
5. **The speed-ups multiply.** Together they reach 9.1 ms per signature,
   110 signatures per second: 135× the original.

## 5. Open rows

- **MtA reuse** ($\mathrm{Enc}(d_1)$ once at setup, $\mathrm{Enc}(k_1)$ for two
  MtAs): Alice sends 2 ciphertexts per signature instead of 4 (Enc($k_1$) and
  Enc($\gamma_1$)); Enc($d_1$) travels once with the setup message and Bob keeps
  it. That removes 2 of Alice's 4 encryptions (≈ 2 × 95 ms with Python `int`)
  and 2 messages. Measured: 867 ms instead of 1221 ms (−29 %), 12 messages,
  8'167 bytes. Bob still does 4 exponentiations $c_A^{\,b}$ and 4 encryptions of $\beta'$.
- **Batched messages (14 → 4):** A→B: $\Gamma_1$ and all of Alice's ciphertexts;
  B→A: $\Gamma_2$, all four $c_B$ and $\delta_2$; A→B: $\delta_1$ and $s_1$;
  B→A: $s_2$. Same computation, same signature. On localhost it saves no time
  (1264 ms), because a message costs well under a millisecond there. It is
  expected to matter over a real network, where every message waits one
  network delay: 10 fewer messages save about 5 round trips per signature.
- **Two devices over Wi-Fi:** two MacBook Airs (Bruno's and Keanu's) paired
  over the same Wi-Fi hotspot, no artificial delay added, 100 signatures per
  config (`benchmark/results/matrix-2026-12-03.csv`). The naive/original
  protocol (JSON wire format) averaged **2207 ms** (median 1939 ms, p95
  3528 ms — a real network is far jumpier than localhost or the Docker/netem
  sweep, where p95 stays close to the mean). Switching only the wire format
  to binary brought this down to **1621 ms** (−27 %): unlike on localhost,
  where binary saved no time (section 4, point 3), it does save real time
  once a message actually pays for a round trip over the air, not just
  bytes. The full "all speed-ups" configuration (same combination as the
  matrix's fastest row, but over Wi-Fi instead of localhost) averaged
  **42.3 ms** (p95 170 ms) — this is the "Wi-Fi hotspot" reference point
  shown on the latency slide, sitting below even the 20 ms simulated Docker
  delay. No separate round-trip time was measured; the gap between each
  configuration's Wi-Fi time and its own same-host time (section 4: 1221 ms
  and 9.07 ms respectively) is in the range you'd expect from several real
  network round trips per signature (14 messages for the naive protocol, 4
  for the fastest), but the jitter above is too large to pin down a precise
  per-message figure from these 100 runs alone.

## 6. Would rewriting libsecp256k1 make it faster?

No, for two reasons.

1. **libsecp256k1 is already one of the fastest secp256k1 libraries there is.**
   Bitcoin Core uses it. It is written in C with hand-tuned field arithmetic
   (and assembly for some platforms) and has been optimized and reviewed for
   more than ten years. A rewrite by us would almost certainly be slower and
   less safe (constant time, edge cases).
2. **The curve is not where the time goes.** With libsecp256k1, all curve
   operations of one signature take well under 0.1 ms. That is a few percent
   of the 9.1 ms in the fastest configuration, and under 0.1 % of the original.

**Where the remaining 9.1 ms go** (fastest configuration, from section 3; this
configuration also uses MtA reuse, so Alice encrypts only twice, not four
times):

| Part | Per signature | Share |
|---|---|---|
| Alice: 4 CRT decryptions | $4 \times 1.44 \approx 5.7$ ms | ~63 % |
| Bob: 4 exponentiations $c_A^{\,b}$ | $4 \times 0.55 \approx 2.2$ ms | ~24 % |
| 6 precomputed encryptions (online) | $6 \times 0.03 \approx 0.2$ ms | ~2 % |
| 4 messages over localhost (batched) | about 0.6 ms | ~7 % |
| Curve (libsecp256k1), hashing, Python overhead | about 0.4 ms | ~4 % |
| **Sum** | ≈ 9.1 ms (measured: 9.07 ms) | |

So Paillier (decryption + Bob's exponentiation + the remaining encryptions)
still accounts for roughly **90 %** of the signing time, even in the fastest
configuration — it is just 9 ms instead of 1.2 seconds.

A cProfile run with Alice and Bob in separate processes confirms the
picture. Apart from the one-time key generation, almost all of Alice's time
is in `gmpy2.powmod`, the CRT decryptions. Bob spends most of his time in
`recv`, waiting for Alice, and the rest in `gmpy2.powmod`, his $c_A^{\,b}$.

**What would really help:**

- **Fewer Paillier operations.** MtA reuse saves encryptions, but decryptions
  stay at 4 per signature. Protocols that avoid Paillier altogether, using
  oblivious transfer as in Doerner et al. (IEEE S&P 2018/2019), trade
  computation for more communication.
- **Doing decryptions in parallel.** The 4 MtAs are independent. Alice could
  decrypt all 4 at once on 4 cores, or run them in one batch (see the batching
  row).
- **A compiled implementation of Paillier,** in C or Rust with GMP and fixed
  window exponentiation. It would gain somewhat over gmpy2, but far less than
  gmpy2 gained over Python `int`, because gmpy2 already runs the expensive part
  in GMP.
- **Not relevant:** a faster curve library, or a faster message format on
  localhost.
