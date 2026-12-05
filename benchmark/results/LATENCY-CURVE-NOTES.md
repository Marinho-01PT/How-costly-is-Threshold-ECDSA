# Simulated-latency benchmark (Docker + tc/netem)

Purpose: localhost-only benchmarking says nothing about network cost, and a
single real Wi-Fi hotspot measurement is one data point, not a curve. This
adds a controlled 20/50/100 ms artificial-delay sweep between `alice` and
`bob`, run in separate Docker containers, using Linux `tc qdisc ... netem
delay Xms` on bob's interface.

## How it was produced

1. `docker compose build` (builds both `alice` and `bob` images once, with
   gmpy2 support — see `Dockerfile`: needs `libgmp-dev`/`gcc` and
   `pip install ".[fast]"`).
2. `bob` is a long-lived container (`docker compose up -d bob`).
3. For each delay stage:
   `docker compose exec bob tc qdisc replace dev eth0 root netem delay Xms`
   then `docker compose exec bob tc qdisc show dev eth0` to confirm it took.
4. Run the matrix **without** `--build`:
   `LABEL=docker-Xms docker compose run --rm alice --role alice --peer bob:5000 \
     --task matrix --rounds 100 --label docker-Xms \
     --out benchmark/results/matrix-docker-Xms.csv`

## Important gotcha (why each raw CSV has 22 data rows, not 11)

`docker compose run --rm --build alice` rebuilds `alice`'s image — and
Compose then silently **recreates the already-running `bob` container**
(new image digest/attestation manifest each time, even fully
layer-cached), which wipes the `tc netem` rule that had just been set via
`docker compose exec`. The first sweep used `--build` on every run, so all
three `matrix-docker-*ms.csv` files are flat/wrong for that attempt
(~1071-1086 ms "original", ~9.0-9.1 ms "all combined", regardless of the
configured delay — i.e. no delay was ever actually active).

Fix: build images once, then never use `--build` again on `alice` — only
`docker compose exec bob tc qdisc replace ...` + a bare
`docker compose run --rm alice ...` per stage.

Each raw `matrix-docker-*ms.csv` therefore originally contained **two**
full 11-row matrix runs appended back to back: the broken first attempt,
then the corrected one. The broken first half was stripped out; the
originals (with both halves) are kept as `*.csv.full.bak` for traceability.
The 11-row files now in this folder, and `latency-curve-summary.csv`, use
only the corrected, bug-free runs.

## Result (mean ms per signature)

| network              | delay   | original (naive) | all-combined (fastest) |
|----------------------|---------|-------------------|--------------------------|
| localhost            | ~0 ms   | 2262.0            | 16.0                     |
| Docker (netem)       | 20 ms   | 1268.0            | 69.3                     |
| Docker (netem)       | 50 ms   | 1479.5            | 123.0                    |
| Docker (netem)       | 100 ms  | 1888.6            | 239.8                    |
| Wi-Fi hotspot (real) | ~unmeasured | 2207.0        | 42.3                     |

"all-combined" scales close to linearly with the simulated delay (the
protocol-level speedups cut the message count to 4, so each added ms of
one-way delay shows up multiple times per signature); "original" grows
more slowly in relative terms because computation still dominates its
total time. See `latency-curve-summary.csv` for the machine-readable
version (source files referenced per row).
