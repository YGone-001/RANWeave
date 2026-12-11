# TCP RTT attribution — plan

TCP RTT and ACK-path latency attribution on the isolated single-UE path.
Baseline `ec4f3bb` (CI #98, 9/9). Diagnostic phase: no throughput patch is
applied unless a measured, independently closing component proves it necessary.

## 1. Question

the bottleneck A/B work left one fact unexplained: the isolated UL4 path delivered ~150 Mbit/s
with a client TCP SRTT of 30-36 ms while the same host's real-EPC numbers are
930-947 Mbit/s. This phase attributes that round trip across
`UE TUN → UE → Uu/RLC → eNB → S1-U → SGW-U → PGW-U → server` and back, and
decides whether the next action belongs to RANWeave or outside it.

Protocols stay separate: a repeated **RLC AM STATUS** is not a **TCP ACK**, and
TCP SRTT is not a one-way delay.

## 2. Method

- New isolated pair `icue`/`icepc` (own mongod, subscribers, `ictun`,
  `10.97/10.98/10.80` per-namespace plan), one production UE, fresh EPS attach
  per run. `d10ue`/`d10h0`/`d10h1` untouched.
- The inner IP/TCP headers are in clear at the UE TUN, at the eNB S1-U inside
  GTP-U, and at the PDN TUN. The Uu payload is ciphered; only RLC-level timing
  and forensics are available there.
- Five bounded captures per run (UE TUN, Uu, S1-U veth, SGW-U/PGW-U GTP-U on
  `icepc` loopback, PDN TUN), 250 ms `ss -tinm` at both ends, per-thread CPU and
  queue sampling, and a realtime↔monotonic offset record for trace alignment.
- Correlator: the same TCP segment (5-tuple, seq, len, ack) is matched at TUN,
  S1-U and PDN, so the round trip is split per hop with no packet inferred.
- RLC/UE/eNB split: per-millisecond packet-series lag between boundaries
  (aggregate, drift-free) plus Uu frame counts.

## 3. Instrumentation budget

Existing tools first: `boundary-sampler.py`, the earlier run driver, `ss`
sampling, and `RANWEAVE_RLC_TRACE_*`. The forensics trace is measured against
an uninstrumented control: full events cost ~37 % of throughput, anomaly mode
the same order, so the measured runs keep it off; RLC timing comes from labelled
runs and the Uu capture.

## 4. Runs

| Run | Profile | Purpose |
|---|---|---|
| UL4 x3 | 4 streams, 225 M, 10 s, 2 s omit | baseline and repetition spread |
| UL1 x2 | 1 stream, 225 M | does RTT depend on stream count |
| DL4 x2 | 4 streams, 225 M, `-R` | direction control |
| overhead ladder | UL4 with/without capture, ss, internal capture | instrumentation cost |
| TUN-budget A/B | 16 vs 64 packets per turn, interleaved | only if the component attribution points at the TUN drain |

## 5. Acceptance

Fifteen independent status lines; a component is accepted only when the
boundaries close within their stated uncertainty. Co-tenancy is a measured
component, never a silent excuse: if the host regime changes mid-test, the A/B
is reported inconclusive rather than re-run until it looks good. 10 s results
never become a 60 s or real-EPC claim; `PERF-P1` stays below target.

## 6. Delivery

`docs/history/tcp-rtt-attribution.md` and `docs/history/evidence/tcp-rtt-attribution/`.
Documentation reconciliation preserves the 662.9 / 947.24 / ~150 Mbit/s
distinctions. Tracked changes only if a permanent rule is proven; then the full
suite, one concise commit on `develop`, and exact-SHA CI (owner pushes).
