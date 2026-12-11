# 512-UE concurrent traffic audit

Date: 2026-11-26
Baseline: `03c09aa`; production binaries from `363544b`.
Inputs: the 512-UE programme final report, `tools/lte-uu-traffic-probe.cpp`,
`tools/lte-multi-ue-scale.py`, the multi-UE programme concurrency evidence under
`docs/history/evidence/512-ue-isolated/concurrent/`, and the
production UE/eNB sources.

## 1. What the old test actually did

| Parameter | Value |
|---|---|
| Active sender UEs | 8 / 16 / 32 / 64 (the rest of the 512 stayed online) |
| Client payload | 36 bytes (64-byte IP datagram) |
| Client loop | up to 200,000 datagrams, `sleep_for(300 µs)` between sends |
| Nominal per-UE rate | about 3,333 datagrams/s (only if the sleep were exact) |
| Measured wall time | 180 s, i.e. the client's echo-wait deadline, not the send duration |
| Echo wait | a single deadline; the client sent before it read |
| Application pacing | none: UDP has no backpressure, and the client did not pace to the path |
| Echo server | one single-threaded process on 10.98.0.1:5611 |

The client is `tools/lte-uu-traffic-probe.cpp`'s old `UdpClient`: it sends the
whole count first and only then polls for echoes. The count and the 180 s wait
mean the offered load was not controlled by the path; it was controlled by the
sender's own loop.

## 2. End-to-end queues

For one packet, the path and its queues are:

```
client UDP socket (send buffer)
  -> UE TUN (qlen 500; the app reads in a loop)
  -> UE app: TUN reader pauses at 64 unacknowledged DRB PDUs (the user-plane reliability work)
  -> PDCP -> RLC AM (TX window 512, per-bearer) -> Uu UDP socket (one shared
     eNB Uu socket, 64 frames drained per eNB poll)
  -> eNB DRB/RLC -> eNB S1-U UDP socket
  -> isolated SGW-U -> PGW-U -> d10tun -> echo server UDP socket
  -> echo reply on the same path in reverse
```

Observable bounds: the TUN queue is the kernel's 500-slot queue; the UE app's
pause is 64 outstanding DRB PDUs; the RLC AM window is 512; the eNB Uu drain is
64 frames per poll; the echo server is one process. The client's own receive
buffer is the only downstream queue under the test's control.

## 3. Measured the multi-UE programme result and its interpretation

| Level | Sent | Echo server received | Client received | Up arrival |
|---|---:|---:|---:|---:|
| 8 | 1,600,000 | 24,136 | 2,464 | 1.51% |
| 16 | 3,200,000 | 22,385 | 2,157 | 0.70% |
| 32 | 6,400,000 | 21,963 | 1,967 | 0.34% |
| 64 | 12,800,000 | 531 | 224 | 0.004% |

The client-side minimum RTT at level 8 was about 163 s: the packets that did
arrive were delivered from a deep backlog. The server's own receive count
(24,136) is far below the client's send count (1,600,000), and the client's
receive count is below the server's echo count.

What this establishes:

- The loss is not a control-plane failure: the 512 MME sessions stayed up and
  the per-UE 36/1372-byte probes passed at every stage.
- The offered load was an uncontrolled UDP blast. The UE TUN reader's the user-plane reliability work pause
  (64 unacknowledged DRB PDUs) is a deliberate production backpressure; the
  kernel TUN queue then drops the excess because UDP senders have no
  application-level flow control. The echo server's count is a receiver-side
  observation, not a network-layer throughput measurement.
- The 163 s RTT and the falling up-arrival rate with more concurrent senders
  show queue growth and drop, not a control-plane or DRB failure.

What this does **not** establish:

- It does not measure the maximum reliable concurrency of the path.
- It does not establish a per-UE or aggregate capacity.
- It cannot be used as the paced-concurrency lossless gate.

## 4. Design consequences for the paced mode

1. Offer a rate the path can absorb. The sender must pace against absolute
   monotonic deadlines, not accumulated sleeps; a token bucket with a bounded
   catch-up is acceptable. Per-UE and aggregate limits are both required.
2. Keep the user-plane reliability work production backpressure exactly as it is. The paced gate must
   show that below the calibrated rate the 64-outstanding pause is not entered
   at all; the capacity sweep is the place where it is expected.
3. Separate three questions: a calibrated **lossless** profile, a **capacity
   sweep**, and an **unpaced stress** study. The old blast belongs to the
   third, never to the gate.
4. Keep the server and its port healthy. The multi-UE programme PCAP phase lost its evidence
   because the previous level's server still held 5611; the paced-concurrency uses a unique
   port per level, a ready file, a process check and a non-zero packet/byte
   assertion.
5. Payloads must identify their sender. A cross-UE delivery is otherwise
   indistinguishable from a legitimate echo when every sender uses the same
   payload pattern. The paced payload carries `seq(4) || hash(4) || tag(4) ||
   pattern`; the tag is checked by the sender.
6. Measure both directions. In the echo model the UL arrival is the server's
   measured count; the DL arrival is the sender's received count; RTT is
   measured at the sender. The warmup bytes must be excluded from the UL
   goodput, which is why the sender reports its warmup packet count.
7. Report queue evidence with its observation point. TUN queue/drop come from
   `ip -s link`; the sender reports schedule drift; the RLC counters belong to
   the UE logs. None of them is interchangeable with another.

## 5. Tooling created for paced concurrency

- `tools/lte-paced-traffic.py`:
  - `send` mode: one per-UE sender, absolute-deadline pacing, per-UE tag,
    sequence/hash validation, loss/duplicate/out-of-order/corrupt counts,
    nearest-rank RTT p50/p95/p99, bounded catch-up and schedule-drift evidence.
  - `run` mode: per level, a unique echo port, a ready check, the warmup, the
    measured window, a bounded drain, per-sender JSON and an aggregate
    summary with UL/DL goodput and TUN statistics.
  - `capacity` mode: the same sender at increasing per-UE rates.
- `tools/lte-uu-traffic-probe.cpp` TCP client: full-duplex poll loop, chunked
  sends and receives, partial-I/O accounting, SHA-256 on both directions.
- Unit tests: `tools/tests/test_lte_paced_traffic.py` (scheduler, plan,
  payload/tag/hash, percentiles, UE-log parsing) and the existing harness
  tests.
