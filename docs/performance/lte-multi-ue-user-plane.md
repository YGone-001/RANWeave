# LTE multi-UE user plane: paced concurrency, TCP and capture

This record describes how the multi-UE user plane is exercised and measured
after the 512-UE continuation. It separates three questions that the earlier report had run
together: a calibrated lossless profile, a capacity sweep, and an uncontrolled
stress study.

## 1. Why the initial concurrent result was not a gate

The initial concurrency test sent 200,000 UDP datagrams of 36 bytes per UE as fast
as the client loop could, waited a single 180 s deadline and read the echoes
only afterwards. Its echo endpoint received 1.51%, 0.70%, 0.34% and 0.004% at
8/16/32/64 UEs. The loss was queue loss: the production UE pauses its TUN
reader at 64 unacknowledged DRB PDUs, UDP has no application backpressure, and
the kernel TUN queue drops the excess. The client-side RTT reached about 163 s,
which is backlog, not a control-plane failure. `docs/history/
docs/history/lte-512-ue-concurrent-traffic-audit.md` records the full audit.

That test belongs to `UNPACED_STRESS` and is never a pass/fail gate.

## 2. Paced traffic

`tools/lte-paced-traffic.py` implements the paced traffic model.

- `send` is one per-UE sender inside the UE namespace. It paces with absolute
  monotonic deadlines at a configured packets-per-second rate; accumulated
  `sleep()` calls are not used. A bounded catch-up records schedule drift and
  never turns into an unbounded burst.
- Every payload is `seq(4) || hash(4) || tag(4) || pattern`. The tag is the
  sender's UE index; a cross-UE delivery therefore fails the tag check instead
  of looking like a legitimate echo. The hash covers the tag and the pattern;
  sequence gaps, duplicates, reordering and corruption are counted separately.
- The sender reports sent/received/loss/duplicate/out-of-order/corrupt,
  nearest-rank RTT p50/p95/p99, schedule drift, catch-up skips and its warmup
  packet count.
- `run` orchestrates one level: a unique echo port per level (the earlier PCAP
  zero-byte failure was a port still held by the previous level), a ready file
  and a process check, the warmup, a 60 s measured window, a bounded drain and
  an aggregate summary. The UL goodput uses the echo server's measured bytes
  minus the senders' warmup bytes; the DL goodput uses the senders' received
  bytes. TUN queue statistics and MemAvailable are recorded with the level.
- `capacity` repeats the sender at increasing per-UE rates for the capacity
  sweep. A sweep with loss is a result, not a lossless-gate failure.

### Calibrated lossless profile

The pilot used 1/2/4/8 UEs at 50 datagrams/s/UE (1372 bytes, about 0.55 Mbit/s
per UE) for 10 s, then 8 UEs for 60 s. Every pilot level and the 8×60 s level
reported sent == received, loss 0, duplicate 0, corrupt 0, out-of-order 0, with
UL and DL goodput equal to the offered 4.39 Mbit/s at 8 UEs. This is the paced
lossless baseline: 50 pps/UE, 1372 B, 60 s, all active UEs online while the
rest of the fleet stays registered.

The 512-UE run repeats the lossless levels at 8/16/32/64 UEs with the full 512
fleet online; its table is in the paced-concurrency final report.

## 3. Backpressure and queue observation

The 64-PDU DRB backpressure is preserved: the UE's TUN reader pauses at 64
unacknowledged DRB PDUs and resumes at 16. No queue was enlarged and no
backpressure was removed to make a test pass.

Observation points, never interchangeable:

| Observation | Source |
|---|---|
| TUN queue and drops | `ip -s link show <tun>` before/after a level |
| Outstanding DRB PDUs | the UE DRB runtime (the backpressure signal itself) |
| RLC AM transmissions/retransmissions | the UE DRB RLC counters |
| Per-UE UL/DL packet and byte counters | eNB user-plane statistics |
| Schedule drift | the paced sender |
| RTT | the paced sender's measured echoes |

A loopback or private-namespace number is simulator throughput, not RF and not
a live-EPC rate.

## 4. TCP full-duplex tool

The earlier 1 MB TCP failure was a tool defect: the client sent the whole payload
and only then read the echo, so both directions' socket buffers could fill and
deadlock. The paced client is a non-blocking poll loop that sends and receives in
16 KiB chunks concurrently, handles partial send/receive, half-closes after
the last send and reads until the echo is complete or a bounded timeout
expires. It reports sent/received bytes, the SHA-256 of both streams, duration
and application goodput.

Validated end to end through the production UE:

| Size | Result | SHA-256 |
|---:|---|---|
| 64 KiB | COMPLETE | equal |
| 256 KiB | COMPLETE | equal |
| 1 MiB | COMPLETE | equal |
| 4 MiB | COMPLETE | equal |

The 8-UE run measured 8.6–9.7 Mbit/s application goodput at these sizes; the
64 KB local-loopback test is the tool self-check. The tool has a
`sha256-selftest` mode with the `abc` vector.

## 5. PCAP capture preflight

`tools/lte-pcap-capture.py` captures representative UEs (1, 2, 64, 128, 256,
384, 512) on the S1-MME/S1-U veth, the PDN TUN, the S1-U UE veth, the Uu
loopback port and one representative UE TUN. It refuses to report evidence
unless:

- `tcpdump` exists, the evidence directory has at least 200 MB free and both
  network namespaces exist;
- the echo server has bound a unique port and written its ready file;
- every representative UE has a logged IP and its probe succeeds;
- every capture file is non-zero bytes **and** has a non-zero `tcpdump -r`
  packet count. A formally present but empty capture is a failure.

The capture summary records each file's interface, namespace, filter, byte
size, packet count and a decoded sample. The files stay under the git-ignored
`docs/history/evidence/` tree; no authentication material is captured or written.

## 6. Known limits

- The Uu is a loopback UDP envelope; the numbers are simulator throughput.
- The concurrent test does not establish RF capacity or live-EPC capacity.
- GUTI Reallocation, live ECM-IDLE/Service Request and S1 handover remain
  outside this work.
- The capacity sweep is exploratory; only the calibrated lossless profile is a
  gate.

## 7. Paced concurrency measured at 512

The 8-UE lossless profile, the TCP sizes and the PCAP capture pass. At 512
online UEs the same paced levels fail for a specific reason: the active UE
pauses its TUN reader at 75 outstanding DRB PDUs (one pause, 405,583 paused
turns) and never resumes. The eNB's main loop ticks every one of the 512 DRB
runtimes and every one of the 512 SRB contexts per elapsed millisecond; the
resulting per-context load starves the RLC AM STATUS/ACK that would drain the
one active window back below the 16-PDU resume watermark. The senders then
fill and overflow the kernel TUN queue, which is why the echo endpoint
receives nothing. This is a scheduling/ACK starvation at the 512-context tick
load, not a backpressure relaxation candidate: the fix is to tick only
entities with outstanding PDUs or recent activity, keeping the 64/16 watermarks
and RLC windows unchanged. `LTE_512_UE_SCALE_ACCEPTED` stays false until that
change is measured.

## 8. Activity-aware RLC scheduling

The eNB used to run `OnTick` on every DRB and every SRB runtime each elapsed
millisecond, about 1,024,000 ticks/s at 512 UEs. An idle entity's tick only
decrements zero timers, so 1,016 idle contexts were consuming the loop that
must produce the active window's RLC AM STATUS/ACK.

Activity-aware scheduling adds `NextTickIn`/`Tick(n)`/activity callbacks to the entity and bearer, and
a deadline multimap with generation/version lifetime to the eNB DRB scheduler
and the SRB runtime. Only entities with a finite deadline are enqueued. The
timers, windows, STATUS/ACK rules and the 64-PDU backpressure are unchanged; the
scheduler chooses when an entity is serviced, not what it does. Production uses
the monotonic clock; the deterministic tests pass an explicit clock.

Measured in the 8-UE live run: paced 1/2/4/8 and 8x60 s at 50 pps/UE returned
24,000/24,000 with zero loss/duplicate/corrupt, UL/DL 4.39 Mbit/s, TCP 64 KB to
4 MB SHA-256 equal, and three kill/release/reattach rounds passed.

At 512 online UEs the paced 8/16/32/64 levels still delivered 0. The first
active UEs' DRB RLC reached FAILED (`tx=435 retx=239 out-of-window=38 state=1`)
and their TUN readers stayed paused, while the eNB reported 132 of 196 uplink
packets and 128/256/384/512 single probes succeeded. The eNB-wide all-context
tick is gone; the remaining failure is in the per-UE RLC/queue and host path
under 512 UE processes, and it was the activity-aware scheduling work's open item.

## 9. Uu drain and idle-runtime fix

The Uu-drain traces show the Uu socket, not the RLC state machine, as the first
measured loss point: the 512 UE processes' 1 ms idle waits saturated the host,
the eNB was scheduled for only ~0.7% of a core, and its shared Uu socket
dropped 5,496 datagrams (`RcvbufErrors` +5,487) in the first seconds of the
paced window. STATUS/ACK loss then exhausted the eNB downlink RLC's `maxRetx`;
the shared entity state stopped uplink RX, and the UE's 64-PDU backpressure never
resumed.

- An idle UE (no running RLC timer, no outstanding PDU, no congestion, no
  recent TUN uplink, no pending procedure) waits 10 ms on Uu. A busy UE keeps
  the 1 ms bound. This is a wakeup budget, not a protocol timer.
- The UE advances its SRB and DRB RLCs through `AdvanceTo(nowMs)`, not a
  per-millisecond `Tick()` loop. An idle entity is not ticked; 512 idle UE
  processes no longer execute a no-op RLC tick 1,000 times a second each.
- `EnbMultiplexer::poll` counts Uu-dispatched frames as handled, so the bounded
  `DrainUserPlane` drains up to eight 64-frame batches instead of stopping at
  one.
- `UuNasTransport::Pump` continues its 64-receive drain only when the first
  receive delivered a frame (`UeSrb1Runtime::Pump` returns whether it did). The
  previous unconditional drain made every idle UE issue 64 empty non-blocking
  receives per turn, about 12,800 syscalls per second per process; at 512
  processes that was still a host-scale load after the 10 ms wait and the
  activity-aware RLC tick.
- A received STATUS retransmits at most two PDUs immediately; the peer's next
  STATUS repeats the remaining NACKs. This paces a large retransmission report
  over the existing 5 ms STATUS cadence instead of putting it on the shared Uu
  socket as one burst. Windows, timers, `maxRetx` and backpressure are
  unchanged.
- The AS cipher is part of the per-frame budget. The MME forwards
  EEA1/EIA1 (`enc=0x4000`) in the Initial Context Setup, so the eNB's
  `{EEA2, EEA1, EEA0}` allowlist selects EEA1/EIA1 even though the UE's Attach
  advertises EEA2. `perf` attributed 75.5% of eNB cycles to SNOW 3G's
  `MULxPOW`; `MULalpha`/`DIValpha` are now 256-entry tables evaluated once
  (TS 33.401 output identical, reference vector passes). At the 8-UE paced load
  the eNB CPU fell from 62% to 14%, and the 8-UE 8×60 s gate stayed lossless.
- The 64-PDU pause/resume, RLC windows, STATUS/poll timers and all protocol
  parameters are unchanged. The per-UE trace is opt-in and described in
  `docs/protocols/lte-rlc-am-forensics.md`.

## 10. Receive-path first loss

Per-sequence and per-socket evidence moved the residual loss out of RLC and
onto two receive queues. At 16 UEs the echo server dropped uplink datagrams
in its own receive queue because its single loop did one `recvfrom` per poll
and wrote the result file every 100 ms; `SO_RXQ_OVFL` matched the missing
sequences (64/122). The loop now drains up to 64 datagrams per poll and
writes the result once per second. At 64 UEs the eNB's S1-U receive queue
dropped 574 PDUs during the Uu start burst (16 packets drained per poll) and
the application lost 727 sequences, all downlink, while the echo received
all 208,000. `EnbMultiplexer::poll` now services S1-U before Uu and drains 64
packets per poll. The 64-UE level became 192,000/192,000 three times with
`s1u_drops=0`; the socket buffers, `rmem_max`, payload, rate, warmup, drain
and windows are unchanged. The 512 fleet then passed three consecutive
8/16/32/64 lossless sequences (12/12 levels, zero loss) with the echo and S1-U
drops at zero, plus TCP, PCAP, recovery, 512 Detach and cleanup; capacity was
lossless through 35.1 Mbps and reached the boundary at 70.2 Mbps. Record:
`docs/history/lte-512-ue-first-loss-analysis.md` and
`docs/history/lte-512-ue-first-loss-fixes.md`.
