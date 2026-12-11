# Isolated Open5GS multi-UE scale testing

The 512-UE scale environment is a private Open5GS instance, its own database and
address plan, and generated test subscribers. The shared laboratory EPC is out
of bounds for the scale work.

## 1. Isolation

- `d10epc` namespace: HSS, MME, SGW-C, SGW-U, SMF (PGW-C), PCRF and UPF, plus
  an isolated `mongod`. Internal 127.0.0.x, S1-MME/S1-U on `10.97.0.1`.
- `d10ue` namespace: the production eNB and production UE processes; a direct
  veth to `d10epc` (`10.99.0.2` / `10.97.0.1`).
- PDN: UPF `d10tun` `10.80.0.1/16`; the test endpoint is `10.98.0.1` in the
  EPC namespace.
- No existing interface or route is changed; the temporary namespace/veth/mongod
  are removed after the run. The shared EPC at 10.10.0.139 is not touched.

## 2. Subscribers

512 generated subscribers, IMSI `460029900000001`..`460029900000512`, APN
`cmnet`, IPv4, QCI 9, each with a generated K/OPc/AMF. The manifest is mode 600
outside Git and is never printed. They are inserted only into the isolated
`xcloud_d10` HSS database. No shared subscriber is created, changed or deleted.

## 3. Harness

`tools/lte-multi-ue-scale.py --subs <manifest> --target N --start M` starts the
production `lte-ue` in the UE namespace in batches, waits for
`DRB user plane configured`, adopts the assigned IPv4 and TUN, installs and
verifies the per-UE source policy route to the test endpoint, and runs per-UE
UDP echo probes. The 512-UE continuation replaced the single 9 MB/UE estimate
with an explicit host-memory model:

- 3.0 MB/UE host increment drives the gate; the 8.6 MiB process RSS is an
  observation only. At 512 UEs the measured sum PSS was 1.77 MB/UE and the
  cumulative host increment 1.96 MB/UE, so the 3.0 model is conservative.
- The floor is 512 MB `MemAvailable`, checked before and after every batch.
  Material `SwapUsed` growth (64 MB/batch), material paging (64 MB with
  positive `SwapUsed` growth), memory PSI (some 30 / full 5 avg10) and an
  EPC health failure each have their own auditable stop.
- The measured estimate is adopted only once the fleet is at least 128 UEs and
  only from the cumulative cost since the pre-fleet baseline (median of the
  recent stage samples). Below that, a 100 MB page-cache swing is several
  MB/UE of noise; one such sample once ratcheted the projection to 32.6 MB/UE.
- The one-second monitor records MemAvailable, MemFree, Cached, SwapUsed,
  SwapFree, pswpin/pswpout, memory PSI, UE and EPC RSS, UE and EPC PSS and the
  MME session gauge.
- A stale rule at a UE's priority is deleted before the new rule is installed;
  the rule and the test-endpoint route are then verified. A UE without them is
  a failed UE, not a silent probe failure.
- A started UE whose process exited is reported and stops the batch; duplicate
  starts are refused. Test UEs and long-lived daemons are started with
  `setsid` so a tool-shell process-group cleanup cannot kill them.
- The 40 unit tests in `tools/tests/` cover the prechecks, the floor, material
  and background swap, PSI transients, the measured-versus-RSS separation, the
  128-UE adoption rule, route verification and process reconciliation.

The eNB is the production `lte-enb` with the isolated EPC's MME/S1-U addresses
and the Uu loopback endpoint. The isolated EPC is the private Open5GS instance
described in §1–§2; the shared laboratory EPC is never its MME, SGW-U or PGW-U.

## 4. Measured result

On 2026-11-25 the isolated fleet reached **512 production UEs in one window**:
512 MME sessions, each UE with the default EPS bearer EBI 5, a DRB and its own
`10.80.x` PDN address. Every stage's 36/1372-byte probes returned zero loss and
zero corrupt (the 512 stage is 1024/1024); the final all-512 probe again
returned 1024/1024. The 10-minute retention window contains 95 one-second
samples, all at `mme_sessions=512`. Memory at 512: 4018 MB MemAvailable,
SwapUsed flat at about 2751 MB, 1.77 MB/UE PSS, 1.96 MB/UE cumulative host
increment. The production Detach then removed all 512 sessions and returned the
gauge to 0 with no UE process left.

The 60 s concurrent 8/16/32/64 test is **NOT PASS**. The probe clients are
un-paced UDP senders (200,000 × 36 bytes per UE); the UE TUN backpressure drops
the excess, and the echo endpoint received only 1.51% (8 UEs), 0.70% (16),
0.34% (32) and 0.004% (64). This is a queue-loss measurement, not a paced
capacity result, and it is not reported as a pass. The same-eNB reattach after
an abnormal UE exit remains **FAILED** (the UE reaches RRC_CONNECTED and then
times out waiting for the MME Attach signalling).

The real shared-EPC portion is separate: the owner-designated real subscribers
`460020000000401`–`656` reached 256 test sessions beside the owner's 4, with
zero-loss per-UE probes, and were removed through the production Detach. It is
not a 512 real-EPC claim. See
`docs/history/lte-512-ue-continuation-acceptance.md`.

## 5. Cleanup

The isolated UEs, eNB, EPC daemons, mongod, `d10tun`, veth pair, namespaces and
the per-UE policy rules/tables are test-owned and were stopped/removed after
the run: 0 UE processes, 0 MME sessions and no `d10epc`. The isolated
subscribers exist only in `xcloud_d10`; no row was written to the shared HSS
and no shared service was reconfigured.

The 256 real-EPC test sessions were removed through the production Detach; at
17:33 the shared MME/GTP-U/PFCP gauges were back to the owner's 4 sessions. At
17:38:48–17:38:54 the shared EPC's own logs record a graceful termination of its
seven daemons with those four sessions, during the owner's rebuild activity.
This work sent no signal to them and did not restart the EPC. A read-only
check at 21:09 found no MME process, no listener on 36412 and no metrics
endpoint: the shared EPC remains down after its owner's shutdown.

## 6. Paced concurrency and failure recovery (2026-11-26)

The 512-UE report's two failed items are addressed in the paced-concurrency work; the initial
numbers above remain the historical record.

- **Paced lossless concurrency.** `tools/lte-paced-traffic.py` sends at
  absolute monotonic deadlines with per-UE and aggregate rate limits, a warmup,
  a 60 s measured window and a bounded drain. The pilot (1/2/4/8 UEs at 50
  datagrams/s of 1372 B) and the 8-UE 60 s level reported sent == received,
  zero loss, zero duplicate, zero corrupt and zero out-of-order, with UL and DL
  goodput equal to the offered rate. The 8/16/32/64 levels run with the full
  512 UE fleet online; their table is in the paced-concurrency final report.
- **Unpaced stress is not a gate.** The initial unpaced blast is kept as
  `UNPACED_STRESS` and as queue-loss evidence only.
- **Same-eNB reattach.** The eNB detects a silent Uu peer after 10 s through the
  internal keepalive, sends a real S1AP UE Context Release Request
  (`radioNetwork/radio-connection-with-UE-lost`, 21), releases the access on the
  MME Command and Complete, and accepts the restarted UE on the same eNB. The
  MME retains the EPS session in ECM-IDLE; the new Attach replaces it. The 8-UE
  validation passed three complete rounds with the neighbours unaffected and
  the reattached UE answering its own UL/DL probe; the 512-UE run repeats it at
  full scale.
- **TCP full-duplex and PCAP preflight** are in
  `docs/performance/lte-multi-ue-user-plane.md`; the failure path is in
  `docs/architecture/lte-multi-ue-failure-isolation.md`.
- **Resources.** The 3.0 MB/UE host model, the 512 MB floor, the Swap/PSI stops
  and the 128-UE cumulative calibration are unchanged.
- The shared EPC is not used in this phase except for the already completed
  real-256 run recorded in the 512-UE continuation report; it was down after
  its owner's 17:38 shutdown and this phase does not restore it.

### Paced concurrency measured at 512 (2026-11-26)

- 512 attach, 512 EPS bearer/DRB/IP, per-stage 0-loss probes (512 stage
  1024/1024), 600 s at 512 sessions, a 512-fleet SIGKILL/reattach recovery
  (10.1 s detection, victim probe 0 loss) and a 512 production Detach to 0
  sessions all pass. PCAP captures are non-zero with 9,437 Uu frames.
- The paced 8/16/32/64 lossless gate does not pass at 512: the UE engages the
  the 64-PDU DRB backpressure at outstanding 75 and its TUN reader never resumes
  (`paused-turns=405583`), so the senders' datagrams are dropped in the kernel
  TUN queue. The eNB ticks all 512 DRB runtimes and all 512 SRB contexts every
  elapsed millisecond; that load starves the RLC AM STATUS/ACK path of the few
  active DRBs, so the outstanding window never falls to the 16-PDU resume
  watermark. The same profile passes with 8 UEs.
- `LTE_512_UE_SCALE_ACCEPTED` stays false. The next step is the targeted
  active-entity tick scheduling (skip idle DRBs/SRBs), with before/after data;
  no backpressure or window was relaxed to produce a number.
- The shared EPC is up with the owner's own sessions (`mme_session 4`,
  `enb_ue 2`); this phase did not touch it.

### Activity-aware scheduled concurrency (2026-11-26)

The eNB now schedules RLC entities by activity and deadline instead of ticking
all 512 DRB and 512 SRB contexts every elapsed millisecond (see the scheduler
audit and `docs/performance/lte-multi-ue-user-plane.md`). The 8-UE live run kept the paced-concurrency
lossless profile (50 pps/UE, 60 s, zero loss) and all TCP sizes. At 512 online
UEs the paced 8/16/32/64 levels still failed: the first active UEs' DRB RLC
reached FAILED (retx 239, out-of-window 38) with 64 outstanding, while the eNB
saw 132 of 196 uplink packets and later UEs' single probes passed. The 512
attach, retention, recovery, Detach and PCAP passed. The open item is the
per-UE RLC/queue and host path; the details are in
`docs/history/lte-512-ue-activity-aware-scheduler.md`.

### Uu drain and idle-runtime forensics (2026-11-27)

The activity-aware scheduling open item was reproduced with per-UE RLC/Uu tracing. The 512 UE
processes each waited 1 ms on the Uu socket even when idle, about 512,000
wakeups/s. CPU PSI was 99%; the eNB received about 0.7% of a core and spent
about 43% of the paced window in runqueue wait. Its shared 212,992-byte Uu
socket held 193,152 bytes at the first paced sample and dropped 5,496 datagrams
before draining; `Udp: RcvbufErrors` rose by 5,487. The dropped frames carried
UE STATUS/ACKs. The eNB's downlink RLC retransmitted its last unacknowledged SN
36–44 times and failed; the shared ACTIVE/FAILED state then stopped uplink RX,
the UE's TX window could not advance, and the 64-PDU DRB backpressure never resumed.
The Uu loss existed at low rate during the 512 attach stage probes as well.

The minimal fix is application-level: an idle UE waits 10 ms (active 1 ms),
`UuNasTransport`/`UeSrb1Runtime`/`DrbRuntime` advance the RLCs through
`AdvanceTo` so an idle entity is not ticked, `EnbMultiplexer::poll` counts
Uu-only progress so `DrainUserPlane` drains its bounded batch count, and a
received STATUS retransmits at most two PDUs before the peer's next STATUS
carries the rest. The first final 512 run still failed at 16/32/64
(38,157/48,000; 22,264/96,000) with 160,806 eNB Uu drops while every idle UE
issued 64 empty receives per turn; `UuNasTransport::Pump` now stops the drain
when the first receive delivered nothing, cutting an idle process from about
5,500–28,700 `poll` calls per second to one per idle wait. No RLC window, SN,
poll, STATUS, retransmission, backpressure or memory parameter changed; the
NACK pacing is a transport-scheduling choice, not a protocol relaxation. The
8-UE live regression passed TCP 64 KB–4 MB, paced 1/2/4/8, 8×60 s lossless
(24,000/24,000) and three kill/release/reattach rounds. A further 512 run
still failed at 16/32/64 with the eNB at 86–94% of a core; `perf` showed
75.5% of its cycles in SNOW 3G's `MULxPOW`, because the MME forwards
EEA1/EIA1 (`enc=0x4000`) and the allowlist selects EEA1. `MULalpha` and
`DIValpha` are now table-driven with identical TS 33.401 output (reference
vector passes), cutting the eNB CPU at the 8-UE paced load from 62% to 14%.
The 512 final gates are in the Uu-drain final report; `LTE_512_UE_SCALE_ACCEPTED`
follows that report. The final run with all four changes passed the 512
attach/600 s stability (1024/1024 probes), all seven single-UE gates, all six
rotating sets, TCP, PCAP, recovery and the 512-shot Detach. The paced levels
were 8: 24,000/24,000; 16: 47,914/48,000; 32: 96,000/96,000; 64:
191,805/192,000. Because 16 and 64 still lose a few packets uniformly across
their senders (and level 16 has no eNB Uu socket drop at all), the gate is
**PARTIAL** and `LTE_512_UE_SCALE_ACCEPTED` stays false. The capacity sweep is
NOT_EXECUTED by the existing policy.

### Residual loss attribution (2026-11-30)

`docs/history/lte-512-ue-first-loss-analysis.md` is the record.
Per-sequence sender/echo traces and per-socket counters placed the residual
loss at two receive queues, not at the RLC:

- 16 UE: the echo server's receive queue. Its single thread did one `recvfrom`
  per poll and a synchronous result write every 100 ms; `SO_RXQ_OVFL` matched
  the 64/122 uplink missing sequences exactly. Draining up to 64 datagrams per
  poll and writing the result once per second made three consecutive 16-UE
  runs 48,000/48,000.
- 64 UE: the eNB S1-U receive queue. The Uu burst starved the GTP-U socket at
  16 packets per poll; 574 PDUs were dropped and the application lost 727
  sequences, all downlink, while the echo received all 208,000. Servicing
  S1-U before Uu each poll and draining 64 packets per poll made three
  consecutive 64-UE runs 192,000/192,000 with `s1u_drops=0`.
  The socket buffers and `rmem_max` are unchanged; 50 pps/UE, 60 s, warmup,
  drain, payload and UE counts are unchanged. The final 512 acceptance passed the 512 attach with 1024/1024 probes and
  600 s stability, 7/7 single-UE gates, 6/6 rotating sets, three consecutive
  8/16/32/64 sequences (12/12 levels zero loss), TCP, PCAP, recovery, 512
  Detach and cleanup. Capacity was lossless through 8 x 400 pps (35.1 Mbps)
  and reached the boundary at 8 x 800 pps (70.2 Mbps; 15/128,000 in one sweep,
  0/128,000 in the sampled rerun). `LTE_512_UE_SCALE_ACCEPTED` is true;
  single-UE 1 Gbps remains part of the performance work. The final report is
  `docs/history/lte-512-ue-first-loss-fixes.md`.
