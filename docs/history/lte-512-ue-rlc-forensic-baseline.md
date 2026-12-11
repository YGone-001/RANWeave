# 512-UE RLC forensic baseline

Date: 2026-11-27
Starting SHA: `bd70b78545d2e50bb8191b42461066b4194db335` (`develop`)
Host: 6 cores, 7.7 GiB RAM, 4 GiB swap. Isolated Open5GS only; the shared EPC was
not started, stopped or modified.

## 1. Reproduction

The production eNB and 512 production `lte-ue` processes were started in the
isolated `d10ue`/`d10epc` namespaces. The fleet reached:

```
STAGE 512: active=512 probe_ok=1024 probe_fail=0 mme_session=512
MemAvailable=3239MB SwapUsed=2936MB estimate=3.0MB/UE
```

This forensic reproduction used a 5-second retention, not the 600-second
acceptance window. The evidence directory is
`docs/history/evidence/512-ue-drain-backoff/`; the trace files are in `rlc/`,
the host and socket samples in `host/`, and the paced result in
`paced-trace/`.

Per-UE RLC/Uu tracing was enabled for UEs 1–8, 64, 128, 256, 384 and 512 with
a 60,000-event cap per side, a 4,096-event ring and `full` mode. The trace is
opt-in; it did not change any RLC parameter.

The paced gate was the activity-aware scheduling work profile: 8 active UEs (1–8), 50 pps/UE, 5 s warmup,
60 s measured window, 3 s drain, 1372-byte payload:

```
lossless level=8 pps=50.0/UE offered=4.4Mbps sent=24000 received=0
loss=24000 dup=0 corrupt=0 ul=0.0Mbps dl=0.0Mbps lossless=False
```

## 2. Per-UE RLC result

| UE | UL new | eNB accepted | missing | first missing | UE failed SN | eNB downlink failed SN | eNB DL tx/retx | UE tx/retx |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 195 | 132 | 63 | 132 | 131 | 130 | 169/38 | 252/57 |
| 2 | 199 | 135 | 64 | 134 | 134 | 120 | 168/36 | 243/44 |
| 3 | 176 | 140 | 36 | 138 | 138 | 110 | 170/39 | 1034/858 |
| 4 | 193 | 121 | 72 | 121 | 121 | 110 | 160/44 | 236/43 |
| 5 | 167 | 127 | 40 | 123 | 123 | 100 | 163/40 | 475/308 |
| 6 | 180 | 112 | 68 | 112 | 112 | 100 | 146/38 | 239/59 |
| 7 | 171 | 104 | 67 | 101 | 100 | 100 | 141/40 | 213/42 |
| 8 | 165 | 102 | 63 | 102 | 102 | 100 | 142/41 | 234/69 |

Every active UE failed in both directions. The eNB downlink RLC reached
`max-retx` on SN 100–130 after 36–44 retransmissions; the UE uplink RLC reached
`max-retx` on SN 100–138. UEs 64/128/256/384/512, which only received the
five-packet stage probes, completed with no missing SN; their probes are not a
sustained 50 pps comparison and are reported separately.

The eNB's downlink failure is the first hard failure for most UEs (UE 2/4/6 at
monotonic ns 1185852973–1185852975); the UE uplink failure follows or precedes
it by at most a few seconds. The eNB's entity is shared between directions:
once its downlink TX reaches `max-retx`, `state=FAILED` and `OnPdu` stops
accepting uplink. That is why the last 36–72 uplink PDUs never reach the eNB
after the first transport loss.

## 3. STATUS / ACK evidence

The traces show that the RLC state machine advanced correctly while frames
arrived:

The reproduction trace files were deduplicated by event sequence before these
counts: the eNB's failure-ring copy duplicated the tail of its event stream, and
the analyzer suppresses that copy.

- For UE 1, the eNB sent 95 STATUS PDUs and the UE saw 91; the UE sent 44 and
  the eNB saw 43. The last eNB ACK seen by the UE was 131; the last UE ACK seen
  by the eNB was 130. The eNB's downlink TX had SN 130 outstanding, retransmitted
  38 times, and failed. The one UE STATUS the eNB did not see is the ACK that
  would have released SN 130.
- For UE 2, the eNB sent 97 STATUS PDUs and the UE saw 97; the UE sent 54 and
  the eNB saw 48 (6 missing). The eNB's downlink TX failed on SN 120 with
  ACK_SN 120 outstanding; the UE had already delivered 132 downlink PDUs.
- For UE 4, the eNB sent 89 and the UE saw 89; the UE sent 51 and the eNB saw
  42 (9 missing). The eNB's downlink TX failed on SN 110.
- Across UEs 1–8, the eNB processed 35–48 UE STATUS PDUs while the UE sent
  40–55; the eNB's own STATUS PDUs were almost all seen by the UE. The missing
  frames are UE→eNB STATUS/ACK PDUs, not a failure to generate STATUS: both
  sides generated them and both sides processed the ones that arrived.

The first *measured* loss point in the paced window is therefore the eNB's Uu
receive queue, not an RLC window arithmetic error. The per-UE trace shows the
corresponding missing STATUS/ACKs; UE 7 also has a missing downlink SN 100, so
the Uu loss is not asserted to be one-directional. The early out-of-window
events at monotonic ns 1184260… are from the 512-UE attach stage probes, before
the paced window; they show the same Uu loss existed at low rate under the
512-process load, but only the sustained window turned it into `max-retx`.

## 4. Uu transport and socket evidence

The eNB's shared Uu socket is `127.0.0.1:47100`; its receive buffer is the host
default 212,992 bytes. During the reproduction:

- `Udp: RcvbufErrors` in `d10ue` increased by 5,487.
- The socket's own `/proc/net/udp` drop counter for port 47100 moved from
  2,158 at the first paced sample (12:18:07) to 5,496 at 12:18:20 and then
  stayed unchanged.
- At the first paced sample the socket receive queue already held 193,152
  bytes (≈91% of the buffer); by 12:18:20 it was drained to 0.
- `softnet_stat` dropped and time-squeeze counters did not increase; the loss
  is socket receive-buffer overflow, not interface/softirq loss.
- The eNB Uu endpoint counters at shutdown: `sent=50145 malformed=0 held=0
  released=0 pending-dropped=0 frames-received=899286 poll-batches=1361478`.
  `frames-received` includes the whole attach; the drops happened in the first
  seconds of the paced window.

The UE Uu sockets for ports 48001, 48002, 48008 and 48064 showed no drops and
empty receive queues. The loss point is the shared eNB socket.

## 5. Host scheduling evidence

The host sampler ran every second during the paced window:

- CPU PSI `some avg10` was 98.9–99.0%; memory and I/O PSI were 0.
- MemAvailable was 3,144–3,230 MB and SwapUsed 2,936 MB, flat; no memory
  pressure.
- The eNB process used 55 CPU ticks (0.55 s) over the 77 s window (≈0.7% of
  one core) and accumulated 32.9 s of runqueue wait (≈43% of the window).
- A representative UE used 3,051 CPU ticks over the 2,340 s reproduction
  (≈1.3% of one core); 512 such processes is ≈6.7 cores on a 6-core host.
  UE `majflt` was 0; the pressure is CPU wakeup/scheduling, not swap-in.
- Each UE called the RLC tick path about 1,000 times per second
  (`RLC tick statistics: calls≈2.35M` over the reproduction). That is the
  512,000 wakeups/s load behind the CPU PSI figure.

The eNB is not CPU-bound itself; it is *descheduled* by the 512 UE processes.
The Uu socket queue therefore fills in the first seconds of the paced window,
before the eNB can run its bounded drain.

## 6. Root cause

Classification: **Mixed, with a host-runtime primary cause and a transport
amplifier**.

1. **Primary — 512-process idle wakeup load.** Every UE waits 1 ms on its Uu
   socket even when it has no RLC timer, no outstanding PDU and no TUN uplink.
   At 512 UEs this is ≈512,000 wakeups/s, saturating the host (CPU PSI 99%) and
   leaving the eNB only ~0.7% CPU with ~43% runqueue wait.
2. **Transport — eNB Uu receive queue overflow.** The shared 212,992-byte Uu
   socket drops 5,496 datagrams in the first seconds of the paced window
   (RcvbufErrors +5,487). The dropped frames include UE STATUS/ACK PDUs.
3. **RLC consequence — shared FAILED state.** The eNB's downlink TX cannot get
   its last ACK, retransmits 36–44 times and fails. Because the eNB's DRB RLC
   uses one ACTIVE/FAILED state for both directions, `OnPdu` then stops
   accepting the UE's uplink; the UE's TX window cannot advance, backpressure
   remains paused, and the UE reaches `max-retx`.
4. **Secondary — drain accounting.** `EnbMultiplexer::poll()` did not count a
   Uu-only turn as handled, so `DrainUserPlane` stopped after one 64-frame
   batch. The deterministic `lte/enb-uu/uu-only` test failed before the fix
   (`poll=false`, `DrainUserPlane=0`, 65/129 frames drained) and passes after
   it.

This is not an SN arithmetic, ACK_SN or NACK-window error: the accepted SNs
advanced in order, and the STATUS/ACK frames that arrived were processed
correctly. The failure is loss of the frames that carry them.

## 7. Minimal fix applied

- A UE with no RLC timer, no outstanding PDU, no congestion and no recent TUN
  uplink waits 10 ms on the Uu socket instead of 1 ms. A busy UE keeps the
  1 ms bound, so active AM timers, backpressure and traffic latency are
  unchanged. The 512 idle processes' wakeup rate falls about tenfold.
- `EnbMultiplexer::poll()` now treats a Uu-only turn as progress. The bounded
  `DrainUserPlane` can drain up to eight 64-frame batches before the SCTP wait,
  so an initial burst is cleared instead of being left in the socket.
- No RLC window, SN, poll, STATUS, retransmission, the user-plane reliability work 64-PDU backpressure or
  memory-floor change was made.

## 8. Limits

- The reproduction used a 5-second retention, not the 600-second final
  acceptance window, and tracing was enabled for a bounded set of UEs.
- The 64/128/256/384/512 comparisons are five-packet stage probes; they show
  the failure is not a fixed UE-identity defect, but they are not a sustained
  50 pps run.
- The final 512 single/rotation/lossless gates, TCP, PCAP, recovery, 600 s
  stability and Detach are recorded in
  `docs/history/lte-512-ue-uu-drain-idle-backoff.md`; this baseline does not
  promote `LTE_512_UE_SCALE_ACCEPTED`.
- The Uu is the simulator's loopback envelope; no RF, live EPC path update or
  1 Gbps claim is made.
