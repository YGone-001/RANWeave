# 512-UE first-loss analysis

Date: 2026-11-30
Starting SHA: `79cd715` (`develop`)
Host: 6 cores, 7.7 GiB RAM, 4 GiB swap.
Evidence root: `docs/history/evidence/512-ue-first-loss/`.

## 1. Method

The drain and idle-backoff work counters gave the end-to-end position but not the first lost boundary.
the first-loss work adds, without changing the payload, rate, warmup, drain or window:

- **Sender per-socket evidence.** `tools/lte-paced-traffic.py send` enables
  `SO_RXQ_OVFL`, records `SO_RCVBUF`/`SO_SNDBUF`, the socket inode, send and
  receive errors, EAGAIN, the `/proc/net/udp` drop counter, monotonic
  timestamps for send/drain/first-last response, and the missing sequence
  ranges of the measured window.
- **Echo per-packet evidence.** `tools/lte-uu-traffic-probe udp-echo-server`
  parses the 12-byte probe header, records every received sequence per tag,
  enables `SO_RXQ_OVFL`, counts send/receive errors, samples the receive
  queue, and writes a bounded sequence trace (`<result>.seqs.json`).
- **Boundary sampling.** `tools/lte-r1c-host-sampler.py` records the eNB Uu
  and S1-U sockets (queue/drops), PSI and memory; `tools/lte-epc-socket-sampler.py`
  maps every UDP socket in `d10epc` to its PID/FD/command and records its
  queue and drops once per second.
- **Classification.** `tools/lte-r1c-first-loss.py` compares each sender's
  missing measured sequences with the echo server's received set. A sequence
  missing at the echo server was lost on the uplink before the echo point; a
  sequence the echo received but the sender never saw was lost after the echo.
- **PCAP.** `tools/lte-r1c-level-capture.py` captured Uu, both S1-U sides,
  the echo TUN and representative UE TUNs at `-s 256`.

No buffer, rate or window parameter was changed for the measurements.

## 2. 16 UE sample (uplink, echo socket)

Three consecutive instrumented 16-UE runs on the 512-UE fleet:

| Run | Sent | Received | Loss | UL before echo | DL after echo | Echo rx drops |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 48,000 | 48,000 | 0 | 0 | 0 | 0 |
| 2 | 48,000 | 47,934 | 66 | 64 | 2 | 64 |
| 3 | 48,000 | 47,877 | 123 | 122 | 1 | 122 |

The echo server's `SO_RXQ_OVFL` counter matched the uplink missing sequences
exactly (64 and 122). Every sender socket reported `proc_drops=0` and
`rxq_ovfl_drops=0`; the echo server had `send_errors=0`. The first missing
sequence was around 252–271, i.e. seconds after the measured window opened.

- First lost boundary: **the echo server's UDP receive queue**
  (`ECHO_SOCKET_DROP`), socket inode 64994959 (run 2) / 65002168 (run 3),
  PID 3836643 / 3837386, namespace `d10epc`, local `10.98.0.1:5620`.
- The echo server is a single thread: `poll(100 ms)` followed by **one**
  `recvfrom` per wakeup, plus a synchronous result-file write every 100 ms
  inside the packet loop. A scheduling or file-I/O stall of about 50–100 ms
  fills the 212,992-byte queue; the kernel then drops whole datagrams. The
  queue peak sampled was 1,372 bytes (one packet); the drop counter, not the
  queue sample, is the proof.

## 3. 64 UE sample (downlink, eNB S1-U socket)

A 64-UE run with the echo drain fixed and **no packet capture** (the final
gate condition):

| Item | Value |
|---|---|
| Sent / received / loss | 192,000 / 191,273 / 727 |
| Echo received | 208,000 of 208,000 (0 drops, 0 send errors) |
| UL before echo | 0 |
| DL after echo | 727 |
| Sender socket drops | 0 (all 64) |
| eNB S1-U drops in one sample | 466 |
| eNB S1-U queue peak | 161,280 bytes |
| Host CPU PSI max | 42.7% |
| First missing seq (UE 1) | 299, scheduled 1 s after the measured window opened |

The echo server received and echoed every packet; the loss is entirely
downlink. The S1-U PCAP contains exactly 128 GTP-U TEIDs (64 UEs × two
directions), 3,250 packets per TEID (250 warmup + 3,000 measured). The
TEID-to-UE mapping is visible in the inner IP, for example
`0x0000d56c 10.80.0.3 <-> 10.98.0.1`; the downlink direction is the
SGW-U to eNB path. A TEID count of 3,250 in the capture with a lower
application count proves the first loss is **after** the SGW-U/PGW-U send
and **at the eNB's S1-U receive socket**, whose 212,992-byte queue cannot be
grown past `rmem_max`.

- First lost boundary: **eNB S1-U receive queue** (`DOWNLINK_GTPU_DROP`),
  socket 10.97.0.2:2152 in `d10ue`, queue 161,280 bytes, 466 drops in the
  start second.
- The Uu socket also dropped 757 frames in that second; RLC recovered them.
  The S1-U drop is a PDCP PDU loss above RLC and is not recoverable.

## 4. 32 UE control sample

| Run | Sent | Received | Loss |
|---|---:|---:|---:|
| 32 UE | 96,000 | 96,000 | 0 |

The 32-UE level was lossless both before and after the fixes, with zero
eNB S1-U drops and zero echo drops. It is the control that the loss is a
load/startup boundary phenomenon, not a uniform rate error.

## 5. 64 UE startup burst

At the 64-UE start the host sampler recorded, in one sample:

- eNB Uu queue 38,784 bytes, **3,330 Uu drops**;
- eNB S1-U queue 32,256 bytes, **574 S1-U drops**;
- echo receive drops rising to 588 in the first two seconds (with capture
  and the unfixed echo); with the fixed echo and no capture the echo drops 0;
- CPU PSI rising from 14.8% to 46% over the level.

All 64 senders start together; the 64 Python sender processes and the UEs'
switch from idle to traffic create a short scheduling burst. The echo socket
and the eNB S1-U socket are both exposed because their queues are 212,992
bytes (about 150 probe packets, 47 ms at 3,200 pps). The Uu drops are
recovered by RLC; the echo and S1-U drops are not.

## 6. Minimal fixes and effect

The evidence localizes two fixable receive paths; no protocol, payload,
rate, warmup, drain or window parameter changed.

1. **Echo server loop** (`tools/lte-uu-traffic-probe.cpp`): drain up to 64
   datagrams per poll with `MSG_DONTWAIT` instead of one, and move the
   result-file write from 100 ms to 1 s. Result: 16-UE echo drops 64/122 -> 0
   and three consecutive 48,000/48,000 runs.
2. **eNB downlink priority** (`src/lte/enb/multiplexer.cpp`): service the
   S1-U socket before the Uu batch in every poll and drain 64 packets per
   poll instead of 16. Result at 64 UE: loss 727/1227/859 -> 234/206/84 after
   the priority change, and **0/0/0** after the bounded 64-packet budget.
   `s1u_drops=0` in all three runs; Uu drops (1,366–2,660) stayed RLC-recovered.

The socket buffers remain 212,992 bytes; `rmem_max` was not changed.

## 6a. The last 14 (final-acceptance round 1)

The first full 512 acceptance with the echo and S1-U fixes passed 8/16/32 and
all non-paced gates, then lost **14 of 192,000** at level 64. The classifier
put all 14 downlink after the echo (echo received all 208,000, zero echo
drops, sender sockets zero). The eNB S1-U socket recorded 14 drops in one
second at 42.8% CPU PSI; the first missing sequences were 2,660–2,687, about
48 s into the measured window. The 64-fleet validation had been lossless
(24% PSI); the 512-fleet context raises the host pressure with 448 idle UEs
and 64 Python senders. The sender was then changed to build 256 byte-identical
payload templates (the payload bytes, rate and window are unchanged), removing
the per-packet pattern/hash loop from 64 Python processes.

## 7. Evidence

- `docs/history/evidence/512-ue-first-loss/repro-16-run{1..6}/`
  (sender JSONs with `sock`/`missing`/`timeline`, echo `.seqs.json`,
  `.sock.jsonl`, first-loss JSON, host/EPC samplers, PCAP).
- `docs/history/evidence/512-ue-first-loss/level64-nocap-{1..3}/`
  (no-capture 64-UE samples before the S1-U fix).
- `docs/history/evidence/512-ue-first-loss/s1ufirst-64-{1..3}/` and
  `s1u64-{1..3}/` (after the priority and budget changes).
- `docs/history/evidence/512-ue-first-loss/repro-32-run1/`.
- PCAP: `repro-64-run2/pcap/s1u-epc.pcap` (28 MB, 104,000 packets) and
  `s1u-ue.pcap`, `uu.pcap`, `echo-tun.pcap`, `ue{1,2,16}-tun.pcap`.

## 8. Limits

The 16-UE pre-fix sample is from a fleet of 512 attached UEs; the 64-UE
samples are from the 512 fleet for the no-capture runs and from a 64-UE
fleet for the fix iteration (same eNB/EPC, lower idle load). The final
acceptance runs the 512 fleet. S1-U PCAP exposes TEIDs and inner UE IPs; the
Uu leg is ciphered PDCP and is not decrypted for this analysis.