# User-plane baseline performance reproduction

Baseline `81e34a3a49220538d7c7c7f0823f3a8bd5789a71`, origin/develop identical,
origin/master `4f45e18` frozen, worktree clean.

This record reproduces the TUN end-to-end work sustained-UL stall on the unmodified the user-plane reliability work baseline
and names the first measurable boundary where data stops. No production code was
changed before this reproduction.

## 1. the TUN end-to-end work evidence reviewed

- `docs/history/evidence/tun-drb-end-to-end/traffic-summary.json`: the TUN end-to-end work acceptance PASS,
  PCAPs generated, iperf3 `ul_peak_mbps=76.5 last=0.00 dl=PARTIAL`.
- `iperf-ul-client.log`: 0–1 s 9.12 MB (76.5 Mbit/s), 1–2 s 5.62 MB
  (47.2 Mbit/s, 1 retransmit, Cwnd 1.41 KB), then 0 B for the rest.
- `iperf-ul-server.log`: server reads 6.50 MB in the first second, then 0.
- `ue.log`: `DRB user-plane statistics ... drops=177` in that run.
- `peer.result`/`sgw.result`: UL reached the SGW/Core TUN; the old TEID was
  retired at the restoration.

## 2. Reproduction (unmodified baseline)

A 30 s UL iperf3 run in the same three-process/two-namespace topology, with
`/proc/net/udp` sampled in both namespaces every second and `ss -tinm` sampled in
the UE namespace. Work directory: `/tmp/d8-repro`.

Result: the stall is reproducible and starts in the first two seconds.

| Observation | Value |
|---|---|
| iperf3 UL 0–1 s | 7.88 MB, 66.0 Mbit/s |
| iperf3 UL 1–2 s | 0 B, 2 retransmissions |
| iperf3 UL after 2 s | 0 B for the rest of the window |
| iperf3 server read | 6.50 MB in second 1, then 0 |
| UE DRB submit | `ul=4782/7158738` |
| UE RLC | `tx=5899 retx=1117 out-of-window=19` |
| eNB RLC | `transmissions=2632 retransmissions=27 dropped_out_of_window=197` |
| SGW UL | `ul_packets=4719 ul_bytes=7064238` |
| SGW DL (ACKs) | `dl_packets=2625 dl_bytes=136520` |
| **eNB Uu socket** | **`/proc/net/udp` drops = 947** (127.0.0.1:47100) |
| UE Uu socket | drops = 0 (127.0.0.1:47101) |
| UE TCP sender | `cwnd:1`, `unacked:275`, `lost:275`, `notsent:1437864`, `lastack` stale |
| iperf3 server | `select failed: Bad file descriptor` at ~54 s (after the stall) |

The eNB Uu socket's kernel drop counter is the direct evidence: the UL RLC PDUs
are lost inside the simulated Uu receive queue, not in the TCP endpoint. The UE
RLC retransmits 1,117 PDUs; the eNB reports 197 received out of window. The
retransmissions consume the same overflowing queue, so recovery cannot make
progress. The TCP sender's Cwnd collapses to one segment and the connection
stops carrying data; the server's `select` error at ~54 s is a consequence of
the stalled/aborted endpoint, not the first cause.

## 3. First root cause (UL)

The LTE RLC AM window is the standard 512 PDUs. The simulated Uu endpoint is a
single UDP socket whose default Linux receive buffer is about 208 KiB, roughly
140 frames of ~1.5 KiB. A 512-PDU window can therefore overrun the receiver by
about 3.6x. The UE reads up to 16 TUN packets per loop and submits them without
downstream pacing; the eNB's Uu drain is a bounded 16 frames per poll. A burst
larger than the socket queue is dropped by the kernel, the RLC sees gaps,
retransmits, and the retransmissions also overflow the queue.

This is a queue-budget mismatch between the RLC window and the simulated Uu
transport, not a TCP or DRB framing defect. The DL path in this run is not the
first limit: the UE Uu socket drops are zero and the SGW DL ACKs are sent, but
the TCP ACK stream stops because the UL data path it acknowledges has stalled.

## 4. DL iperf3

The TUN end-to-end work DL iperf3 connection never established. A separate DL reproduction is
required; the TUN end-to-end work PCAP and the user-plane reliability work UL run do not show a UE Uu receive drop, so the
DL failure must be attributed to the test endpoint/binding or the first
SYN/SYN-ACK handling, not inferred from the UL stall. It is investigated
independently in the user-plane reliability work work.

## 5. Work opened by this reproduction

1. A documented Uu transport queue budget: a bounded, opt-in receive buffer
   sized from the RLC window and MTU, verified with `getsockopt`, and a larger
   but still bounded Uu drain on both ends.
2. Per-stage packet/byte counters and categorized drop reasons in the UE DRB,
   eNB DRB/S1-U and SGW-U, with queue depth/high-watermark and send/receive
   errors.
3. TUN reader backpressure: pause reading at a high watermark and resume at a
   low watermark, with the kernel TUN queue as the last-resort bound.
4. RLC AM STATUS/poll and timer evidence under sustained load.
5. A dedicated DL reproduction (binding, Core TUN route, GTP-U downlink TEID,
   S1-U DL handler, eNB DRB, Uu DTCH, UE TUN writer).
6. The stable 30 s x3 UL/DL baseline, bidirectional and 60 s runs, and the
   production-process failure injections.

## Resolution

The per-second AM trace identified the stall as an RLC timer-cadence failure,
not a socket queue limit: the entity's timers are milliseconds but the UE ticked
them once per main-loop turn. The SRB completion condition, the early
reconfiguration handling and the DRB poll configuration were also wrong. The
fixes and the post-fix 3x30 s, 60 s and bidirectional baselines are in
`docs/history/lte-user-plane-reliability-backpressure.md` and
`docs/user-plane/lte-user-plane-stability.md`. The DL failure was not separately
reproduced before the fix (the TUN end-to-end work DL iperf3 never established); that remains
PARTIAL.
