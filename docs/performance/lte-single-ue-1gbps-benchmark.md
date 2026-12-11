# LTE single-UE throughput benchmark

This record contains the measured single-UE user-plane campaign against the
running Open5GS EPC. It is not a loopback or simulator-only number: the traffic
entered the production LTE UE TUN, crossed the simulated-radio link, the
production eNB, real S1-U GTP-U, the real SGW-U and PGW-U, and terminated at an
authorized PDN-side iperf3 server.

## 1. Test scope

| Item | Value |
|---|---|
| UE | IMSI 460020000000400, existing authorized record |
| UE address | 10.45.0.8/32 (assigned by the EPC) |
| eNB | production `lte-enb`, PLMN 460/02, TAC 1, eNB-ID 0x19D |
| EPC | xCloud Open5GS at 10.10.0.139 |
| PDN server | 10.45.0.1:5202 (the PGW-U PDN address) |
| APN | cmnet |
| Host | 6 vCPU Intel i5-9600K, 7.6 GiB RAM, Linux 6.17.0-35 |
| iperf3 | 3.16, client and server both installed locally |
| Socket buffers | `rmem_max`/`wmem_max` 212,992 B |
| UE TUN MTU | 1400 |

The server binds the PGW-U PDN address, but the UE TUN lives in a separate
network namespace. The only route from the client to the server is through the
TUN, so the traffic cannot take a host-local shortcut.

## 2. Route and path proof

In the UE namespace:

```text
10.45.0.0/16 dev p19e0 scope link
10.45.0.1 from 10.45.0.8 dev p19e0 uid 0
```

On the host, the return route to the UE is through the PGW-U PDN interface, not
a local UE route:

```text
10.45.0.8 dev ogstun src 10.45.0.1
```

The eNB log recorded the S1-U user-plane-ready event for 10.45.0.8, and the SMF
recorded the PGW session with IPv4 10.45.0.8. The UE log recorded the TUN name
and address, EPS registration, default bearer EBI 5/QCI 9 and user-plane active
state. A pilot ICMP exchange returned through the real S1-U path.

## 3. Baseline before optimization

The first measurements used the unmodified production loops.

| Profile | Result |
|---|---:|
| TCP uplink, 1 stream, 10 s | 8.5 Mbps received, 4 retransmits |
| TCP downlink, 1 stream, 5 s | 8.39 Mbps received |
| UDP uplink, 10 Mbps offered, 5 s | 3.2 Mbps received, 67.9% loss |
| UDP uplink, 100 Mbps offered, 5 s | 3.44 Mbps received, 97% loss |
| UDP downlink, 10 Mbps offered, 5 s | 10.0 Mbps received, 14.3% loss |

The packet rates identify the caps:

- 8.4 Mbps at 1360 B is about 772 packet/s, matching the eNB's 16 packets per
  20 ms SCTP wait (800 packet/s).
- 3.2 Mbps at 1350 B is about 300 packet/s, matching the UE's 16 TUN packets
  per 50 ms radio wait (320 packet/s).

Neither process was CPU-bound: the UE and eNB each used about 4–6% of one core
under the UDP load. The loss was event-loop scheduling, not link capacity.

## 4. Source-level cause and correction

The eNB main loop waited up to 20 ms in `SctpClient::receiveFor` before one
16-packet `EnbMultiplexer::poll(16, 16)`. The UE main loop read up to 16 TUN
packets, then waited up to 50 ms on the radio socket even when there was more
uplink data.

The correction is bounded and local:

- `EnbMultiplexer::poll` now reports whether it handled a radio or S1-U
  datagram. `DrainUserPlane` runs up to 8 non-empty batches per turn.
- While the drain was busy, the SCTP check is non-blocking; an idle turn keeps
  the 1 ms bounded wait. S1AP is still checked every turn.
- The UE uses `RadioReceiveTimeoutMs`: 0 when it just read an uplink TUN
  packet, 50 ms when registered and idle, 250 ms before registration.

The drain policy and the timeout selector have deterministic tests:
`lte/radio-scale: the bounded drain policy serves eight 16-frame batches`,
`lte/radio-scale: a busy user-plane turn does not sleep in SCTP`, and
`lte/ue: continuous uplink does not wait for a downlink`.

## 5. After the correction

| Profile | Result |
|---|---:|
| TCP uplink, 1 stream, 10 s | **813.0 Mbps** received, 1092 retransmits |
| TCP uplink, 4 streams, 10 s | **983.8 Mbps** received; best 1 s interval **999.71 Mbps**; mean including slow start 933.25 Mbps; 4900 retransmits |
| UDP uplink, 10 Mbps offered, 5 s | **10.0 Mbps, 0% loss, 0 eNB radio drops** |
| UDP uplink, 50 Mbps offered, 5 s | 50 Mbps offered, **18.6% loss** |
| UDP uplink, 100 Mbps offered, 5 s | 100 Mbps offered, **65.1% loss** |

The 4-stream result is the measured application-goodput peak for this session.
The aggregate over the 10 s interval is 983.8 Mbps; the best one-second interval
is 999.71 Mbps. Both are below the 1,000 Mbps boundary.

UDP remains burst-sensitive. At 50 and 100 Mbps the eNB radio socket's
`/proc/net/udp` drop counter rises while the UE and eNB use only a few percent
of CPU. The 212,992 B receive buffer is about 230 packets at this size; the
sender's burst exceeds it before the bounded drain catches up. This is a
`SOCKET_BUFFER_LIMIT` for UDP, separate from the fixed event-loop cap. TCP is
flow-controlled and does not show the same loss.

## 6. EPC charging quota

The subscriber's OCS balance is the hard limit on a long high-rate run:

```text
data_total      6,442,450,944 bytes
data_used       6,442,450,944 bytes
data_available  0
```

At 19:39:12 the SMF received a Gy final-unit action and removed the PDN session
(IPv4 10.45.0.8). A later cleanup Attach reached Gy result 4012
(`DIAMETER_CREDIT_LIMIT_REACHED`) and did not produce a usable PDN session.

A 60 s 1 Gbps application-goodput window needs about 7.5 GB. The 6.44 GB balance
cannot carry it even from an empty session. This is an EPC configuration limit,
not a RANWeave data-path limit. No subscriber, balance or tariff was modified.

## 7. Peak and sustained verdicts (quota-blocked run)

> The 256 GiB recovery run supersedes the quota-blocked verdicts in this
> section; its complete 60-second matrix is in section 11.

- **Peak:** `PERF_P1_PEAK_BELOW_TARGET`. The best measured one-second interval
  was 999.71 Mbps, just below the 1,000 Mbps boundary; the 10 s aggregate was
  983.8 Mbps.
- **Sustained:** `PERF_P1_SUSTAINED_NOT_MEASURED`. The 60 s steady-state window
  could not run because the OCS balance was exhausted; the 65 s matrix was
  interrupted when the session was removed.
- **Engineering:** `BLOCKED_EPC_CONFIGURATION`. The event-loop fix is measured
  and tested, but the mandatory sustained live gate cannot run against a
  6.44 GB per-session charging balance.

## 8. Cleanup and residuals

After the campaign:

- UE processes: 0.
- eNB processes: 0.
- Campaign TUN and network namespace: removed.
- MME eNB-UEs: 0.
- MME sessions: 0.
- SMF GTPv2/PFCP sessions: **1 residual** (IPv4 10.45.0.9) after the Gy 4012
  failure. The MME removed its session, but the SMF context remained. It was
  not cleared by restarting Open5GS, because that is not a cleanup substitute.
- No unrelated subscriber record or session was intentionally deleted.

The residual SMF context is a cleanup debt caused by the charging failure and
must be cleared by the EPC owner before the next high-rate campaign.

## 9. Reproducibility

The exact client command shape was:

```bash
ip netns exec p19e iperf3 -c 10.45.0.1 -B 10.45.0.8 -p 5202 -t 65 -O 5 -J
```

with `-R` for downlink and `-P 4` for four streams. UDP used
`-u -b <rate>M -l 1350`. The 10 s diagnostic runs used `-t 10 -O 2`.
Application throughput is decimal Mbps; S1-U wire rate is not substituted for
it. The iperf3 JSON, interface counters, drop counters and CPU samples remain
local and are not committed.

## 10. Remaining work

1. Restore the OCS data balance or authorize a subscriber/plan with at least a
   7.5 GB session budget, then run the 65 s four-stream matrix.
2. Clear the residual SMF context through the EPC owner's supported procedure.
3. If UDP at 50–100 Mbps matters, measure a controlled per-socket receive-buffer
   test or a paced UDP profile; do not change global sysctls by default.
4. Keep the 512-UE registration acceptance unchanged.

## 11. 256 GiB recovery and complete 60-second matrix

The owner replenished the subscriber's data allowance. The effective OCS state
was verified before load:

```text
data_total      274,877,906,944 bytes (256 GiB)
data_used        32,625,365,792 bytes after the campaign
data_available  237,957,573,856 bytes after the campaign
data_reserved                0 bytes
```

A new Gy reservation returned result code 2001 with granted units and no final
unit. The old residual SMF context (IPv4 10.45.0.9) was released by the
supported production Attach for the same IMSI; the new session used
10.45.0.27. No subscriber, tariff or balance was modified.

### 11.1 Four primary TCP profiles

Each profile was 65 s total with the first 5 s omitted; the 60 measured
one-second intervals are retained locally.

| Profile | Receiver goodput | Best 1 s | Worst 1 s | Retransmits |
|---|---:|---:|---:|---:|
| TCP uplink, 1 stream | 771.5 Mbps | 830.5 | 704.6 | 6,915 |
| TCP downlink, 1 stream | 562.5 Mbps | 606.1 | 530.6 | 2,803 |
| TCP uplink, 4 streams | **930.5 Mbps** | 962.6 | 757.1 | 34,903 |
| TCP downlink, 4 streams | 655.6 Mbps | 686.8 | 574.6 | 36,665 |
| TCP uplink, 4 streams, repeat | **941.4 Mbps** | 965.7 | 882.9 | 34,829 |

The sustained target is not met in any direction. The repeated uplink
four-stream mean is 940.6 Mbps; the two runs span 930.5–941.4 Mbps.

### 11.2 CPU and wire evidence

The EPC is the limiting subsystem at the four-stream uplink rate:

| Process | Average / maximum (% of one core) |
|---|---:|
| PGW-U / `upfd` | 89.2 / 91.0 |
| SGW-U / `sgwud` | ~80 / 85 |
| eNB | 77.0 / 79.0 |
| UE | 66.7 / 68.0 |
| iperf3 server | 33 |
| MME / SMF | 1 / 2 |

The eNB per-UE counters for the session measured 24,887,382,062 bytes and
20,986,849 packets uplink, and 12,032,868,778 bytes and 16,304,838 packets
downlink on S1-U. The UE TUN counters measured 16,209,207,664 bytes uplink and
11,880,146,183 bytes downlink. The S1-U/application ratio is therefore about
1.54 uplink and 1.01 downlink; uplink includes TCP retransmissions and GTP-U/
IP/UDP overhead, so it is not an application-goodput number. No eNB S1-U drop
was recorded.

### 11.3 Bounded UDP validation

| Offered | Delivered | Loss |
|---:|---:|---:|
| 10 Mbps uplink | 10.0 Mbps | 0% |
| 50 Mbps uplink | 30.36 Mbps | 39.28% |
| 10 Mbps downlink | 10.0 Mbps | 0% |
| 50 Mbps downlink | 50.0 Mbps | 0% |

The uplink 50 Mbps step exceeds the 10% loss limit, so no higher UDP rate was
attempted. The asymmetry is consistent with the eNB radio receive buffer on
the uplink path; downlink at 50 Mbps was loss-free.

### 11.4 Cleanup

The final state is the owner's pre-existing baseline:

```text
MME eNB-UEs            1
MME sessions           2
SMF GTPv2 / PFCP       2 / 2
eNB connections        1
campaign UE processes  0
campaign TUNs          0
```

The old 10.45.0.9 context is gone; no Open5GS restart was used.

### 11.5 Verdicts

- Peak: `PERF_P1_PEAK_BELOW_TARGET` — best observed 999.71 Mbps (earlier 10 s
  diagnostic); best in the 60 s repeat 965.73 Mbps.
- Sustained: `PERF_P1_SUSTAINED_BELOW_TARGET` — complete 60 s matrix, best
  four-stream uplink 941.35 Mbps.
- The remaining primary bottleneck is EPC PGW-U CPU, not the UE/eNB loop.
- Engineering acceptance is tied to the final report's cleanup and CI gates;
  the throughput objective itself remains below target.

## 12. Root-cause diagnostic and OCS reconciliation

### 12.1 The 4 GiB OCS offset

The 19-E-R campaign session usage record is 36,920,333,088 bytes. The balance
`data_used` ended at 32,625,365,792 bytes, exactly 4,294,967,296 bytes (2^32)
lower, while `data_available` moved by the full 36,920,333,088 bytes.

The quantum is a 2^32 field-level carry/aliasing artefact, and it is not fixed
to one field. After the earlier diagnostic the balance read `used
51,958,377,335, available 218,624,562,313`, which is `total - used - 2^32`: the
quantum had moved into `available` while `used` had become the exact sum of the
post-provisioning sessions. The current record reads `used 51,958,377,335,
available 222,919,529,609`, which is `total - used` with no quantum at all.
So the balance satisfies `total = used + available + reserved` at some
observation instants and not at others.

The external OCS code was not modified or restarted; the balance was not
repaired, and no balance write was made. Raw ledger records remain local.

The diagnostic's own usage is fully accounted for by the retained records and
does not reproduce the report's 19,070,850,679 figure. See section 13.2.

### 12.2 Per-second wire evidence

A bounded 8 s S1-U capture during each 60 s profile gives the missing
time-resolved series (GTP-U payload plus IPv4/UDP headers; link header excluded):

| Profile | Direction | Packet rate | S1-U wire rate | Application goodput |
|---|---:|---:|---:|---:|
| UL4 | uplink | 84,597–86,482 pps | 971.9–993.5 Mbps | 928.7 Mbps |
| UL4 | downlink ACKs | 39,001–40,244 pps | 27.6–28.4 Mbps | — |
| DL4 | downlink | 59,133–62,263 pps | 679.3–715.3 Mbps | 662.9 Mbps |
| DL4 | uplink ACKs | 24,205–25,534 pps | 17.1–18.1 Mbps | — |

The per-second S1-U/application ratio is about 1.05, not the 1.54 implied by
the older session totals. The 1.54 was a counter-boundary artifact: the eNB
session counter and the UE TUN counter did not cover the same interval. The
corrected evidence is the time-aligned capture.

### 12.3 Per-thread CPU

`pidstat -t` during the 60 s profiles:

| Process / thread | UL4 average / max | DL4 average / max |
|---|---:|---:|
| PGW-U thread 4040 | **89.8 / 90.0%** | 75.4 / — |
| SGW-U thread 3959 | 83.7 / — | 64.9 / — |
| LTE eNB | 76.0 / — | 50.9 / — |
| LTE UE | 67.0 / — | 44.1 / — |
| iperf3 client | 2.1 / — | 21 (earlier) |
| OCS / SMF | below 1–2% | below 1–2% |

PGW-U thread 4040 is system-heavy: 24.1% user, 65.7% system. The process is
not merely "busy"; one thread is at the one-core ceiling at the 929 Mbps
uplink plateau. The host endpoint control (4-stream iperf3 on loopback, no EPC)
reached 42.9 Gbps, so iperf3 and the host stack are not the endpoint limit.

### 12.4 Uplink conclusion

`PGWU_CPU_LIMIT_CONFIRMED` for the four-stream uplink path: one PGW-U thread
saturates at ~90% while the application plateaus at 929 Mbps; SGW-U/eNB/UE are
lower; the endpoint control and host CPU have headroom; retransmissions are
present (34,099 in the 60 s run). The S1-U wire is 972–993 Mbps, so the
application gap is headers/retransmissions, not missing packets.

### 12.5 Downlink conclusion

DL4 reached 662.9 Mbps with PGW-U at 75.4%, SGW-U 64.9%, eNB 50.9% and UE
44.1%; **no process was saturated**. The downlink root cause is
`BOTTLENECK_NOT_ESTABLISHED`. The UE radio socket recorded only 157 drops and
no TUN write failure, so buffer loss alone does not explain the 663 Mbps
plateau.

The one-frame-per-turn receive loop was the strongest source-level candidate at
the time. Section 13 records the controlled measurement that tested it: the loop
sustains 245,000-287,000 frames per second on one core against the 62,000 the
DL4 profile actually offers, so the receive path is excluded with at least 4.0x
headroom.
The remaining candidates are EPC-side.

The UDP anomaly remains a separate environment limit at the 212,992 B eNB
radio receive buffer. It is not used as the TCP explanation.

### 12.6 OCS/Gy behavior

The new 65 s UL4 profile added 819 usage records; DL4 added 590. With 10 MiB
grants this is about 12.6 CCR-Update events per second at 929 Mbps. OCS and SMF
CPU stayed below 1–2% in the same samples; the 10 MiB grant size is a protocol
design cost, not the measured packet-path bottleneck. Per-request CCA latency
was not available from the retained logs and is `NOT_MEASURED`.

The campaign ended with the owner's six sessions, two eNB-UEs and one eNB
untouched; no campaign UE, TUN or process remained. The fixed 4 GiB balance
offset remains for the EPC owner to reconcile; no write was made.

## 13. Downlink receive path: controlled measurement

### 13.1 The one-frame hypothesis

The production UE takes one simulated-radio datagram per main-loop turn. The
controlled experiment in `docs/performance/lte-downlink-receive-performance.md` runs that
loop (Variant A) against a bounded drain (Variant B) over real loopback UDP with
the production codec, validator and TUN writer.

| Load | Variant A | Variant B (8) |
|---|---:|---:|
| 62,000 pps, 10 s | 60,794-61,895 fps, 28.2-32.0% CPU | 61,373-61,904 fps, 21.1-25.2% CPU |
| 200,000 pps, 5 s | 160,553-161,815 fps, 57.8-60.4% | 190,796-193,664 fps, 54.4-56.4% |
| ceiling, one core | 244,814-287,274 fps | 338,272-398,063 fps |

The accepted DL4 profile offers 59,133-62,263 pps. Variant A therefore has
**at least 4.0x headroom** at the operating point and delivers every offered
datagram at about 30% of one core. The hypothesis is rejected as a throughput
limit. The bounded drain lowers receive CPU by 22% and raises the ceiling 1.38x,
which is a per-turn cost being amortised, not a bottleneck being removed.

No production receive-loop change was made: the isolated experiment did not
establish a scheduling restriction, which is the condition the work order sets.
The applied-effect measurement is retained in
`docs/performance/lte-downlink-receive-performance.md` for a later phase.

### 13.2 Diagnostic usage reconciliation

Session `;130` (the earlier diagnostic) recorded `used_total 15,038,044,247`,
which its 1,435 usage records reproduce exactly. The ledger's `data_used` moved
by 19,333,011,543 = 15,038,044,247 + 2^32, so the account-level movement is the
session plus the deferred quantum. The current `data_used 51,958,377,335` is
exactly the sum of the four post-provisioning sessions.

The report's 19,070,850,679 figure is not reproducible from the retained
records; the difference from the session record is 4,032,806,432. The
work order's 262,160,864 residual follows from that figure, not from the ledger.
Status: `OCS_DIAGNOSTIC_USAGE_DELTA_UNRESOLVED`. No record was modified.

### 13.3 Verdict after the first receive-path measurement

- Downlink bottleneck: `DOWNLINK_BOTTLENECK_NOT_ESTABLISHED`; the UE receive
  path is excluded, and the remaining candidates are EPC-side.
- PERF-P1 peak and sustained remain below target in both directions.
- PERF-P2 remains `REAL_512_UE_ACCEPTED`.
- No live throughput run was executed in this phase.

Section 13.4 records the later real-EPC diagnostic that supersedes this
provisional classification.

### 13.4 EPC downlink diagnostic and the real limit

The downlink attribution measured the real EPC downlink path with per-flow TCP state on both
ends and per-socket UDP accounting. The path under test:

```text
iperf3 server 10.45.0.1 (host namespace, ogstun)
  -> PGW-U (upfd, 127.0.0.7:2152)
  -> SGW-U (sgwud, 10.10.0.139:2152)
  -> LTE eNB S1-U (127.0.0.5:2152)
  -> simulated radio (127.0.0.1:32000)
  -> LTE UE TUN p19fc0 (moved into netns p19fc, 10.45.0.x/32)
  -> iperf3 client -R in that namespace
```

The client ran inside the UE's network namespace, so its only route is the TUN,
and a bounded `tcpdump` on `udp port 2152` confirmed the GTP-U exchange on the
S1-U at the same time. No host-local shortcut was used.

Four 65 s / 60 s DL4 profiles were run. The first three used the production
socket buffers; the fourth is a counterfactual that raised the two
RANWeave-owned receive buffers. Nothing was committed from the counterfactual.

| Run | S1-U / UE radio SO_RCVBUF | Receiver goodput | Retransmits | UDP drops eNB / UE / SGW-U |
|---|---|---:|---:|---|
| 1 | default 212,992 | 298.56 Mbps | 18,908 | not per-socket sampled |
| 2 | default 212,992 | 537.86 Mbps | 29,894 | +27,963 / +3,345 / +1,071 |
| 3 | 425,984 / 212,992 | 411.12 Mbps | 29,971 | +51 / +27,262 / +7,096 |
| 4 | 425,984 / 425,984 | **762.64 Mbps** | 40,924 | +1,392 / +2,185 / +41,364 |

Reference from the earlier diagnostic: 662.93 Mbps. It was not reproduced by runs 1-3: the same
production configuration produced 298-538 Mbps in this session. The plateau is
not a stable property of the configuration; it is the result of where the first
UDP receive buffer overflows.

**What the TCP state shows.** At the 538 Mbps plateau the sender's per-flow
`cwnd` was 15-23 segments (20-31 KB) with `ssthresh` 14-23, `rwnd_limited`
0.0-7.7%, and `snd_wnd` 350-700 KB. Throughput per flow equals
`cwnd x 1348 / rtt` to within a few percent. The receiver's window is at least
ten times the in-flight requirement, so the flow is **congestion-window
limited, not receive-window limited**.

**What the loss is.** `TcpRetransSegs` in each run matched the sum of the
per-socket UDP drops within a few percent, and every drop the kernel counted was
a `UdpRcvbufErrors` on a forwarding socket, not an interface error and not an IP
drop. The first and largest loss point in the production configuration is the
eNB S1-U socket. When that buffer is doubled, the loss moves to the UE radio
socket and goodput does not improve (411 Mbps). When both are doubled, the loss
moves to the SGW-U socket and goodput rises to 762.64 Mbps, the best downlink
result measured in this project.

**The counterfactual boundary.** `net.core.rmem_max` is 212,992 on this host, so
a 4 MiB request is capped at 425,984 bytes (2x). A larger buffer needs
`rmem_max` raised, which is a host setting, not a RANWeave one, and Open5GS's
own sockets are capped by the same value. That is why the loss relocates
instead of disappearing.

**The BDP.** Per-flow requirement at 1 Gbps with the observed 2.3-3.4 ms RTT is
`125e6/4 x 0.0027 = 84 KB` (62 segments). At 763 Mbps the sender held 46-62
segments per flow, which is exactly the requirement for that rate, and the
receiver advertised 523-547 KB. To reach 1 Gbps the sender needs about 62
segments per flow with **no loss events**, which a 1% loss rate does not allow.

**CPU as throughput rises.** At 538 Mbps: SGW-U 23-29%, PGW-U 28-39%, eNB
18-26%, UE 15-22%. At 763 Mbps: SGW-U 65-74%, PGW-U 77-87%. The PGW-U thread
approaches the same one-core ceiling that the uplink already shows, so once the
loss is removed the PGW-U per-packet cost becomes the next wall.

### 13.5 Verdict

- Downlink root cause: `TCP_CWND_LIMIT_CONFIRMED`, driven by UDP receive-buffer
  loss at the chain's narrowest socket.
- Receive window: `TCP_WINDOW_NOT_LIMITING`.
- First loss point in the production configuration: the eNB S1-U socket; with
  RANWeave's buffers enlarged, the SGW-U socket.
- The earlier receive-loop conclusion is unchanged and is not contradicted:
  the loop is not the limit, the buffers ahead of it are.
- PERF-P1 peak and sustained remain below target in both directions.
- PERF-P2 remains `REAL_512_UE_ACCEPTED`.

## 14. Opt-in receive buffers

The two RANWeave-owned sockets that lose downlink packets now accept an explicit
receive-buffer setting: `s1u.receiveBufferBytes` on the eNB and
`enbLink.receiveBufferBytes` on the UE. Both are optional; absent means no
system call and the historical socket. A request that the kernel caps is refused
with the requested and effective values instead of being reported as applied.

The design, the readback rules, the memory scaling and the isolated socket
measurement are in `docs/performance/lte-udp-receive-buffer-tuning.md`.

On this host `net.core.rmem_max` is 212,992, so the largest request that can be
applied is 212,992 bytes of usable budget (reported as 425,984 by
`getsockopt`). The 4 MiB budget the downlink-attribution counterfactual used is not attainable
here without a host change that this phase is not authorized to make.

## 15. Real-EPC re-acceptance

Authorized in the authorized buffer experiments as three separate approvals: a temporary host sysctl
change, an Open5GS restart, and one bounded DL4 A/B. The results are in
section 16.

## 16. Coordinated receive-buffer DL4 campaign

Setup: the host was temporarily given `net.core.rmem_max=8388608` and
`net.core.rmem_default=4194304`, and `sgwud` and `upfd` were restarted so their
GTP-U sockets were created with the new default. Both EPC sockets then
reported `rb4194304`. The UE and the eNB were started twice: once with no
receive-buffer field (run A) and once with `receiveBufferBytes: 4194304` on
both (run B), which reads back as `rb8388608` on those two sockets.

| Run | eNB S1-U | UE radio | SGW-U | PGW-U | DL4 goodput | Retransmits | UDP drops (any hop) |
|---|---|---|---|---|---:|---:|---:|
| Downlink-attribution baseline | 212,992 | 212,992 | 212,992 | 212,992 | 298.56 / 537.86 Mbps | 18,908 / 29,894 | 27,963 / 3,345 / 1,071 |
| A: host default | 4,194,304 | 4,194,304 | 4,194,304 | 4,194,304 | **871.95 Mbps** | 3,473 | **0** |
| B: A + explicit 4 MiB | 8,388,608 | 8,388,608 | 4,194,304 | 4,194,304 | **865.35 Mbps** | 3,449 | **0** |

Both runs used four TCP streams, 65 s total and a 60 s measured window, the
same device path and the same endpoint. Each run created its own EPS session
and was detached afterwards; the EPC returned to zero sessions both times.

**What moved the number was the host default, not the per-socket option.** Run
A had no buffer field at all and still reached 872 Mbps, because every socket
it created inherited 4 MiB from `rmem_default`. Run B doubled the two
RANWeave sockets to 8 MiB and changed nothing measurable (865 Mbps, inside the
run-to-run spread). The option is verified and correct; it simply was not the
remaining constraint once the whole chain had 4 MiB.

**The loss chain is resolved at the socket level.** With 4 MiB everywhere no
socket dropped a single datagram in either run (`UdpRcvbufErrors` +0,
per-socket `d` counters unchanged at the eNB S1-U, the UE radio, the SGW-U and
the PGW-U), and TCP retransmissions fell from 18,908-29,894 to about 3,450.

**The next limit is PGW-U CPU.** Per-thread averages over the 60 s window:
PGW-U 92.3% (A) / 91.1% (B), maximum 98-99%; SGW-U 79.7 / 77.3%; eNB 67.2 /
65.3%; UE 57.8 / 55.6%; iperf3 server 2.1. The sender held `cwnd` 108 (A) and
104 (B) segments at a 6.1 ms RTT, and was `rwnd_limited` for 5-12 ms out of 39 s,
so the receiver window was not the brake. S1-U wire samples were 780-838 Mbps
in one direction against 870 Mbps of application goodput, a ratio of about
1.04.

Verdicts: `SOCKET_BUFFER_CONFIGURATION_ACCEPTED`, `LOSS_CHAIN_RESOLVED`,
`PERF_P1_DL_SUSTAINED_BELOW_TARGET` (871.95 Mbps best sustained, 907.24 Mbps best one
second). The 1 Gbps target now needs the PGW-U thread, not a buffer.

The host change was rolled back after the campaign: `rmem_max` and
`rmem_default` are 212,992 again, and `sgwud`/`upfd` were restarted once more so
their sockets report `rb212992`. No sysctl was persisted.

The downlink result is therefore `PERF_P1_DL_SUSTAINED_BELOW_TARGET` at 871.95 Mbps
on a tuned host, with no buffer loss left to recover. What remains is the PGW-U
per-thread cost, which is the same external workstream as the uplink.

### 16.1 Release-build EPC

The installed Open5GS was configured with `buildtype=debug` and
`optimization=0`, so every user-plane packet was processed by `-O0` code. It was
rebuilt from the same source with `-Dbuildtype=release` (verified: `-O3`, no `-g`)
and all daemons were restarted. The same DL4 profile was then run under the
same host buffers:

| EPC build | Receiver goodput | Best 1 s | Retransmits | PGW-U CPU | UDP drops |
|---|---:|---:|---:|---:|---:|
| debug, `-O0` | 871.95 Mbps | 907.24 | 3,473 | 92.3% / 99% | 0 |
| release, `-O3` | **947.24 Mbps** | **985.66** | 3,309 | 92.2% / 99% | 0 |

The rebuild is worth **+75 Mbps (+8.6%)** and nothing else changed: still zero
drops at all four hops, still four streams, same 60 s window, sender `cwnd` 105
segments at a 5.37 ms RTT and receive-window limited for 2 ms out of 39 s.

PGW-U stays at the one-core ceiling. The rebuild did not move the wall; it
moved more packets through the same 92% of a core, which is what a cheaper
per-packet path looks like when the process is the limit. The 1 Gbps target is
therefore still `PERF_P1_DL_SUSTAINED_BELOW_TARGET` (947.24 Mbps sustained, 985.66
Mbps best second) and the remaining gap is PGW-U capacity, not buffers, not
the EPC build, and not RANWeave.

### 16.2 Where the PGW-U thread actually spends its time

A bounded profile of the running `upfd` under the same DL4 load (perf record,
999 Hz, about 940 Mbps, 4,815 samples; perf stat over 8 s) attributes the thread
almost entirely to the kernel side of two system calls per packet:

| Path | Share of samples |
|---|---:|
| `sendto` (GTP-U toward the SGW-U) | 44.7% |
| `write` (TUN, uplink toward the data network) | 17.8% |
| `read` (TUN, downlink from the data network) | 7.2% |
| `epoll_wait` | 3.4% |
| `recvfrom` (GTP-U from the SGW-U) | 1.9% |
| **syscall path total** | **~75%** |
| `inet_ntop` from the per-packet log arguments | ~2-3% |
| libogscore (allocator, talloc) | 4.9% |
| libogspfcp + libogsgtp + upfd logic | ~4% |

`perf stat` over the same window: 26.5 G instructions in 8 s at IPC 1.06,
59.3 M cache misses (2.77%), 53.6 M branch misses (1.12%), 3,739 context
switches. That is roughly 30,000 instructions per forwarded packet, of which the
GTP header parse, the UE-IP hash lookup and the PDR rule match are a small
minority.

Three consequences:

- **Batching is the only change with a large expected effect.** The user-space
  forwarding logic is ~4% of the thread; syscall entry/exit and the kernel's own
  UDP, route and netfilter work per packet are ~75%. Reading or sending more than
  one datagram per syscall attacks the part that actually costs.
- **The GTP parser is not the problem**, and neither is the session lookup: both
  are fractions of a percent, which matches the static reading of the code.
- **Two small, safe items exist.** The per-packet log arguments call `inet_ntop`
  even when the trace level is filtered (~2-3%), and the kernel spends ~1.9% in
  `ipt_do_table`, i.e. a netfilter rule on this path; both are removable without
  touching protocol behaviour.

The packet-buffer allocator is not the hot spot it looked like statically: talloc
itself is 0.5%, and the zeroing it performs shows up as `memset` at 3.9%, second
only to the syscall path. Multi-worker scaling would multiply syscall capacity
across cores but needs TEID partitioning, per-worker sockets and a shared-TUN
design, so it is an architecture phase rather than a tuning step.

### 16.3 What batching can and cannot remove

The 75% syscall share is not 75% of removable overhead. Splitting each syscall
subtree into its entry/exit part and its kernel work gives a much smaller
addressable fraction:

| Syscall | Total | Kernel work | Entry/exit only |
|---|---:|---:|---:|
| `sendto` | 44.73% | 42.52% (`udp_sendmsg` -> `ip_output` -> `dev_queue_xmit` -> softirq) | **2.21%** |
| TUN `write` | 17.84% | ~17.7% | ~0.1% |
| TUN `read` | 7.24% | 7.17% | **0.07%** |
| `epoll_wait` | 3.38% | 2.98% | **0.40%** |
| `recvfrom` | 1.93% | ~1.85% | ~0.1% |

So `sendmmsg` can remove about **2.2%**, and the whole batching family about
**2.8%** of the PGW-U thread. The kernel still has to parse, route and deliver
every packet; only the per-call boundary goes away. That is an honest ceiling of
roughly 25-30 Mbps at the 947 Mbps operating point, which is why the phase did
not implement it: the cost was a change in a shared library (`libogspfcp`,
also linked by the SGW-U) for an effect inside the run-to-run variance of the
measurement.

`recvmmsg` was ruled out for the same reason plus a structural one: the
downlink path reads the **TUN**, not a socket, and `recvmmsg` cannot be applied
to a TUN character device. Only the uplink GTP-U receive is a socket (1.93%
total, ~0.1% entry/exit). A bounded TUN drain loop would reduce epoll wakeups,
not `read` syscalls, and the whole `epoll_wait` share is 3.38%.

**Implemented instead, and not yet deployed:** the per-packet trace in
`_gtpv1_u_recv_cb` formats the peer address with `OGS_ADDR()`, which runs
`inet_ntop` on every GTP-U packet even when the trace level is filtered, because
C evaluates the arguments before the call. The change guards that one call with
a level test (`ogs_log_get_domain_level(OGS_LOG_DOMAIN) >= OGS_LOG_TRACE`), in
`src/upf/gtp-path.c` only. It is UPF-local: no shared library changes, so a
future deployment would restart `upfd` alone. Its expected effect is the
2-3% that the profile attributed to `__printf_buffer`, and it is unmeasured
because four protected EPS sessions blocked the restart.

Open5GS source at the time of the change: `7df8ada9dcc0e232e63103f7f87186d37a472c1f`,
release build, `-O3`, GCC 13.3.0.

### 16.4 Lazy logging: deployed A/B

The one change left open by the lazy-logging work was deployed in a maintenance window on
2026-11-17, under explicit authorization and without waiting for the owner
sessions, and measured against the original binary in an **interleaved** sequence `old / new / old / new / old /
new`, so that any drift on the host is shared by both arms instead of landing
on one of them.

Method, identical for all six runs: `iperf3` 3.16, four TCP streams downlink,
`-t 20 -O 5 -R -P 4`, and the same campaign UE configuration. The receive
budget was held constant: `net.core.rmem_default` was temporarily 4,194,304, so
every restart - original or guarded - recreated its GTP-U socket at 4 MiB, and
`ss` at the start of each run confirms `rb4194304` on the eNB S1-U, UE radio,
SGW-U and PGW-U sockets. Without that, a restart would have changed the buffer
budget and the A/B would have measured the buffer rather than the patch.
`perf stat` sampled the `upfd` thread for 8 s inside the steady-state window,
`pidstat -t` recorded per-thread CPU, and a 1 Hz reader sampled
`/proc/net/udp` for those sockets. The swap was a
`kill -TERM` / `cp` / restart of `upfd` alone, and `/proc/<pid>/exe` was
hashed after every restart, so each run is tied to the binary it actually ran:

| Binary | sha256 (first 16) |
|---|---|
| original `upfd` (as installed) | `94b4347913122ceb` |
| `upfd` with the trace guard | `ae0849829b7cf8de` |

| Run | Binary | Goodput | Interval mean | Worst second | Retransmits | Cycles/s | Instr/s | IPC | bits/cycle | upfd CPU |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `base` | original | 917.72 | 907.80 | 728.42 | 1,165 | 3.055 G | 3.239 G | 1.060 | 300.4 | 91.2% |
| `post` | guarded | 919.86 | 919.52 | 885.73 | 1,113 | 3.123 G | 3.213 G | 1.029 | 294.6 | 94.6% |
| `base2` | original | 922.01 | 913.06 | 524.26 | 1,375 | 3.130 G | 3.272 G | 1.045 | 294.6 | 95.5% |
| `post2` | guarded | 919.51 | 921.68 | 911.22 | 861 | 3.183 G | 3.275 G | 1.029 | 288.9 | 96.1% |
| `base3` | original | 895.69 | 885.45 | 388.28 | 972 | 3.143 G | 3.348 G | 1.065 | 285.0 | 94.2% |
| `post3` | guarded | 913.57 | 911.86 | 858.79 | 1,006 | 3.153 G | 3.258 G | 1.034 | 289.8 | 95.8% |

Goodput is the `end` summary of the measured window; `perf stat` counters are
divided by the elapsed time of that sample. The sampler recorded **zero UDP
drops at all five sampled sockets in all six runs** (26 samples each), so no arm lost
traffic and the comparison is not biased by a buffer event.

**Result: no resolvable effect.** The two arms differ by less than the spread of
one arm:

- goodput median 917.72 (original, range 895.69-922.01) against 919.51
  (guarded, range 913.57-919.86). The patched arm's median is 1.8 Mbps higher,
  while two runs of the *same* original binary differ by 26.3 Mbps, i.e. 2.9%;
- the same holds for the per-second series: the worst second in the original
  arm (388.28) is far below anything in the guarded arm, but the original arm
  also produced the best overall run;
- the thread is saturated (91-96% of a core), so cycles per second is set by
  the CPU rather than by the work: it stayed at 3.05-3.18 G in both arms, and
  the useful ratio, goodput per cycle, is 294.6 bits/cycle (original median)
  against 289.8 (guarded median) - lower, not higher;
- instructions per second moved from 3.272 G to 3.258 G (-0.4%), inside the
  3.3% spread between the two identical-binary runs, and its only stable
  correlate is the IPC drop (1.060 -> 1.029), which is a property of the code
  layout, not of the amount of work.

The profile's 2-3% estimate for `__printf_buffer` therefore does **not** survive
into end-to-end throughput at this operating point: the estimate was of samples
in a gated-off path, and the arithmetic cost per packet is smaller than the
campaign's 2.9% resolution. With the thread already at 95% of a core, a 1-2%
instruction reduction would not translate into goodput without a matching
reduction in the kernel share, which this change does not touch.

Consequence: the guard stays in `a local artifacts directory ` as a vetted patch, and
the installed binary was restored to the original `94b4347913122ceb` after the
campaign (`/proc/<pid>/exe` re-hashed). A local fork of a third-party daemon that
buys nothing measurable is a maintenance cost, not an optimization. The host
sysctls were returned to their baseline (`rmem_max = rmem_default = 212992`);
the running GTP-U sockets keep the 4 MiB they were created with, which is the
documented consequence in `docs/performance/lte-udp-receive-buffer-tuning.md` section 8.

### 16.5 Uplink: the direction the change is actually on

`_gtpv1_u_recv_cb` is the **uplink** handler: GTP-U from the access side,
PDR/FAR, then `ogs_tun_write`. The downlink handler is a different function,
`_gtpv1_tun_recv_common_cb`, which reads the TUN and calls
`ogs_pfcp_send_gtpu`. The guard at `src/upf/gtp-path.c:358` therefore runs once
per **uplink** G-PDU.

A DL4 test only runs it on the UE's TCP ACKs: 44-50 MB and roughly 0.6 M packets
against 2.1 M downlink packets, i.e. 23-29% of the packet stream and the cheapest
packets in it. That is why the DL4 A/B above is a regression check, not a test of
the optimization.

Two uplink campaigns were run on 2026-11-18 to close that gap:

| Attempt | Offer | Achieved | PGW-U ingress drops | Outcome |
|---|---|---:|---:|---|
| unbounded | 4 streams, no cap | 1,160.78 Mbps | 471 | stopped |
| paced | `-b 250M` x 4 = 1.00 Gbps | 914.63 Mbps | 412 (first ~9 s only) | stopped |

Both were stopped under the zero-drop rule before the guarded binary was ever
deployed, so **there is no UL4 A/B result**: the question stays
`UL4_VALIDATION_NOT_ESTABLISHED`. What the attempts did establish:

- the uplink really does traverse the modified function (1.6-2.0 M G-PDUs per run
  reached the PGW-U socket and were written to the TUN);
- uplink is the cheaper direction per byte - `upfd` used **74.0%** of a core at
  914 Mbps uplink against 91-96% at ~918 Mbps downlink, because the uplink path
  does not encapsulate GTP on egress;
- the PGW-U **ingress** socket is the loss point in uplink: at 1.16 Gbps the loss
  is sustained, at 914 Mbps it is confined to the start-up burst (four TCP
  streams entering slow start together) and stops after about 9 s.

Making the comparison possible would need either a two-phase ramp (iperf3 cannot
express it in one run) or a larger ingress budget on the PGW-U (8-16 MiB, a host
and socket-lifecycle change). Neither belongs to this phase and neither was
attempted.

### 16.6 What the DL4 campaign consumed

The six DL4 runs were real traffic and were charged:

| | Bytes |
|---|---:|
| Application payload, pre-test + measured | 17,002,528,768 |
| OCS `input_octets` + `output_octets` (six sessions) | 18,164,232,265 |
| `data_available` movement | 18,174,718,025 = 18,164,232,265 + 10,485,760 (live reservation) |

The +6.8% over payload is GTP-U encapsulation (inner 1400 B -> 1436 B on the
wire), the 5 s pre-test of each run, and attach-time traffic. Per session the
sum of `ocs_usage_records` equals `used_total` exactly, and the balance movement
equals the six `used_total` values plus the outstanding reservation, to the byte.
An earlier statement that the campaign produced "no traffic, no consumption" was
wrong and is withdrawn.

Separately, this subscriber's balance violates `data_total = data_used +
data_reserved + data_available` by exactly **4,294,967,296 B (1 x 2^32)**. It is
the only one of 1000 balances with a non-zero gap, it is invariant under the
campaign's own bookings (so it predates them), there is no repair record, and the
current OCS code uses `int64_t` throughout for octets. The cause is
`OCS_EVIDENCE_INSUFFICIENT`; it was deliberately not "fixed" by adding 4 GiB,
because `data_available` is what grants are made from and it closes exactly.

### 16.7 Short-window 1 Gbps and the queue-overflow mechanism

On 2026-11-18 an unpaced uplink run reached **1,160.78 Mbps** over a 20 s
measurement window - the first observation above 1 Gbps on this path - with
**471 PGW-U ingress drops**; a paced re-run (`-P 4 -b 250M`) reached 914.63 Mbps
with **412 drops**. Both were stopped under the zero-drop rule. The 1.16 Gbps
number is short-window evidence, not a 60-second acceptance: it was measured
while the socket was losing packets.

The paced run explains the mechanism. Against the iperf3 clock (client connect
at 16:02:03 local, 5 s pre-test, 20 s measured):

| Time | Event |
|---|---|
| 16:02:02.889 | MME "Attach complete" |
| 16:02:03 | client connects, 4 x 250 Mbit/s |
| 16:02:03-08 | pre-test, per-second aggregate 1017 / 960 / 1125 / 974 / 925 Mbps |
| 16:02:09 | PGW-U receive queue sampled at 2.11 MB of the 4 MiB budget |
| 16:02:13-17 | CUBIC back-off: 731 -> 357 -> 381 -> 115 Mbps |
| 16:02:17-25 | drops 63 -> 290 -> 394 -> 412, queue between samples at the limit |
| 16:02:26-28 | drops flat, throughput recovers to ~1,140 Mbps |

Three facts follow. Attach readiness is **not** the cause - the bearer was up
0.1 s before the client connected and the first ten seconds carried no drops.
The CPU is **not** the limit - `upfd` used 74.0% of one core at 914 Mbps, against
91-96% at ~918 Mbps downlink, because the uplink path does not encapsulate GTP on
egress. The limit is the **4 MiB ingress socket** meeting a pacer that overshoots
its target by 12.5% (1,125 vs 1,000 Mbps): the queue fills, delay grows, CUBIC
backs off, the queue drains, the sender bursts again, and eventually the socket
drops - each drop buying another back-off.

`iperf3 -b` is a token bucket, not a shaper. On a lossless loopback the same
command keeps +0.25% overshoot, so the 12.5% seen here is path-induced (ACK
clocking against a draining queue), not a harness defect. `--fq-rate` exists in
iperf3 3.16 and measured identically to `-b` on loopback; it has not been tried
on the EPC.

### 16.8 Acceptance state and what a 60-second run needs

A controlled startup procedure removes the attach overlap but not the overflow
cycle: wait for user-plane-active, TUN and route, one ping and 5 s with no new
drops; require >= 10 s between "Attach complete" and the first bulk packet;
verify `test_start` (`omit`, `duration`, `target_bitrate`) from the JSON; abort at
the 5 s pre-test boundary if any drop counter moved; then 60 s measured with 1 Hz
drop sampling and a hard stop on the first new drop.

That procedure was executed once, on 2026-11-18, with a **16 MiB PGW-U ingress**.
The PGW-U no longer dropped at all, which confirms the queue-overflow mechanism,
but the **SGW-U** - still at the 4 MiB it was created with, because restarting
`sgwud` is outside the authorized scope - dropped **9 packets one second after
the client connected**. The run was killed at that moment, before any measured
interval, and charged 136 MB. Host swap stood at 3.76 of 4.10 GB, so a page-in
stall on the idle SGW-U thread is a plausible co-factor; no fault counters were
sampled to prove it.

So the first drop point moves down the chain as each link is widened: PGW-U at
4 MiB, then SGW-U at 4 MiB. A compliant 1 Gbps run needs the same treatment on
the SGW-U - a socket-budget change plus a restart the current authorization
forbids - or a host without memory pressure. The budget is the second
constraint: one 65 s profile at 1 Gbps needs 8.68 GB charged against 15.51 GB of
headroom above the 120 GB reserve, so **one direction fits and the two-direction
matrix does not** (17.36 GB needed, 1.85 GB short).

### 16.9 The nine SGW-U drops: what the surviving evidence supports

The 2026-11-18 acceptance run stopped one second after the client connected, when
the SGW-U socket counter moved from 0 to 9. That measurement stands. What it
does **not** establish is the mechanism, and the record has to be read at exactly
that resolution.

Surviving observations for the run (UTC, iperf3 client clock and the 1 Hz
sampler in `/tmp/phase19-fh/ul60-udp.log`):

| Time | Event |
|---|---|
| 10:03:17Z | SGW-U session added, "Attach complete" (F-SEID UP:0x171) |
| 10:03:18Z | readiness gate passed, 10 s settle begins |
| 10:03:28Z | iperf3 connects, 4 x 250 Mbit/s, `-O 5 -t 60` |
| 10:03:29Z | SGW-U rxq 244,608 B, drops 0; PGW-U rxq 656,640 B; UE radio rxq 167,040 B |
| 10:03:29Z | 0.5 s watcher fires, SIGINT to the client |
| 10:03:30Z | SGW-U rxq 0, drops 9; every other socket delta 0 |

Facts and gaps, kept apart:

- **The drop is real and attributable to this UE.** The socket had carried zero
  drops since it was created on 2026-11-17, and the counter moved in the first
  second of this UE's uplink.
- **The queue peak was not measured.** One sample inside the burst caught
  244,608 B of the 4,194,304 B budget; the drop itself happened between two 1 Hz
  samples. `INITIAL_QUEUE_PEAK_NOT_MEASURED`.
- **No fault or swap-in sample exists for the interval.** `pidstat -t` covered
  `upfd` and `iperf3` only, and no `/proc/<pid>/stat` fault counters were
  taken. `PAGE_IN_STALL_NOT_ESTABLISHED`.
- **No sender-side rate evidence survived.** The aborted client wrote two
  pre-test intervals and no measured window, so the offered rate at the instant
  of the drop is not recorded; only the eNB totals (101,530 uplink packets,
  142,069,796 B for the whole run) survive.
- **The 16 MiB PGW-U observation is one second long.** Zero PGW-U drops during
  that second supports the receive-buffer hypothesis; it does not prove the
  16 MiB socket would stay drop-free for 65 s. `PGWU_LOSS_CHAIN_RESOLVED` is not
  marked on it.

The SGW-U receive path explains why an unmeasured gap matters. `sgwu_main()`
(`src/sgwu/init.c:116`) runs one `epoll_wait` loop; the GTP-U socket is
registered level-triggered at `src/sgwu/gtp-path.c:336` with
`_gtpv1_u_recv_cb`, and that callback issues **exactly one** `ogs_recvfrom`
(`src/sgwu/gtp-path.c:52`) before parsing, the PDR/forwarding lookup and one
`sendto`. A burst is therefore drained one datagram per wakeup, and any
multi-millisecond gap in that loop accumulates directly in the socket queue.

The 4 MiB budget is not configured anywhere in Open5GS: `sgwu_gtp_open()` calls
`ogs_gtp_server()` -> `ogs_sock_socket()` and never calls `setsockopt`, so the
socket inherits `net.core.rmem_default` at creation. The live socket still
reads `rb4194304` because it was created on 2026-11-17 when that sysctl was
4 MiB; `rmem_default` is now `212992`, so a freshly restarted `sgwud` would
come back with a **20x smaller** buffer unless the sysctl is raised first. A
`setsockopt` of 4 MiB under today's `rmem_max=212992` is capped at 425,984 B.

### 16.10 What a 4 MiB single-packet receiver can actually absorb

An isolated experiment (private network namespace, veth pair, test-owned ports
5201/5202, no EPC, no production socket, no host sysctl change) reproduced the
SGW-U receive shape: level-triggered epoll, one `recvfrom` per wakeup, one
forwarding `send`, 1,436-byte datagrams, effective `SO_RCVBUF` 4,194,304 B.

| Offered | Pattern | Delivered | Queue peak | Drops |
|---|---|---:|---:|---:|
| 919 Mbps (80k pps) | paced 1 s | 80,000 | 829 KB | 0 |
| 1,149 Mbps (100k pps) | paced 1 s | 100,000 | 1,032 KB | 0 |
| 1,379 Mbps (120k pps) | paced 1 s | 120,000 | 189 KB | 0 |
| 1,609 Mbps (140k pps) | paced 1 s | 140,000 | 958 KB | 0 |
| 5.7 Gbps (495k pps) | unpaced burst 100 ms | 402k pps | 3.40 MB | 7,795 |
| 5.7 Gbps (495k pps) | unpaced burst 500 ms | 400k pps | 4.20 MB | 45,703 |

Against a fixed 919 Mbps offer, a deliberate receiver stall scales the damage
predictably:

| Stall | Queue peak | Drops |
|---:|---:|---:|
| 5 ms | 938 KB | 0 |
| 20 ms | 3.71 MB | 0 |
| 21 ms | 3.89 MB | 0 |
| 22 ms | 4.08 MB | 41 |
| 23 ms | 4.19 MB | 129 |
| 30 ms | 4.19 MB | 673 |

And the buffer itself is decisive in the same test: with a 512 KB budget the
same 20 ms stall drops 2,194 packets, while the 4 MiB socket drops none.

Two conclusions follow, and neither is a statement about what the EPC did:

1. **Steady 1 Gbps cannot overflow this receiver.** The same shape sustains
   1.6 Gbps with zero drops and 42% of one core. Saturation needs roughly
   400k pps, which would have cost thousands of drops, not nine.
2. **Nine drops needs a brief stall, not a sustained one.** At this offer rate a
   4 MiB queue buys about 21 ms, and the first losses appear just past that
   edge. The SGW-U process currently holds **23,772 kB of anonymous heap in
   swap** (VmRSS 9,428 kB against VmData 265,896 kB) and has taken 1,027 major
   faults since it started, which is the only host-side mechanism found that
   can produce a stall of that length on this process - but no time-aligned
   sample exists, so `SGWU_ROOT_CAUSE_NOT_ESTABLISHED` is the honest verdict.

The isolated result is not EPC evidence: it shows which burst and stall patterns
are *sufficient*, not which one occurred.

## 17. Isolated single-UE bottleneck A/B

A fresh isolated Open5GS pair (`ibepc`/`ibue`, own mongod and subscribers) ran
one production UE through a real TUN, simulated Uu and GTP-U, with the A-3
profile (`-P 4 -b 225M -t 10 -O 2`). Every run restarted the UE, so each arm is
a fresh attach; captures on the UE TUN, Uu loopback, S1-U veth and UPF TUN
reported zero kernel capture drops.

| Arm | UL goodput (3 reps) | DL goodput (3 reps) |
|---|---|---|
| production 64/16 watermark, 64-packet S1-U batch | 151.53 / 150.41 / 150.78 | 154.78 / 147.95 / 154.46 |
| watermark 128/32 | 148.67 / 149.37 / 149.60 | — |
| S1-U batch 192 | — | 152.99 / 153.83 / 154.56 |

- **The 64/16 watermark is a stability constraint, not a conservative cap.**
  Doubling it halved the pause events (239/243/239 -> 120/115/121) and left
  UL goodput unchanged (-1.1 Mbps, inside the 6.8 Mbps baseline spread), but
  introduced RLC NACKs (0 -> 2,032-2,188) and out-of-window events (0 -> 29-41)
  that the production watermark does not produce. It was reverted.
- **The uplink is TCP-cwnd-limited by a ~30-36 ms client srtt**, not by the
  watermark, CPU (eNB 74-76 %, UE 70-72 % of one core) or socket queues (peak
  9-32 KB). Reducing the ACK-path latency is the open question.
- **The downlink first-loss point is the eNB S1-U socket, and a deeper batch
  does not move it.** The socket drops reproduce at ~1.2 % every run
  (+1,556 to +2,081 per 173k downlink frames; queue peaks 11-177 KB of the
  212,992-byte budget). Raising the per-batch S1-U budget from 64 to 192, so one
  batch can empty a full default-budget queue, left drops (1,831-1,969) and
  goodput (152.99-154.56) unchanged; reverted. The overflow is a scheduling
  stall, not a batch-size problem.
- **A larger receive buffer could not be tested here.** Writing
  `net.core.rmem_max` inside the isolated namespace is denied on this sandbox
  (`Permission denied`, even with full `CapEff`), so the host and shared values
  were left at 212,992. The existing `s1u.receiveBufferBytes` correctly refused
  a 4 MiB request (`effective 425,984, usable 212,992 means rmem_max is lower
  than the request`), which is the designed fail-closed behaviour; no
  `SO_RCVBUFFORCE` was used.
- These are 10 s diagnostics against an isolated EPC. They do not change the
  60 s `PERF-P1` result, which remains `PERF_P1_SUSTAINED_BELOW_TARGET`.

## 18. Isolated-path TCP RTT attribution

The isolated EPC pair (fresh `icue`/`icepc`, one production UE, fresh attach per
run) reproduced the 30-36 ms client SRTT: **34.49 / 35.01 / 35.63 ms mean** over
three UL4 repetitions (4 x 225 M, `-t 10 -O 2`). The inner TCP headers are in
clear at the UE TUN, inside GTP-U at the eNB S1-U, and at the PDN TUN, so each
uplink segment was matched by 5-tuple/seq/len/ack across those captures.

| Hop | Median |
|---|---:|
| UE TUN -> eNB S1-U | 31.25-32.08 ms (min 1.45 ms) |
| eNB S1-U -> PDN TUN | 0.017-0.044 ms |
| server turnaround | 0.041-0.070 ms |
| PDN TUN -> eNB S1-U (ACK) | 0.018-0.025 ms |
| eNB S1-U -> UE TUN (ACK) | 2.65-2.70 ms |
| **sum vs measured RTT** | closes within **1.2-2.5 %** |

- **The EPC and the server are not the cause** (<0.15 ms together). The ACK
  return hop is 2.7 ms, so no RLC AM STATUS mechanism can explain 30 ms.
- The 31 ms TUN->S1-U leg splits into an eNB batch turnaround of ~4 ms
  (per-millisecond series lag, r = 0.90; 64-frame batches at ~4.8 ms turns) and
  a **~26 ms standing queue in front of the UE TUN reader**. The read policy is
  16 packets per ~1.19 ms turn = 13.4k pps = **150 Mbit/s at 1400 B**, exactly
  the measured plateau; the single-stream control reaches the same ceiling.
- Captures and 250 ms TCP sampling cost nothing measurable; **any enabled RLC
  forensics costs ~37 % of throughput** (full 92.3, anomaly 94.6 vs 150.6
  control), so measured runs keep it off.
- Host co-tenancy is a measured variable: a foreign agent at 27-42 % of a core
  moved the same workload from 150 to 99 Mbit/s and the RTT from 35 to 47 ms by
  stretching the same queue.

The candidate fix (raise the UE TUN read budget 16 -> 64, bounded) is proposed
but unproven: its A/B ran entirely inside the co-tenancy window and showed no
effect. It needs a quiet-host interleaved A/B before it can be kept. These are
10 s isolated diagnostics, distinct from the 662.9 Mbit/s and 947.24 Mbit/s
real-EPC results; `PERF-P1` remains below target.

## 19. Backpressure-aware TUN scheduling candidate

The TCP RTT attribution localised the isolated-path SRTT to a standing UE TUN queue. The
candidate implemented there was built, unit-tested and measured, then **reverted
because its A/B could not establish the required effect**:

- Readiness-aware Uu pump: when the TUN is readable and the UE is not already
  backpressured, the pump polls with a 0 ms timeout instead of the 1 ms busy
  wait; otherwise the 1 ms/10 ms policy and the Uu-drain idle backoff are unchanged.
- TUN read budget 64 per turn (was 16), with **exact per-packet admission**:
  `outstanding + 1 <= 64` is checked before every read. One production SDU is
  one RLC PDU (`MaxDrbSduBytes` 1600 + a 2-octet PDCP header is below
  `maxPduBytes - 2`), so the overshoot is zero and no read packet is ever
  dropped for admission. The 64/16 watermark, RLC window and every protocol
  rule are unchanged.
- Deterministic tests: admission boundary 0-64, one-SDU-one-PDU invariant,
  bounded batch, and a real `DrbRuntime` check that 64 submissions reach the
  watermark exactly and that admission reopens after the peer acknowledges.

Host co-tenancy blocked the runtime gate. A 30 s preflight passed (CPU PSI 0,
MemAvailable 4.1 GB, foreign CPU 16.5 % + 2.6 %), but a newly active foreign
agent (14-58 % of a core) kept the run in a ~100 Mbit/s regime instead of the
150 Mbit/s quiet ceiling. An idle-host gate refused six attempts; a restated
pairwise-comparability gate (declared before the second campaign: within-pair
foreign CPU within 10 points, no transition, PSI < 5) produced **one valid pair
of three**: baseline 98.50 vs candidate 101.78 Mbit/s (+3.3 %, below the 10 %
gate and inside the pair's own spread); the other two pairs were invalidated by
a foreign-CPU transition (13.7 -> 34.7 and 43.7 -> 57.7). Neither the equal-load
latency control nor the UL1/DL4 regressions were triggered because the primary
gain was not demonstrated.

Outcome: `BLOCKED_HOST_CO_TENANCY` for the runtime gate, no retained production
change, and the prepared patch kept locally for a quiet-host repetition. The
limiter of the 150 Mbit/s quiet plateau is still the UE TUN service cadence; the
662.9 Mbit/s and 947.24 Mbit/s real-EPC results and the ~150 Mbit/s isolated
diagnostic remain distinct, and `PERF-P1` remains below target.
