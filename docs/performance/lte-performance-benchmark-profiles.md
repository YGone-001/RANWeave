# LTE performance benchmark profiles

Reproducible measurement definitions for the two performance goals. Nothing
here has been executed against a real EPC in this phase: the profiles exist so
that a future authorized campaign runs the same commands and records the same
numbers. A harness is not a result.

## 1. What each profile proves

| Profile | Class it can establish | Class it cannot establish |
|---|---|---|
| Isolated loopback or private-namespace run | `ISOLATED_SIMULATOR_THROUGHPUT` | `REAL_EPC_USER_PLANE_THROUGHPUT` |
| A run whose traffic traverses the actual SGW-U and PGW-U and returns through the UE's bearer | `REAL_EPC_USER_PLANE_THROUGHPUT` | — |

An isolated run may not be reported as an EPC throughput number. A run in
which the UE and the iperf3 server share a host-local shortcut that bypasses
the EPC proves nothing about the EPC.

## 2. iperf3 profiles

`iperf3` 3.16 is installed on the build host (Ubuntu package, checked
2026-11-13). The profiles below are the ones the single-UE campaign used.

Sustained window: **60 s** per profile, with the first 5 s discarded as
slow-start. Throughput is quoted in decimal Mbps (10^6 bit/s); any bytes/s
figure is labelled as such.

| Profile | Command (server on the PDN side, client on the UE) | Stream count |
|---|---|---|
| TCP uplink, 1 stream | `iperf3 -c <pdn-server> -t 60 -J` | 1 |
| TCP downlink, 1 stream | `iperf3 -c <pdn-server> -t 60 -R -J` | 1 |
| TCP uplink, 4 streams | `iperf3 -c <pdn-server> -t 60 -P 4 -J` | 4 |
| TCP downlink, 4 streams | `iperf3 -c <pdn-server> -t 60 -R -P 4 -J` | 4 |
| UDP uplink, controlled rate | `iperf3 -c <pdn-server> -u -b <rate>M -t 60 -J` | 1 |
| UDP downlink, controlled rate | `iperf3 -c <pdn-server> -u -b <rate>M -t 60 -R -J` | 1 |

Each profile records: application goodput (decimal Mbps), GTP-U wire
throughput measured at the S1-U interface separately, packet rate, UDP loss and
jitter, TCP retransmissions, host CPU and memory, per-process UE and eNB CPU
and memory, kernel socket drops, TUN and GTP-U packet counters, MTU, CPU
architecture and vCPU count, network interface and route verification, iperf3
version, and the exact command and duration.

The GTP-U encapsulation overhead (8-byte GTP-U header plus outer IP/UDP) means
application goodput and wire rate never agree; a discrepancy is expected.

## 3. UE registration capacity checkpoints

```text
1 → 2 → 4 → 8 → 16 → 32 → 64 → 128 → 256 → 512
```

Each checkpoint is reported against nine separate classifications; only the
first is what the isolated harness establishes:

| Classification | Isolated harness |
|---|---|
| `ISOLATED_CONTEXT_CAPACITY` | yes |
| `SIMULATED_ATTACH_SUCCESS` | no |
| `REAL_EPC_AUTHENTICATED_ATTACH` | no |
| `SIMULTANEOUS_EPS_REGISTRATION` | no |
| `SIMULTANEOUS_DEFAULT_BEARERS` | no |
| `INDEPENDENT_UE_IPV4_ASSIGNMENT` | no |
| `USER_PLANE_READY` | no |
| `STABLE_REGISTRATION_RETAINED` | not measured |
| `CLEANUP_COMPLETE` | not measured |

A synthetic registry entry is isolated context capacity and nothing more. A
mocked NAS authentication outcome never counts as a real EPC Attach.

## 4. What this host can and cannot support

Measured on the build host (2026-11-13): 6 vCPU (Intel i5-9600K @ 3.70 GHz),
7.6 GiB RAM with 3.3 GiB available, kernel 6.17.0-35-generic, soft FD limit
1,048,576, kernel socket buffers `rmem_max`/`wmem_max` 212,992 bytes (208 KiB),
`/dev/net/tun` present, `iperf3` 3.16 installed.

The 208 KiB socket-buffer ceiling is the single most relevant environment
limit for PERF-P1: at 1 Gbps a 208 KiB buffer holds roughly 1.6 ms of traffic,
which is a very small burst budget for a userspace GTP-U path that polls in
bounded batches. Raising it is a persistent kernel change and is not authorized
here.

A 6-vCPU host with 3.3 GiB available memory is not obviously the constraint for
512 UE contexts (measured context size 640 bytes; ~1.7 KiB per UE with a full
dedicated-bearer set), but it is a real constraint for a 512-process UE
architecture at 1 Gbps class throughput.

## 5. Real-EPC measurement status

| Goal | Status |
|---|---|
| PERF-P1 real 1-Gbps goodput | `REAL_1GBPS_BENCHMARK_BLOCKED_AUTHORIZATION` |
| PERF-P2 512 authenticated EPS registrations | `REAL_512_UE_ACCEPTANCE_BLOCKED_AUTHORIZATION` |

The laboratory holds four authorized test subscribers. No additional
subscribers were created, no IMSI was cloned, no K/OPc was invented, no HSS or
MongoDB record was touched, and no bulk Attach campaign was run against the
live Open5GS EPC.

## 5. Executed single-UE result

The authorized single-UE campaign used IMSI 460020000000400, the production
`lte-ue`/`lte-enb`, the PDN endpoint 10.45.0.1 and a UE TUN in an isolated
namespace. The first measurements exposed two bounded event-loop ceilings:
the eNB waited 20 ms on SCTP before one 16-packet drain, and the UE waited
50 ms on radio after 16 uplink TUN packets. The fixed loops produced:

| Profile | Before | After |
|---|---:|---:|
| TCP uplink, 1 stream | 8.5 Mbps | **813.0 Mbps** |
| TCP uplink, 4 streams | not run | **983.8 Mbps** aggregate; best 1 s 999.71 Mbps |
| UDP uplink, 10 Mbps | 3.2 Mbps, 67.9% loss | **10.0 Mbps, 0% loss** |
| UDP uplink, 100 Mbps | 3.44 Mbps, 97% loss | 35 Mbps, 65.1% loss |

The best one-second interval (999.71 Mbps) is below 1,000 Mbps, so the peak
verdict is `PERF_P1_PEAK_BELOW_TARGET`. The first 60 s attempt was blocked by
a 6.44 GB OCS balance. After the owner restored 256 GiB, the complete 65 s
matrix ran: TCP uplink four-stream sustained 930.5 Mbps (repeat 941.35 Mbps),
downlink four-stream 655.6 Mbps, single-stream 771.5/562.5 Mbps. The sustained
verdict is `PERF_P1_SUSTAINED_BELOW_TARGET`; EPC PGW-U/UPF reached 89–91% of
one core, which is the measured bottleneck. No subscriber or balance was
modified.

UDP at 50–100 Mbps still drops at the eNB radio socket, whose 212,992 B buffer
holds about 230 packets; that is a `SOCKET_BUFFER_LIMIT` for bursty UDP, not
the event-loop ceiling that was fixed. TCP is flow-controlled and reached
983.8 Mbps. The full operational record is
`docs/performance/lte-single-ue-1gbps-benchmark.md`.

## 6. Per-second wire and CPU diagnostic

A time-aligned S1-U capture during the 60 s profiles gives:

| Profile | Direction | Wire rate | Application |
|---|---:|---:|---:|
| TCP UL4 | uplink | 972–993 Mbps | 928.7 Mbps |
| TCP DL4 | downlink | 679–715 Mbps | 662.9 Mbps |

The per-direction wire/application ratio is about 1.05; the old 1.54 session
total was a counter-window artifact, not protocol overhead.

`pidstat -t` shows one PGW-U thread at 89.8% average (90% max), system-heavy,
on the uplink plateau; SGW-U 83.7%, eNB 76.0%, UE 67.0%. The host endpoint
control reaches 42.9 Gbps, so the endpoint is not the limiter. Four-stream
downlink has PGW-U 75.4%, SGW-U 64.9%, eNB 50.9%, UE 44.1%: no process is
saturated and the downlink cause remains `BOTTLENECK_NOT_ESTABLISHED`.

## 7. Downlink receive envelope

The receive-path work measured the UE receive path against the rate this profile matrix
actually offers. A DL4 second carries 59,133-62,263 S1-U downlink datagrams; the
table below is the measured capacity of one UE process at that frame size, on
one core, with the production codec, validator and TUN writer.

| Load | One frame per turn | Bounded 8 per turn |
|---|---:|---:|
| 62,000 pps (the DL4 rate) | 30.3% of one core, p99 0.25 ms | 23.6%, p99 0.19 ms |
| ceiling on one core | 245,000-287,000 frames/s | 338,000-398,000 frames/s |

A downlink profile may be offered up to at least 244,000 datagrams per second
before the UE receive loop itself becomes the limiter, which is four times the
DL4 rate. The production loop was deliberately left unchanged; the experiment
and its invariants are in `docs/performance/lte-downlink-receive-performance.md`.

The OCS 4 GiB quantum is a field-level carry/aliasing artefact: it appeared in
`data_used` in one snapshot and in `data_available` in another, and the current
record satisfies `total = used + available` with no quantum. The diagnostic's
usage is fully accounted for by its session record; the report's separate
19,070,850,679 figure is not reproducible from the retained records and is
recorded as `OCS_DIAGNOSTIC_USAGE_DELTA_UNRESOLVED`. The external OCS was not
modified.