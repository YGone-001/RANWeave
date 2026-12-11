# the performance rebaseline — Stage B instrument audit (measurement boundaries)

Audited read-only on `5fe0334`, 2026-11-30. No production protocol behaviour is
touched by any instrument listed here.

## 1. What each existing instrument actually measures

| Instrument | Reads | Boundary coverage | Known limits for a single-UE TCP run |
|---|---|---|---|
| `tools/lte-r1c-host-sampler.py` | `ip netns exec <ns> cat /proc/net/udp`, `/proc/net/snmp`, `/proc/net/softnet_stat`, `/proc/pressure/*`, `/proc/meminfo`, `/proc/<pid>/stat`, `/proc/<pid>/schedstat` | eNB Uu socket (port **47100 hardcoded**), eNB S1-U socket (port **2152 hardcoded**), namespace-wide UDP counters, softnet drops, host PSI/memory, eNB process CPU + run/wait ms | port is not a parameter, so a Uu run on any other port reports `0,0,0` silently; no inode→PID/FD mapping; no `SO_RCVBUF`; no per-socket packet/byte counters; samples the *whole* namespace UDP counters, not one socket; `pgrep -x lte-enb` takes the first match only |
| `tools/lte-epc-socket-sampler.py` | `/proc/net/udp` of a namespace **plus** inode→`{pid,comm,fd}` from `ip netns pids` and `/proc/<pid>/fd` | every UDP socket in a namespace: local/peer, tx/rx queue, per-socket drops, owner PID/FD, process CPU ticks and RSS; namespace-wide snmp in the same tick | always prefixes `ip netns exec`, so it **cannot sample the host namespace** (where the shared EPC lives) without a code change; still no `SO_RCVBUF`, no `SO_RXQ_OVFL`, no per-socket packet counters; `smaps_rollup` not used |
| `tools/lte-r1c-first-loss.py` | `summary-lossless-<level>.json` + `echo-<level>.result.seqs.json` produced by `tools/lte-paced-traffic.py` | classifies each *missing application sequence* as uplink-before-echo or downlink-after-echo, per UE tag | only works for the paced UDP probe protocol (seq‖hash‖tag‖pattern). It cannot classify an iperf3/TCP run: TCP has no application sequence space exposed. Socket counters are attached, never subtracted |
| `tools/lte-paced-traffic.py` | its own senders/echo server, `SO_RXQ_OVFL` (`SO_RXQ_OVFL=40`), `/proc/net/udp` lookup by port, TUN stats via `ip -s link` | sender socket, echo socket, UE TUN, per-UE seq sets, RTT percentiles, warmup/drain accounting | needs attached UEs and their logs (`--ue-log-dir`) to learn UE IPs; echo binds `10.98.0.1:5620` in the EPC namespace |
| `tools/lte-pcap-capture.py`, `tools/lte-r1c-level-capture.py` | `tcpdump` | per-hop, per-direction packet counts, time aligned | capture cost is real: at 900 Mbps full-frame capture is ~11 MB/s per hop, so snaplen must be bounded and disk checked first |

## 2. Boundary coverage against the seven required points

| # | Boundary | Packet counts | Drop counters | Queue depth | Buffer budget | Owner mapping |
|---|---|---|---|---|---|---|
| 1 | UE TUN ingress | `ip -s link` in `d10ue`, and the UE's own TUN statistics block | `ip -s link` dropped column | no procfs queue for TUN | MTU 1400 | UE process |
| 2 | UE simulated-radio socket | PCAP on `lo` in `d10ue` filtered by Uu port; UE `radio-dl/radio-ul` counters | `/proc/net/udp` col 13 + `SO_RXQ_OVFL` | `/proc/net/udp` rxq | `ss -uanme` `rb` | inode→`lte-ue`/fd |
| 3 | eNB Uu receive socket | same PCAP (other direction), eNB per-UE `uu` counters | same | same | same | inode→`lte-enb`/fd |
| 4 | eNB S1-U receive socket | PCAP on the S1-U path filtered `udp port 2152` | `/proc/net/udp` col 13 (`s1u_drops` in R1C terms) | same | same | inode→`lte-enb`/fd |
| 5 | SGW-U GTP-U socket | PCAP at the SGW-U endpoint | `/proc/net/udp` col 13 | same | same | inode→`sgwud`/fd |
| 6 | PGW-U GTP-U socket | PCAP at the PGW-U endpoint | same | same | same | inode→`upfd`/fd |
| 7 | PDN-side server | iperf3 JSON per-interval series + `ss -tin` per-flow state | UDP: n/a (TCP); TCP retransmits from `ss -tin`/`nstat` | TCP rcv/snd queues | TCP not rmem-bound the same way | `iperf3` pid |

Conclusion: the existing samplers cover boundaries 3–6 for **drops, queues and
ownership**, and boundaries 1–2 through the UE's own counters. What nothing in
the tree provides is a **per-socket received/sent packet count** (neither
`/proc/net/udp` nor `ss` exposes one for UDP) and a **time-aligned per-hop
packet series**. The only instrument that can produce both without a source
change is a bounded `tcpdump` per hop, which is exactly the R1C method (the
64-UE S1-U PCAP with 128 TEIDs and 3,250 packets per TEID).

## 3. Consequences adopted for Stage D/E

1. Sequence/hash/tag evidence is available **only** for the paced UDP probe
   path, so the A-3 iperf3 reproduction is attributed with counters and PCAP,
   and the *direction* question (uplink before the radio-ingress point versus
   downlink after it) is answered by a single-UE paced run at the same offered
   rate, where `tools/lte-r1c-first-loss.py` can classify every missing
   sequence.
2. `lte-r1c-host-sampler.py`'s hardcoded 47100/2152 pair is usable in the
   isolated environment because the scale harness binds Uu on 47100 inside
   `d10ue`; if a different Uu port is chosen the sampler must be re-parameterised
   rather than trusted to report zeros.
3. `lte-epc-socket-sampler.py` cannot run against the host namespace, so the
   shared-EPC socket evidence for Stage C comes from direct `/proc/net/udp` plus
   `ss -uanme` reads, recorded in `fingerprint.sh`.
4. Kernel socket drops and application sequence loss stay in separate columns
   everywhere in this phase; no counter is ever subtracted from a packet count.
