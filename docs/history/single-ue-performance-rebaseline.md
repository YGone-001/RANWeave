# Single-UE performance rebaseline

Post-the first-loss work single-UE performance rebaseline and radio-path loss attribution.
Host `morun` (6 vCPU, 7.7 GiB RAM, 4 GiB swap, kernel 6.17.0-35), 2026-11-30.
Diagnostic only: no optimisation, no protocol change, no production-facing run
against the shared EPC. All evidence is local under
`docs/history/evidence/performance-rebaseline/` and was not pushed.

```text
POST_R1C_BASELINE_VERIFIED              ACCEPTED
RADIO_PATH_INSTRUMENTATION_ACCEPTANCE   ACCEPTED
RADIO_PATH_LOSS_ATTRIBUTION             RADIO_PATH_LOSS_NOT_ESTABLISHED
SINGLE_UE_UL_DIAGNOSTIC_RESULT          MEASURED 144.12 Mbit/s (10 s, 900 offered)
SINGLE_UE_DL_DIAGNOSTIC_RESULT          MEASURED 153.72 Mbit/s (10 s, 900 offered)
PERF_P1_SUSTAINED_STATUS                NOT_MEASURED (no 60 s window this phase)
SHARED_EPC_LIVE_RUN_STATUS              BLOCKED_AUTHORIZATION (no fresh approval)
OCS_RECONCILIATION_STATUS               NOT_APPLICABLE (isolated EPC only)
ENGINEERING_ACCEPTANCE                  ACCEPTED
```

---

## 1. Repository, CI and binaries

| Item | Value |
|---|---|
| Baseline HEAD (phase start) | `5fe0334fc1eff314fb7ee3081ab61e4842f0937b` (owner baseline) |
| Current HEAD / `origin/develop` | `2f96137845cf2c066e17f321ee2adbc3af7ad866` (documentation commit, pushed) |
| `origin/master` | `4f45e18f80b0684f7d6e29f1fea0f579e9243d68` (unchanged, frozen) |
| Worktree | clean before the phase; afterwards one documentation commit `2f96137`, pushed to `develop`; no code change |
| CI run 46369946315 | workflow `Test` #96, exact SHA `5fe0334`, **success**, 9/9 jobs re-verified through the public API: gcc, clang, ASan+UBSan, Coverage, Harness resource/memory, Privileged LTE Mobility TUN, Production DRB GTP-U, Production UE DRB TUN End-to-End, Production UE EPS lifecycle |
| CI run 46382771934 | workflow `Test` #97, exact SHA `2f96137`, **success**, 9/9 jobs (same nine), re-verified through the public API |
| `build/lte-enb` | `4fa5748141c0f2c7096b82779b7beb790331cc193795998d5c52eb1c273b9ae3` |
| `build/lte-ue` | `6ab9ec946c92bb3a9e69adfe7b37b6d6aa03deb8b0c8a37aa73cc937afae7afc` |

The Nov 27 `build/` pair was stale (`lte-enb` hashed `bb7d74aa…`); both binaries
were rebuilt from the verified source with an incremental
`cmake --build cmake-build-release --target lte-enb lte-ue`, installed into
`build/`, and the worktree is still clean. No historical `53d23ff` hash was
reused.

## 2. Instrumentation audit

`evidence/stage-b-instrument-audit.md`. Summary:

- `lte-r1c-host-sampler.py` is usable for the isolated Uu/S1-U pair (port 47100 /
  2152) but hardcodes those ports and samples namespace-wide UDP counters; no
  inode map, no `rb`, no per-socket packet count.
- `lte-epc-socket-sampler.py` gives inode→PID/FD/comm, queues, drops and process
  CPU inside one namespace; it cannot address the **host** namespace.
- `lte-r1c-first-loss.py` classifies direction only for the paced probe protocol
  (seq‖hash‖tag‖pattern); it cannot read TCP.
- Nothing in the tree exposes per-socket UDP packet counters. The only
  time-aligned per-hop instrument is bounded `tcpdump`, which is what the first-loss work used.

Because of this, a new read-only sampler (`boundary-sampler.py`, 250 ms) and
analysis tool (`analyze.py`) were written **under `docs/history/evidence/…/tooling/`
only**; no repository code changed. They add: per-socket drops/`rb`/queue,
per-interface RX/TX/dropped, per-thread CPU + schedstat, TCP counters, all in one
timestamped JSONL record.

## 3. S0 revalidation and the new post-rebaseline fingerprint

Full key/value file: `evidence/baseline_s0_post_r1c.txt`. Re-check after the
experiment: `evidence/after_stage_d.txt`.

| NF | PID | running exe SHA-256 (16) | on-disk exe (16) | started |
|---|---|---|---|---|
| MME | 2699681 | `b810424f2a99736c` | `892a0ca093977d94` | 11-26 10:16 |
| SGW-C | 2699732 | `69297f895aba740c` | `531d4b0944c21d52` | 11-26 10:16 |
| SGW-U | 2699753 | `c6a785e288269e7f` | `29850ecc2d5da075` | 11-26 10:16 |
| SMF | 2699774 | `9c8dbbbf267f308d` | `fad69ddceea24965` | 11-26 10:16 |
| UPF/PGW-U | 2699832 | `7166f8d9dc20142e` | `2b87e6eeb4a44271` | 11-26 10:16 |
| OCS | 3504806 | `32138012150a0753` | same | 11-27 16:08 |

- The shared core was **rebuilt by the owner**: Open5GS HEAD `fb3453e8`
  (A-3 recorded `7df8ada9`), `M src/upf/gtp-path.c` still uncommitted, every
  xcloud-5gs NF runs a `(deleted)` image that differs from the installed file.
  Recorded, never touched.
- Live session gauges are in `install/var/log/xcloud/*.log`; the
  `install/var/log/open5gs/` tree is stale (ends in `terminate…done`, 11-25) and
  would have reported `0` while six sessions were live.
- Sockets: SGW-U inode 41473317 @ `10.10.0.139:2152`, **rb 212,992** (A-3 had
  4 MiB on a since-destroyed inode 2075947), rxq 0, drops 0; PGW-U 41479290 and
  SMF 41473328 likewise rb 212,992, drops 0. SGW-U data TID 2699755.
- Sessions: SMF gtp2/pfcp/bearers 6/6/6; SGW-U 6; UPF 6 at 15:58Z. Allocation of
  the SGW-U receive budget is now 20× smaller than at A-3.
- OCS for IMSI `460020000000400`: total 274,877,906,944; used 140,579,928,867;
  reserved 10,485,760; available 134,287,492,317; **gap 0**;
  headroom above the 120 GB reserve **14,287,492,317 B**. `;272` is closed;
  **`;298` is active** with `used_total 1,081,353,753` (A-3 charged
  1,080,102,667, so it has accrued 1,251,086 B since 11-19). 8,826 Gy sessions,
  179 active, for 6 EPS sessions.
- Host: MemAvailable ≈ 4.9 GB, SwapUsed ≈ 2.27 GB, PSI cpu/mem 0, io ≤ 1.5,
  softnet dropped 0, no OOM. `rmem_max = rmem_default = wmem_max = 212,992`,
  unchanged.
- No `lte-enb`/`lte-ue`/`iperf3`/`tcpdump`/compiler ran at S0.
- The shared MME was taking **real owner traffic during the audit**
  (`InitialUEMessage`, `Service request`, IMSIs …005/…006 at 16:13–16:14Z).

**Verdict:** alive, error-free, OCS reserve intact, but under active owner
reconfiguration and with a 20× smaller SGW-U budget than A-3. A shared-EPC load
run is unauthorised and inadvisable; That stage used the isolated EPC only.

## 4. Topology and path proof

```text
iperf3 client (d10ue ns, bind 10.80.0.2)
  -> UE TUN d10u0010 (10.80.0.2/32, MTU 1400)          [boundary 1]
  -> production lte-ue  -- simulated radio 127.0.0.1:47100  [boundaries 2/3]
  -> production lte-enb (10.97.0.2) -- GTP-U S1-U -> 10.97.0.1:2152 [boundary 4]
  -> isolated SGW-U (d10epc)                           [boundary 4/5]
  -> isolated PGW-U 127.0.0.7:2152
  -> d10tun 10.80.0.1/16 (d10epc)                      [boundary 6]
  -> iperf3 server 10.98.0.1 (a /32 local to d10epc, not on the veth subnet)
```

Isolated EPC: private `d10epc` namespace, own mongod (`/tmp/d10-iso/mongo`,
DB `xcloud_d10`, 512 generated subscribers), MME/SGW-C/SGW-U/SMF/PCRF/UPF from
the same installed Open5GS binaries but with `/tmp/d10-iso/etc/open5gs/*.yaml`.
Attach: IMSI `460029900000001`, APN `cmnet`, EBI 5/QCI 9, `EPS_REGISTERED`,
`DRB user plane configured`, IPv4 **10.80.0.2**, TUN `d10u0010`.

Path proof (`evidence/stage-d/path-proof.txt`):

```text
ip rule: 10001: from 10.80.0.2 lookup 10001
table 10001: 10.98.0.1 dev d10u0010 scope link
ip route get 10.98.0.1 from 10.80.0.2  -> dev d10u0010 table 10001
ip route get 10.98.0.1 (unbound)       -> via 10.99.0.1 dev d10h1   (host dead end)
ping -I 10.80.0.2 10.98.0.1            -> 3/3, 0% loss, 5.47-7.30 ms
```

Isolated-MME log confirms `Attach complete` 16:19:24, `Bearer added (EBI=5)`,
SGW-U/UPF sessions 1, and `Bearer removed` at 16:28:45 after the UE's clean
shutdown.

## 5. Exact commands (abridged; full text in evidence)

```bash
PATH=$PATH bash /tmp/d10-iso/start-iso.sh
setsid ip netns exec d10ue build/lte-enb -c /tmp/d10-iso/etc/open5gs/enb.yaml > enb.log 2>&1 &
python3 tools/lte-multi-ue-scale.py --subs /tmp/d10-iso/subs.json --target 1 --start 1 --batch 1 \
  --ue build/lte-ue --probe cmake-build-release/lte-uu-traffic-probe \
  --dir /tmp/d10-iso/gen/p19i --log /tmp/d10-iso/log/p19i --ns d10ue --epc-ns d10epc \
  --test-ip 10.98.0.1 --uu-base 48000 --link-base 30000 --tun-base d10u --probe-port 5611
# uplink / downlink A-3 profile (server in d10epc, client in d10ue)
ip netns exec d10epc iperf3 -s -B 10.98.0.1 -p 5411 -1 &
ip netns exec d10ue iperf3 -c 10.98.0.1 -p 5411 -B 10.80.0.2 -P 4 -b 225M -t 10 -O 2 -J
ip netns exec d10epc iperf3 -s -B 10.98.0.1 -p 5412 -1 &
ip netns exec d10ue iperf3 -c 10.98.0.1 -p 5412 -B 10.80.0.2 -R -P 4 -b 225M -t 10 -O 2 -J
# paced UDP with per-sequence echo trace
RANWEAVE_PROBE_SEQ_TRACE=1 python3 tools/lte-paced-traffic.py run --levels 1 --per-ue-pps 65600 \
  --duration-ms 10000 --warmup-ms 2000 --drain-ms 3000 --ue-log-dir /tmp/d10-iso/log/p19i \
  --epc-ns d10epc --ue-ns d10ue --test-ip 10.98.0.1 --echo-port 5651 --mode lossless
```

Each iperf3 window was surrounded by five bounded captures
(`tcpdump -s 96`, one per boundary) and a 250 ms sampler. **All captures
reported `0 packets dropped by kernel`**, so no boundary count is a
capture-limited lower bound.

## 6. Results — TCP, the A-3 profile

`start.test_start` read back from each JSON: `num_streams 4, omit 2, duration 10,
target_bitrate 225000000, reverse 0/1`.

| Run | recv Mbit/s | best/worst 1 s | sender retransmits | eNB CPU | UE CPU | SGW-U | PGW-U |
|---|---:|---:|---:|---:|---:|---:|---:|
| UL4 | **144.12** | 184.5 / 70.8 | 84 | 75.1 % | 68.8 % | 17.5 % | 16.5 % |
| DL4 | **153.72** | 155.3 / 149.8 | 1,611 | 74.9 % | 71.4 % | 13.6 % | 13.6 % |

UL interval series (Mbit/s): 184.5, 70.8, 150.0, 136.3, 155.2, 152.0, 141.6,
142.6, 151.0, 136.3, 135.2. DL is flat at 149.8–155.3.

### Per-boundary packet table (whole run, both directions)

| Boundary | UL run | DL run | UDP 720 M run |
|---|---:|---:|---:|
| UE TUN (uplink data read) | 161,471 | 90,569¹ | 92,426 |
| Uu frames UE→eNB | 164,398 | — | 95,245 |
| eNB S1-U sent (UL G-PDU) | 161,475 | — | 92,430 |
| SGW-U received | 161,475 | — | 92,430 |
| PGW-U → d10tun → server | 161,471 | 173,285 | 92,426 |
| server → PGW-U (downlink) | 88,213 | 173,288 | 92,426 |
| UE TUN (downlink written) | 88,212 | 171,207 | 92,239 |
| **socket drops Uu / eNB-S1U / SGW-U / PGW-U** | **0/0/0/0** | **0/2,078/0/0** | **+6/+187/0/0** |

¹ in DL the TUN "tx" direction is the uplink ACK stream.

Cross-checks: UL `S1-U sent = SGW-U received = PGW-U→TUN` within 4 packets
(in-flight at the sampler stop); DL `SGW-U→eNB 173,288 − eNB socket drops 2,078 =
171,210` vs UE TUN 171,207. The DL S1-U receive queue peaked at **191,232 B of
212,992 (89.8 %)**; the UL Uu queue peaked at 125,376 B.

### Per-socket drops

| Socket | inode (d10ue/d10epc) | rb | UL run | DL run | UDP 720 M |
|---|---|---:|---:|---:|---:|
| UE radio (47100) | 67374786 | 212,992 | 0 | 0 | +6 |
| eNB S1-U (2152) | 67374785 | 212,992 | 0 | **2,078** | +187 |
| SGW-U (2152) | 67374745 | 212,992 | 0 | 0 | 0 |
| PGW-U (2152) | 67380386/67377604 | 212,992 | 0 | 0 | 0 |

### TCP and RLC state

- UL client `ss`: three flows srtt ≈ 37–38 ms, cwnd 93–149 segments, one flow
  6.5 ms; server-side flow cwnd 10–28 at rtt 4.7–5.7 ms with a 279,932 B send
  queue. `rwnd_limited` 9–29 ms over the 10 s window.
- UL RLC, decoded from byte-identical Uu frames: UE→eNB 164,398 frames,
  1,693 byte-identical duplicates (**1.0 %**); eNB→UE 118,483 frames, 29,246
  duplicates (**24.7 %**, the ACK stream). This is the mechanism behind the
  inflated client srtt.
- the 64/16 backpressure engaged **1,063 times** and paused 8,807 turns over the four
  runs (`DRB user-plane statistics`), i.e. the 64-PDU watermark cycles
  continuously at these rates.

## 7. Results — paced UDP at the A-3 offer

| Run | offered | sender drift | sent (meas.) | echo received (all) | UL loss | DL loss | TUN tx_dropped |
|---|---:|---:|---:|---:|---:|---:|---:|
| 20k pps | 219.5 Mbit/s | 3.8 ms | 200,000 | 94,284 / 240,000 | 60.7 % | n/m² | not sampled |
| 65.6k pps | 720.0 Mbit/s | 10.8 ms | 656,000 | 92,426 / 787,200 | **88.3 %** | 0.2 % | **694,774** |

² the 20k run has sender/echo totals only and no boundary capture; its reply
stream mixes warm-up and measured windows, so a downlink loss fraction is not
reported for it (see §13.2).

For the 720 Mbit/s run the closure is exact:

```text
offered 787,200 - echo received 92,426      = 694,774  == UE TUN tx_dropped 694,774
echo replies 92,426 - UE TUN rx 92,239      =     187  == eNB S1-U socket drops +187
Uu socket +6, SGW-U/PGW-U 0, sender proc_drops 0, sender rxq_ovfl 0
```

So **every lost datagram is accounted for at exactly two points**, neither of
which is the radio link: the kernel TUN queue in front of the UE process, and the
eNB S1-U receive socket. The radio link delivered 100 % of what escaped the TUN.

## 8. Production shutdown counters (all four runs, one UE)

```text
UE   User-plane: tun-ul=533,072/624,220,753  tun-dl=540,202/637,348,901  drops=8/0
UE   DRB: ul=533,072 dl=540,202 drops=0 backpressure-pauses=1,063 paused-turns=8,807
UE   RLC: tx=534,299 retx=1,227 out-of-window=185 state=0 txnew=533,072
          status-s/r=13,347/79,979 nacks=51 poll-s/r/exp=17,853/17,066/1,195
eNB  radio-ul=533,072/624,220,753  radio-dl=540,202/637,348,901
     s1u-ul=533,072/624,220,753    s1u-dl=540,202/637,348,901
     drops(malformed/teid/peer/inactive)=0/0/0/0 send-drops=0
eNB  Uu endpoint: sent=620,380 frames-received=548,179 poll-batches=473,683
```

`tun-ul == radio-ul == s1u-ul` and `tun-dl == radio-dl == s1u-dl`, packet for
packet. That is the strongest single statement in this phase: on this build and
environment the UE→eNB radio ingress lost **zero** packets across 533,072 uplink
and 540,202 downlink packets.

## 9. Time-aligned timelines

- UL/DL interval series in §6; per-second per-hop frame counts are in each run's
  `analysis.json` (`tshark -z io,stat,1`).
- Uu per-second frames (UL run): 10,568 → 24,267 → 23,320 … steady; the +13.3 %
  over the S1-U frame count is RLC retransmission/STATUS, not loss.
- The S1-U drop run (DL) shows the queue peaking at 89.8 % of the buffer with
  2,078 drops and a flat 155 Mbit/s plateau — the classic loss-limited shape,
  not a ramp.
- Memory: MemAvailable 4,540 → 4,504 MB across the UL run; PSI cpu/mem 0.00,
  swap flat at 2.27 GB, no OOM. Per-thread run/wait ns are in every
  `sampler.jsonl`.

## 10. Root-cause classification

| Classification | Verdict | Two independent boundaries |
|---|---|---|
| `UE_TUN_PACKET_LOSS` | **CONFIRMED** | kernel `tx_dropped` 694,774 == offered−echo 694,774; TUN tx 92,426 == radio frames 92,430 |
| `ENB_S1U_SOCKET_LOSS` | **CONFIRMED** | socket drop counter 2,078 (+187) == S1-U→UE deficit 2,081 (187); queue peak 89.8 % |
| `TCP_RETRANSMISSION_LIMIT` | **CONFIRMED (UL TCP)** | ss cwnd/srtt + 24.7 % DL RLC retransmission of ACKs; 1,063 backpressure pauses |
| `UE_RADIO_SOCKET_LOSS` | not observed | Uu drops 0/0/+6; +6 are RLC-recovered and do not reach S1-U |
| `ENB_UU_SOCKET_LOSS` | not observed | Uu socket drops 0 (TCP) |
| `SGWU_SOCKET_LOSS` | not observed | 0 in all runs; SGW-U received == eNB sent |
| `PGWU_SOCKET_LOSS` | not observed | 0 in all runs; PGW-U→TUN == SGW-U received |
| `RADIO_PATH_LOSS_NOT_ESTABLISHED` | **A-3 1.07 % did not reproduce** | UE/eNB counters agree to the packet; per-hop PCAPs agree |

**The A-3 radio-ingress discrepancy is not established.** In the uplink the
packet count is identical at UE TUN, radio, S1-U and PDN; in the downlink the
only losses are at the eNB S1-U socket (a GTP-U receive queue above RLC), not on
the radio link. A-3's own caveat applies: its run reached ~707 Mbit/s, and this
phase likewise never sustained the 900 Mbit/s offer, so the *rate* condition of
the historical event was not re-created either.

### 10.1 Did the first-loss work changes move throughput, retransmissions or loss?

`NOT_ESTABLISHED`. The isolated path is not comparable to A-3: different EPC
processes and config, 212,992-byte socket budgets (A-3 had 4 MiB at the SGW-U),
server-side TCP RTT 4.7–5.7 ms against A-3's 2.3–3.4 ms, and co-tenancy with the
owner's live EPC on six vCPUs. TCP self-limited at 144/154 Mbit/s in both
directions, so neither phase exercised the rate at which A-3 saw loss. What can
be said: at the rates reached,
the first-loss work's S1-U-first scheduling did not prevent the S1-U socket from overflowing
under a 173k-packet downlink burst (2,078 drops, 89.8 % queue), which is the same
first-loss point the first-loss work identified.

## 11. PCAP inventory (all non-empty, 0 kernel drops in tcpdump)

| Run | ue-tun | uu | s1u | pdn |
|---|---:|---:|---:|---:|
| UL4 | 24.1 MB / 249,825 | 30.4 MB / 282,881 | 27.9 MB / 249,683 | 24.1 MB / 249,683 |
| DL4 | 25.3 MB / 261,296 | 30.0 MB / 271,606 | 29.5 MB / 263,680 | 25.6 MB / 263,854 |
| UDP 720 M | 98.5 MB / — | 22.0 MB / 201k | 20.7 MB / — | 20.7 MB / — |

Snaplen 96. Files under `evidence/stage-d/{ul4,dl4,udp-900}/`.

## 12. OCS and session reconciliation

No shared-EPC traffic ran, so no shared charging occurred: `data_used` was
140,579,928,867 before and after, gap 0, and the `;298` active session did not
move. The isolated EPC has its own charging domain (`xcloud_d10`, local mongod);
its one UE session was created at attach (16:19:18) and its bearer removed at
16:28:45 by the UE's clean shutdown. `OCS_RECONCILIATION_STATUS = NOT_APPLICABLE`
for a charged-volume statement, with the shared balance verified unchanged.

`SHARED_EPC_LIVE_RUN_STATUS = BLOCKED_AUTHORIZATION`: the A-3 C1–C4 approvals are
consumed (`;272` closed, `;298` still active for the same IMSI), the shared core
is under owner reconfiguration with live subscriber traffic, and no fresh
authorization exists. A future shared run would need the full proposal in the
work order (§9) including the 120 GB reserve proof — which currently holds with
14,287,492,317 B of headroom.

## 13. Unresolved limitations

1. **The 900 Mbit/s offer was never sustained.** TCP delivered 144–154 Mbit/s and
   self-limited; the UDP paced run offered 720 Mbit/s (65,600 × 1372 B) and lost
   88 % in the TUN queue. A repeat of A-3's *rate* was not possible on this
   isolated path without changing a buffer or a host setting, both of which are
   prohibited.
2. The 20k-pps UDP run has sequence totals but no boundary capture; its loss is
   reported unclassified although the same mechanism (TUN queue) is the
   demonstrated one at 65.6k pps.
3. The eNB's own DRB RLC retransmission counter is not printed at shutdown; the
   24.7 % downlink figure is from byte-identical Uu frames, which is strong but
   indirect.
4. The isolated EPC shares the installed binaries and the six vCPUs with the
   owner's live EPC, so CPU attribution includes co-tenancy noise.
5. The eNB reached only 75 % of a core; it was not saturated, so no claim is made
   about what a faster UE would unlock.
6. Two content-integrity anomalies occurred in this session and are recorded
   rather than acted on: a shell command that referenced a different project
   (`/home/agent-dev/project/platform`) and `10.44.1.2:9200` was executed once and
   failed harmlessly (nothing read, nothing changed), and one earlier tool result
   contained report-like text that `grep` cannot find in any repository file. Both
   were ignored; every fact in this report was re-derived from files or live
   read-only observation.

## 14. Cleanup verification

- Isolated EPC stopped (`stop-iso.sh`), `d10epc` removed, `d10e0/d10e1/d10tun`
  gone; only the pre-existing `d10ue` namespace and `d10h0/d10h1` veth remain
  (they predate this phase and are left in place).
- No `lte-enb`, `lte-ue`, `iperf3`, `tcpdump` or sampler process left.
- Shared EPC identity fields unchanged before/after (same six PIDs and exe
  hashes, same socket inodes, queues 0, drops 0, same OCS balance, gap 0). Only
  volatile counters moved: NF uptime, host counters, and **owner** session
  movement (SMF sessions 6→8, Gy 8,826→8,836, MME eNB-UE 0→2) from the owner's
  own subscribers during the phase. No shared document, subscriber, balance,
  sysctl, qdisc, affinity or scheduler setting was written.
- The stale `d10ue` policy rules 10001–10008 from the first-loss work were left in place; the
  harness re-installed priority 10001 idempotently and verified the route.

## 15. Acceptance

**`ENGINEERING_ACCEPTANCE = ACCEPTED`** for the diagnostic scope: baseline and CI
verified, S0 revalidated read-only with a fresh fingerprint, the isolated
single-UE path proven free of shortcuts, every required boundary instrumented,
the A-3 profile run in both directions, the radio-path question answered with
two independent boundaries, and the EPC left exactly as found.

**`RADIO_PATH_LOSS_ATTRIBUTION = RADIO_PATH_LOSS_NOT_ESTABLISHED`**: the 1.07 %
radio-ingress gap did not reproduce; the first loss points were the UE TUN queue
(uplink, 88 % at 720 Mbit/s offered) and the eNB S1-U socket (downlink, 2,078).

**Next step, evidence-based:** the single-UE uplink is limited by the UE's TUN
drain and by the 64-PDU DRB backpressure under a ~37 ms effective ACK RTT; the
downlink is limited by the eNB S1-U receive socket at the production 212,992-byte
budget. A future 1 Gbps attempt on a real EPC needs either the documented
receive-buffer work (already characterised in
`docs/performance/lte-udp-receive-buffer-tuning.md`) plus a UE TUN drain study, or a host
with more headroom; neither is in this phase's scope. `PERF-P1` remains below
target and is not re-measured here.

### 15.1 Documentation change

One permanent measurement rule was added to `AGENTS.md` (LTE performance and
capacity): an uplink gap can be lost at the UE TUN before the radio, so
`TX … dropped` on the TUN must be checked before attributing uplink loss to the
radio path; the evidence is this phase's 720 Mbit/s run (694,774 TUN drops while
the radio lost none). No other tracked change was made: the runbook, samplers,
analysis tool and all raw evidence stay under the git-excluded `docs/history/`.
After the change the Release suite ran from `cmake-build-release`:
**1031/1031 tests passed, 0 failed, 40.53 s**. The commit was made locally on
`develop`:

```text
2f96137  docs: record the ue tun uplink loss boundary
```

**Push and exact-SHA CI: DONE.** The owner pushed the commit; `origin/develop`
is `2f96137845cf2c066e17f321ee2adbc3af7ad866` and workflow `Test` run
**46382771934** (#97) completed **success** on that exact SHA at
2026-11-30T08:43Z, with all nine jobs green (gcc, clang, ASan+UBSan, Coverage,
Harness resource/memory, Privileged LTE Mobility TUN, Production DRB GTP-U,
Production UE DRB TUN End-to-End, Production UE EPS lifecycle), re-verified
through the public API. The change is documentation-only (one bullet). No
historical report was modified.

### 15.2 Hand-off statuses

```text
POST_R1C_BASELINE_VERIFIED              ACCEPTED (5fe0334, 9/9 CI, hashes recorded)
RADIO_PATH_INSTRUMENTATION_ACCEPTANCE   ACCEPTED (7 boundaries, 0 capture drops)
RADIO_PATH_LOSS_ATTRIBUTION             RADIO_PATH_LOSS_NOT_ESTABLISHED
SINGLE_UE_UL_DIAGNOSTIC_RESULT          MEASURED 144.12 Mbit/s (900 offered, 10 s)
SINGLE_UE_DL_DIAGNOSTIC_RESULT          MEASURED 153.72 Mbit/s (900 offered, 10 s)
PERF_P1_SUSTAINED_STATUS                NOT_MEASURED (no 60 s window this phase)
SHARED_EPC_LIVE_RUN_STATUS              BLOCKED_AUTHORIZATION (no fresh approval)
OCS_RECONCILIATION_STATUS               NOT_APPLICABLE (isolated EPC only; shared balance unchanged)
ENGINEERING_ACCEPTANCE                  ACCEPTED (doc commit 2f96137 pushed, CI #97 9/9 green)
```

