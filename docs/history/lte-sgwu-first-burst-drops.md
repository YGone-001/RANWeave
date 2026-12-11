# SGW-U first-burst drop attribution

Work order: the SGW-U drop attribution, sections 0-18. Host `morun`. Branch `develop`.
Starting SHA `49153cc237fe6cef37256eb68d3037991cc37767`.

Status: **read-only work complete; no EPC traffic, no restart, no host change.**
Engineering **`BLOCKED_PROFILING_ACCESS`**. The nine SGW-U drops are preserved as
a real, attributable loss event and the mechanism behind them is deliberately
left as **`SGWU_ROOT_CAUSE_NOT_ESTABLISHED`**, because no time-aligned
scheduling or fault sample exists for that second and none can be produced
without a fresh live-traffic authorisation.

---

## 1. Executive verdict

| Item | Verdict |
|---|---|
| Engineering | **`BLOCKED_PROFILING_ACCESS`** - source audit and offline characterisation complete; the discriminating measurement needs access this phase does not have |
| SGW-U drop event | **`SGWU_FIRST_BURST_DROPS_OBSERVED`** - real, attributable, mechanism unresolved |
| Root cause | **`SGWU_ROOT_CAUSE_NOT_ESTABLISHED`** - no confirmed classification |
| PGW-U 16 MiB result | **limited** - zero drops over a one-second window; `PGWU_LOSS_CHAIN_RESOLVED` not marked |
| UL 60 s | **`UL_TEST_ABORTED_SOCKET_DROPS`** unchanged, no measured interval |
| OCS campaign ledger | `OCS_RECONCILED` for the aborted second (136,324,147 B) |
| OCS invariant | **`OCS_ACCOUNTING_MISMATCH`** with `UNEXPLAINED_2POW32_USED_INCREMENT`, preserved, not repaired |
| Two-direction budget | **`BLOCKED_OCS_BUDGET`** - 1,986,153,930 B short |
| PERF-P1 | **`PERF_P1_SUSTAINED_BELOW_TARGET`** (UL 928.69, DL 947.24 Mbps) |
| PERF-P2 | **`REAL_512_UE_ACCEPTED`**, untouched |
| Owner sessions | 1 data session, 6 MME-UEs; none touched |
| Phase boundary | no optimization phase started |

The new technical content of this phase is one number: on this host, with the
SGW-U's own single-datagram receive shape and a 4 MiB socket, a paced 1 Gbps
load runs **drop-free up to 1.6 Gbps**, while nine drops appear only at the edge
where a **~21 ms** receiver stall carries the queue just past its limit (or where
sustained overload reaches hundreds of thousands of packets per second, which
costs thousands of drops, not nine). Neither is proved for the production
SGW-U; both are now bounded.

---

## 2. Repository and baseline (FHR-G1, FHR-G2)

| | RANWeave | Open5GS |
|---|---|---|
| Path | `/home/agent-dev/project/RANWeave` | `/usr/local/src/xcloud-5gs` |
| Remote | `github.com/YGone-001/RANWeave.git` | `github.com/YGone-001/Core-Network.git` |
| Branch | `develop` | `develop` |
| HEAD at start | `49153cc237fe6cef37256eb68d3037991cc37767` | `7df8ada9dcc0e232e63103f7f87186d37a472c1f` |
| `origin/develop` | `49153cc` (equal) | same |
| `origin/master` | `4f45e18f80b0684f7d6e29f1fea0f579e9243d68` (frozen, unchanged) | n/a |
| Worktree | clean at the end (HEAD `53d23ff`) | `M src/upf/gtp-path.c` (preserved lazy-logging patch), `install.debug-backup/` untracked |
| Previous CI | run `44282695667` on `49153cc`, 5/5 success | n/a |
| `AGENTS.md` | read, unchanged this phase | n/a |

**Final commit for this phase: `53d23ff9515266b9feb2e309fbfee008e52ce9ea`**
(two documentation commits, forward-only on `develop`), pushed by the repository
owner and verified: `origin/develop` equals it, run `44444278481` is 5/5 success.

All six SHA-256 values above were read from `/proc/<pid>/exe` of the running
processes in this phase, not carried over from the previous report.

The previous five-job baseline is confirmed from the earlier first-burst report and is
consistent with `origin/develop` still being `49153cc`: gcc, clang, ASan+UBSan,
coverage, and the four privileged TUN cases, all successful on that SHA.

Installed binary identity, read from the running processes rather than from the
report:

| NF | PID | `/proc/<pid>/exe` SHA-256 | Uptime | Threads | RSS |
|---|---|---:|---:|---:|---:|
| `mmed` | 628194 | `7c912d732b1d124e...` | 1d18:25 | 27 | 10,456 kB |
| `sgwcd` | 628244 | `72d83170dcd92703...` | 1d18:25 | 2 | 10,404 kB |
| `sgwud` | 628986 | `f5467086f91c0a8d...` | 1d18:24 | 2 | 9,724 kB |
| `smfd` | 628289 | `5f24c6c382699994...` | 1d18:25 | 42 | 19,548 kB |
| `upfd` | 1022193 | `94b4347913122ceb...` (**original**) | 15:58 | 2 | 37,540 kB |
| `ocsd` | 634373 | `32c33edda7fffc33...` | 1d18:19 | 30 | 15,304 kB |

`sgwud` reports `xCloud R50V208-30-g327d980+`; `git diff 327d980..7df8ada`
touches `src/ocs/` only, so the installed SGW-U binary and the audited
`src/sgwu/` source are the same code. The original UPF binary is still the one
running (`94b4347913122ceb`, byte-identical to the installed file).

---

## 3. the 1 Gbps sustained acceptance result reconciliation (FHR-G3)

The previous report's measured result is preserved. Three inference statements
are narrowed, not withdrawn:

1. **PGW-U 16 MiB, zero drops.** The observation covers roughly one second. It
   supports the receive-buffer hypothesis and proves the PGW-U did not drop in
   that second; it does not prove the 16 MiB socket stays drop-free for 65 s.
   `PGWU_LOSS_CHAIN_RESOLVED` is **not** marked.
2. **SGW-U nine drops.** A real loss event at a real socket, attributable to
   this UE's first uplink second (the counter had been zero for 24 h). The
   report's two candidate mechanisms (cold-start stall, first-burst queueing)
   remain candidates. Neither is confirmed.
3. **Performance.** No measured 60-second interval exists and no goodput is
   reported from the interrupted client. `UL_TEST_ABORTED_SOCKET_DROPS` stands.

One factual correction to the previous report's residual-session section:
session `...;1794901078;234;app_gy` is **no longer active**. It was closed at
`2026-11-18T10:03:17Z`, the instant session `...;272` was created for the
aborted attempt, i.e. by normal same-IMSI/same-APN supersession and not by any
operator action. Section 13 records the current residual.

---

## 4. SGW-U source-path audit (FHR-G12, FHR-G13)

Open5GS 2.8.0, `src/sgwu/` (unmodified; the only working-tree change in the
whole tree is `src/upf/gtp-path.c`).

```text
sgwu_main()                       src/sgwu/init.c:109
  ogs_pollset_poll(pollset, ogs_timer_mgr_next(...))     src/sgwu/init.c:116
    epoll_wait(...pollset->capacity...)                  lib/core/ogs-epoll.c:216
    dispatch each ready fd once                          lib/core/ogs-epoll.c:227
  ogs_timer_mgr_expire(...)                              src/sgwu/init.c (after poll)
      |
      v
_gtpv1_u_recv_cb()                src/sgwu/gtp-path.c:27   (registered level-triggered
                                                            at src/sgwu/gtp-path.c:336)
  ogs_pkbuf_alloc(packet_pool, OGS_MAX_PKT_LEN)            src/sgwu/gtp-path.c:44
  ogs_recvfrom(fd, ...)                                    src/sgwu/gtp-path.c:52   <- ONE datagram
  ogs_gtpu_parse_header(...)                               src/sgwu/gtp-path.c:71
  ogs_pfcp_object_find_by_teid(...)                        src/sgwu/gtp-path.c:200
  ogs_pfcp_up_handle_pdr(...)                              src/sgwu/gtp-path.c:267
    -> ogs_pfcp_send_gtpu()   (one sendto per packet)      lib/pfcp/path.c:398
```

Answers to the questions the work order asks:

- **One packet per callback or a drain loop?** One. `_gtpv1_u_recv_cb` issues a
  single `ogs_recvfrom` and returns. There is no `while (recv() > 0)` loop. The
  poll is level-triggered, so a backlog is drained by repeatedly re-entering
  `epoll_wait`, one datagram per iteration.
- **What shares the loop?** PFCP (`src/sgwu/pfcp-path.c`), the session/URR
  timers, and the FSM. `ogs_timer_mgr_expire()` runs after each poll, so a large
  number of expired timers is processed inside the same loop iteration.
- **Same receive implementation as PGW-U?** No - the files are separate
  (`src/sgwu/gtp-path.c` vs `src/upf/gtp-path.c`) and the SGW-U callback is
  strictly single-datagram, so nothing was assumed across them.

### 4.1 Where the 4 MiB comes from - and why it is a restart hazard

`sgwu_gtp_open()` -> `ogs_gtp_server()` (`lib/gtp/path.c:22`) ->
`ogs_udp_server()` -> `ogs_sock_socket()` -> plain `socket()`. There is **no**
`setsockopt(SO_RCVBUF)` anywhere in Open5GS (the only `SO_RCVBUF` references in
the tree are in the bundled freeDiameter documentation), so the socket inherits
`net.core.rmem_default` at creation.

Measured now, read-only:

```text
net.core.rmem_default = 212992          net.core.rmem_max = 212992
live SGW-U socket     rb4194304         (created 2026-11-17 15:38, rmem_default was 4 MiB then)
```

Consequences, verified in three isolated sockets inside a private network
namespace (no production socket touched):

| Case | Resulting `SO_RCVBUF` |
|---|---:|
| no `setsockopt`, `rmem_default=212992` (root netns) | 212,992 |
| `setsockopt(4 MiB)`, `rmem_max=212992` (root netns) | **425,984** (clamped, doubled) |
| `SO_RCVBUFFORCE(2 MiB)` in a test namespace | 4,194,304 |

So:

- the 4 MiB is **inherited**, not configured, and cannot be changed on the live
  socket;
- a **restart would shrink it to 212,992 B** unless `rmem_default` is raised
  first - the opposite of the intended "give the SGW-U a bigger buffer" move;
- there is no supported Open5GS configuration knob for it, and no way to change
  the budget without recreating the socket (i.e. restarting `sgwud`).

This is recorded as an operator hazard. It is **not** a recommendation to
restart.

---

## 5. Current socket state (FHR-G6)

`/proc/net/udp` and `ss -uanm`, matched to owning processes by inode:

| Role | Endpoint | Inode | Owner | `sk_rcvbuf` | rx queue | drops | UDP errors |
|---|---|---:|---|---:|---:|---:|---:|
| **SGW-U GTP-U** | 10.10.0.139:2152 | 2075947 (fd 7) | `sgwud` 628986 | 4,194,304 | 0 | **9** | 0 |
| PGW-U GTP-U | 127.0.0.7:2152 | 3485631 (fd 9) | `upfd` 1022193 | 4,194,304 | 0 | 0 | 0 |
| SMF GTP-U | 127.0.0.4:2152 | 2073119 (fd 17) | `smfd` 628289 | 212,992 | 0 | 0 | 0 |
| eNB S1-U | 127.0.0.5:2152 | - | - | - | - | - | **absent** |
| UE radio | 127.0.0.1:32000 | - | - | - | - | - | **absent** |

The nine drops are still on the SGW-U counter because the socket has not been
recreated since 2026-11-17 15:38; nothing has been dropped since. The PGW-U is
back at its 4 MiB baseline (the 16 MiB Gate B setting was reverted in the single-UE performance work-H).
No campaign eNB or UE is running, so two of the five previously monitored sockets
do not exist. PIDs and endpoints were re-read here, not copied from the previous
report.

---

## 6. Current host memory, swap and CPU state (FHR-G9, FHR-G10)

```text
CPU      Intel i5-9600K, 6 cores, 1 thread/core, max 4.6 GHz (scaling 76%)
cgroup   /user.slice/user-0.slice/session-818.scope   cpu.max = "max 100000"  (no quota)
memory   8,108,212,224 B total, 3,410,759,680 B available, 241,389,568 B free
swap     4,294,963,200 B total, 2,035,412,992 B used (1.90 GiB), 2,259,550,208 B free
load     0.38 0.42 0.29 on 6 cores, uptime 5d15h
```

Ten-second deltas, taken during this phase:

| Counter | Delta |
|---|---:|
| `pswpin` / `pswpout` | **0 / 0** |
| `pgmajfault` (host-wide) | 7 |
| `pgfault` | 127,087 |
| `pgpgin` / `pgpgout` | 4,288 / 2,752 |

| Pressure | avg10 | avg60 | avg300 |
|---|---:|---:|---:|
| memory `some` | 0.00 | 0.04 | 0.01 |
| memory `full` | 0.00 | 0.03 | 0.00 |
| io `some` | 0.43 | 3.72 | 2.49 |

Per-core over the same window: user 7.6-14.2%, system 1.2-3.3%, **softirq
0.0-0.4%**, idle 83.0-91.0%. Softirq event deltas: `NET_RX` 1,665, `NET_TX` 2,
`SCHED` 5,101, `RCU` 7,525, `TIMER` 2,632.

**Used swap is not active swapping.** 1.90 GiB of swap is occupied, but the
swap-in and swap-out counters did not move at all in ten seconds, memory PSI is
0.01 at the 300 s average, and the host is 88% idle. The previous phase's
observation (3.76 GiB used, 3.4 GiB available) described *occupancy* during a
busier period; it was never evidence of thrashing, and this sample shows that
occupancy alone would have been a misleading indicator.

---

## 7. Historical nine-drop timeline (FHR-G14, FHR-G15)

Reconstructed from the surviving artifacts in `/tmp/phase19-fh/` (1 Hz socket
sampler, 0.5 s abort watcher, eNB log, aborted iperf3 JSON). All times UTC.

| Time | Observation |
|---|---|
| 10:03:17.975 | SGW-U session added (`F-SEID UP:0x171`), attach complete |
| 10:03:18 | readiness gate passed; 10 s settle begins |
| 10:03:28 | iperf3 connects: 4 streams, `-b 250M -t 60 -O 5`; JSON `omit=5 duration=60 target_bitrate=250000000` |
| 10:03:29 | **SGW-U rxq = 244,608 B, drops = 0** (PGW-U 656,640 B, UE radio 167,040 B) |
| 10:03:29 | 0.5 s watcher sees the first new drop; SIGINT to the client |
| 10:03:30 | **SGW-U rxq = 0, drops = 9**; every other socket delta 0 |
| 10:03:30 | client exits 1; JSON holds 2 pre-test intervals and `end.seconds=1.224`, no measured window |

What was actually captured: five socket drop counters before/after, a 1 Hz
queue/drop trace, eNB and UE text logs, an aborted iperf3 JSON, and process
metrics for `upfd` and `iperf3`.

What was **not** captured, and is therefore not reconstructed:

- **No queue sample at the drop instant.** The peak between 10:03:29 and
  10:03:30 is unknown; the last pre-drop sample is a lower bound of 244,608 B
  (5.8% of the budget). **`INITIAL_QUEUE_PEAK_NOT_MEASURED`.**
- **No page-fault or swap-in sample.** `pidstat -t` was attached to `upfd`, not
  `sgwud`; no `/proc/<pid>/stat` or `schedstat` was read for the SGW-U at all.
  **`PAGE_IN_STALL_NOT_ESTABLISHED`.**
- **No offered-rate sample at sub-second resolution.** Only the eNB totals for
  the whole run survive: 101,530 uplink packets / 142,069,796 B.
- No RTT (this iperf3 build reports zero RTT for these TCP streams).

Nothing is inferred at sub-second resolution from the 1 Hz samples, and the nine
drops are preserved as nine drops - not converted into an estimated burst size.

---

## 8. Scheduler and page-fault evidence (FHR-G11)

Read-only counters for the SGW-U data thread (TID 628988), the thread that runs
the GTP-U callback; process lifetime 1d18:24:

| Counter | Value | Note |
|---|---:|---|
| minor faults | 709,581 | lifetime |
| **major faults** | **1,027** | lifetime; no time distribution available |
| voluntary ctxt switches | 4,434,657 | lifetime |
| involuntary ctxt switches | 325,509 | lifetime |
| CPU migrations | 61,864 | lifetime |
| `schedstat` run / wait | 259.78 s / 18.41 s | lifetime |
| utime / stime | 62.9 s / 196.9 s | ≈ 0.17% of one core over 1.77 days |

Process memory: **VmSwap 23,772 kB**, of which **22,676 kB is anonymous heap**;
VmRSS 9,428 kB against VmData 265,896 kB.

Interpretation, held to what the counters can support: the process has a large
pool heap that is mostly not resident and 23.8 MB of it currently sits in swap.
A cold packet burst must fault that heap back in. A major fault on a swap file
can take single-digit milliseconds, and section 10 shows that about 21 ms of
receiver stall is what a 4 MiB queue tolerates at 1 Gbps. That makes page-in the
strongest *available* explanation - but the counters are lifetime totals with no
timestamp, so they cannot be aligned with 10:03:29Z. The classification stays
`SGWU_ROOT_CAUSE_NOT_ESTABLISHED`.

---

## 9. Offline burst and pacing experiment (FHR-G16, FHR-G17)

Isolated, test-owned, and complete:

```text
private network namespace (unshare --net), veth pair 192.168.99.1 <-> .2, MTU 1500
test ports 5201 (receiver) / 5202 (loopback sink); production 2152 never bound
receiver: epoll level-triggered, ONE recvfrom per wakeup, one forwarding send  (the
          src/sgwu/gtp-path.c shape), payload 1,436 B
socket:   SO_RCVBUFFORCE(2 MiB) -> sk_rcvbuf 4,194,304 B (the live SGW-U budget)
sampler:  /proc/net/udp at ~500 Hz for rx_queue and the drops column
```

Steady paced arrival:

| Offered | Delivered | Queue peak | Drops | Receiver CPU |
|---|---:|---:|---:|---:|
| 919 Mbps / 80k pps | 80,020 | 829,440 B | 0 | 25.2% |
| 1,149 Mbps / 100k pps | 100,029 | 1,032,192 B | 0 | 30.1% |
| 1,379 Mbps / 120k pps | 120,012 | 188,928 B | 0 | 35.0% |
| 1,609 Mbps / 140k pps | 140,024 | 958,464 B | 0 | 41.7% |

Unpaced burst:

| Pattern | Offered | Delivered | Queue peak | Drops |
|---|---:|---:|---:|---:|
| 100 ms burst | 494,915 pps / 5.69 Gbps | 401,836 pps | 3,398,400 B | **7,795** |
| 500 ms burst | 493,775 pps / 5.67 Gbps | 399,568 pps | 4,195,584 B | **45,703** |

Fixed 919 Mbps offer plus a deliberate receiver stall:

| Stall | Queue peak | Drops |
|---:|---:|---:|
| 5 ms | 937,728 B | 0 |
| 20 ms | 3,711,744 B | 0 |
| 21 ms | 3,891,456 B | 0 |
| 22 ms | 4,075,776 B | 41 |
| 23 ms | 4,193,280 B | 129 |
| 25 ms | 4,193,280 B | 435 |
| 30 ms | 4,193,280 B | 673 |

Buffer sensitivity, same offer, 512 KB budget: 0 drops with no stall (queue
393,984 B), **2,194 drops** with a 20 ms stall.

Read-out:

1. **Steady 1 Gbps is not the limiting case.** The same receive shape carries
    1.6 Gbps with zero drops at 42% of one core. Queue occupancy stays under
   1 MB, i.e. about a quarter of the budget. Against the 74% of a core that
   `upfd` measured on the same uplink at ~914 Mbps, the production data plane is
   roughly 2.5x this loop's per-packet cost; it would have to be three to four
   times slower again to saturate at 1 Gbps.
2. **Nine drops is a threshold event, not a sustained overload.** Sustained
   overshoot costs thousands of drops (7,795 and 45,703 above), so a flat or
   mildly over-target 1 Gbps offer cannot produce a loss count of nine. At
   919 Mbps a 4 MiB queue absorbs 21 ms of stall and the first losses appear
   immediately past it - 41 drops at 22 ms, growing roughly linearly thereafter.
3. **The buffer does matter, but only against a stall.** 512 KB drops 2,194
   packets on a 20 ms stall where 4 MiB drops none - which is why the SGW-U's
   4 MiB is not obviously wrong and why a 16 MiB SGW-U buffer is not obviously
   the answer either.

Scope limit, stated explicitly: this experiment shows which burst and stall
patterns are **sufficient** to produce a handful of drops at this socket budget.
It does not show that the production SGW-U experienced either, and none of these
numbers is EPC throughput. No result here is labelled real-EPC evidence.

---

## 10. TCP pacing and sender controls (FHR-G18)

Installed `iperf 3.16`, kernel 6.17.0-35, `tcp_available_congestion_control =
reno cubic` (no BBR), `fq_codel` on `ogstun`/`eno1`, `sch_fq` loadable
(`tc qdisc add dev lo root fq` succeeds in a test namespace).

Supported sender controls and their limits:

| Control | What it actually does | Limit |
|---|---|---|
| `-b N` | application-level token bucket, refilled every `--pacing-timer` (default 1,000 µs) | not an instantaneous ceiling; the 19-F-H run showed +12.5% per-second aggregate on the EPC path |
| `--pacing-timer` | granularity of the same bucket | smaller values buy finer bursts, not a shaper |
| `--fq-rate N` | enables `SO_MAX_PACING_RATE` ksoftirqd/EDT pacing, requires the `fq` qdisc on the egress device | on loopback it measured identical to `-b`; applying it to the EPC path means adding a qdisc to `ogstun`/the veth, a protected-host change |
| TCP congestion control | cubic only (reno/cubic available) | ACK-clocked; no fixed-rate mode |
| `--pacing-timer` + `-b` on 4 streams | four independent buckets | aggregate overshoot is a property of ACK clocking and queue drain, not of the bucket |

A sender capped at exactly 1,000 Mbps can therefore never guarantee 1,000 Mbps
of receiver goodput: retransmissions, ACK compression and pacing quantisation all
consume offered capacity. The 1 Gbps **receiver goodput** target is not relaxed
anywhere in this phase.

---

## 11. OCS invariant anomaly (FHR-G20)

Current balance for IMSI `460020000000400`, read-only:

```text
data_total        274,877,906,944   (= 64 x 2^32)
data_used         139,498,575,114
data_reserved          10,485,760
data_available    135,368,846,070
-----------------------------------
used+reserved+avail 274,877,906,944   gap = 0
```

The historical 2^32 gap is closed, but it was closed by an **unexplained
increase of exactly 4,294,967,296 B in `data_used`** between the 2026-11-18
08:0xZ snapshot (`used 128,264,270,706`) and 09:52Z (`used 139,362,250,967`),
during an idle period in which this subscriber generated no traffic; the two
session records in that interval account for only 6,803,012,965 B.

Still true today, re-checked rather than assumed:

- `ocs_repair_operations`: **0** documents for this IMSI;
- `ocs_events`: **0** documents for this IMSI;
- `ocs_reconciliation_anomalies`: 224 documents in the collection, **0** for
  this IMSI;
- the OCS balance write paths are `int64_t` arithmetic and preserve the
  invariant, so the movement did not come from ordinary reservation or
  settlement.

Status: **`OCS_ACCOUNTING_MISMATCH`** with
**`UNEXPLAINED_2POW32_USED_INCREMENT`**. No compensating transaction was
written, no field was modified, and the anomaly is not mixed into the campaign
accounting below. Adding or subtracting 4 GiB would hide the same amount
somewhere else.

The movement since then is fully explained: `data_used` rose by exactly
136,324,147 B and `data_available` fell by exactly the same amount, which is
session `...;272`.

---

## 12. Outstanding Gy sessions (FHR-G19)

| Session | State | `used_total` | Note |
|---|---|---:|---|
| `...;1794901078;234;app_gy` | **closed** | 3,023,405,365 | closed `2026-11-18T10:03:17Z` by supersession when `;272` opened |
| `...;1794901078;272;app_gy` | **active** | 136,324,147 | 0-octet CCR-U every 5 min (01:59:49Z, 02:04:49Z), 10 MiB reservation held |

So the residual inventory is **one** session, not two: `;272` is the
charging-only residual left by the aborted 60-second attempt - its data plane
ended with the UE process, but it keeps a 10 MiB reservation and a five-minute
CCR-U heartbeat. It was not force-closed; that needs a separately authorised and
supported procedure.

`;234` closing on its own is the reconciliation the previous phase could not
make: the "second residual" was superseded by the next attach, not left behind.

---

## 13. Budget, reserve and headroom (FHR-G21, FHR-G22)

```text
data_available now                135,368,846,070 B
protected reserve                 120,000,000,000 B
headroom above the reserve         15,368,846,070 B

one 65 s profile at 1 Gbps          8.125 GB application
charged at the measured 1.068x      8.678 GB
after one direction                 6.691 GB left

two directions                     16.250 GB application
charged at 1.068x                  17.355 GB
shortfall                           1,986,153,930 B
```

**`BLOCKED_OCS_BUDGET`** for the two-direction matrix, unchanged. Exact
additional quota needed: **1,986,153,930 B** plus a separately identified
operational contingency of 1.0 GB (≈ 1.4% of one profile, covering attach,
retransmissions and the 10 MiB reservation held by `;272`), i.e. **3.0 GB** in
round terms. The 120 GB reserve is not lowered, subscriber credit is not
modified, and no OCS field was written.

---

## 14. Protected owner session state (FHR-G7, FHR-G25)

Re-read, not assumed - the population is **smaller** than the seven sessions the
previous phase recorded:

| Source | Count |
|---|---:|
| `mmed` "Number of MME-UEs is now" | **6** |
| SGW-U "Number of SGWU-Sessions is now" | **1** |
| SMF metrics `gtp2_sessions_active` / `pfcp_sessions_active` / `bearers_active` | **1 / 1 / 1** |
| UPF "Number of UPF-sessions is now" | **1** |

The seven sessions present on 2026-11-18 were released at 18:06:34 local
(10:06:34Z) and not replaced; one data session has been re-established since.
The six MME-UEs are control-plane registrations (the last events in `mme.log`
are attach attempts from an IMSI that the HSS rejects).

Nothing was detached, deleted, restarted, reconfigured or charged. No MME, SMF,
SGW-C, SGW-U or PGW-U process was restarted (PIDs identical to the single-UE performance H
baseline for MME/SGW-C/SGW-U/SMF/OCS; UPF uptime 15:58 predates this phase). No
GTP-U socket setting was changed. No SGW-U restart was attempted, and the
section 4.1 finding shows why that matters: a restart today would shrink the
budget from 4 MiB to 212,992 B.

---

## 15. Primary root-cause classification (FHR-G4, FHR-G5)

**`SGWU_ROOT_CAUSE_NOT_ESTABLISHED`.**

Ranked against the evidence actually held:

| Candidate | Support | Verdict |
|---|---|---|
| Short-lived burst queue overflow | receiver saturates at ~400k pps in the offline model; the aborted run offered ~75-100k pps by eNB totals | **not established** - would need a burst an order of magnitude above the surviving rate evidence |
| SGW-U scheduler stall | 325,509 lifetime involuntary switches, `sched` run/wait totals | **not established** - no time-aligned sample exists |
| Major page faults / swap-in | 1,027 lifetime major faults, 23.8 MB anonymous heap in swap, ≈21 ms is the overflow threshold | **plausible, unproven** - no timestamped counter |
| UDP receive-buffer limit | 4 MiB inherited; offline shows 4 MiB absorbs a 21 ms stall at 1 Gbps | **necessary but not sufficient** - the buffer is not small enough to overflow on flat 1 Gbps |
| Host networking / Softirq contention | NET_RX softirq 0.0-0.4% per core, 88% idle, load 0.38 | **not supported** for the current host state |
| TCP pacing behaviour | `-b` is a token bucket; +12.5% observed per-second on this path in 19-F-H | **real but bounded** - a +12.5% overshoot is 112k pps, not 400k |

The single statement the evidence does support, and the one to carry forward:
**nine drops at this socket budget is a ~21 ms threshold event, so the SGW-U
processing loop must have been off-CPU or page-blocked for roughly that long at
the moment of the first burst.**

---

## 16. The one proposed next experiment

**Option C - SGW-U scheduling/fault investigation.** One bounded live uplink
run whose only purpose is the missing measurement. No code change, no restart,
no socket change, no host sysctl change, no qdisc change.

```text
workload   1 UE (IMSI 460020000000400), 4 TCP streams, 0.9 Gbps offered
           (-P 4 -b 225M -t 10 -O 2), one UE, bounded to 10 s of measurement
endpoint   host 10.45.0.1 (ogstun) as in 19-F-H; GGSN/PGW-U unchanged
expected   ~1.35 GB application (2 s pre-test + 10 s measured at 0.9 Gbps),
           ~1.45 GB charged at 1.068x  (fits in 15.37 GB)
sampling   200 Hz, read-only, all timestamped to CLOCK_MONOTONIC and aligned to
           the eNB's own transmit counters:
             /proc/<sgwud>/task/<tid>/stat     minflt, majflt, utime, stime
             /proc/<sgwud>/task/<tid>/schedstat run_ns, wait_ns, slices
             /proc/<sgwud>/status              voluntary/nonvoluntary switches
             /proc/<sgwud>/smaps_rollup        VmSwap, VmRSS
             /proc/net/udp                     SGW-U rx_queue and drops
             /proc/pressure/memory             some/full
             eNB statistics                    uplink packets/s (offered rate)
stop rule  abort on the first new SGW-U drop, as in 19-F-H; PGW-U and the four
           other sockets watched with the same 0.5 s watcher
success    a drop coinciding with a >= 20 ms run-queue gap or a major-fault
           burst  ->  SGWU_PAGE_IN_STALL or SGWU_SCHEDULER_STALL
           a drop coinciding with an offered-rate spike above 300k pps with no
           stall    ->  sender-burst attribution
rollback   none needed: no state is changed; the UE and namespace are torn down
           as in 19-F-H
```

Why this and not the alternatives:

- **Option A (sender pacing) is rejected as the primary experiment.** It would
  remove a burst, but the offline result shows a +12.5% bucket overshoot lands
  around 112k pps, far below the ~400k pps the receiver needs to saturate. Pacing
  would test the wrong quantity and could "pass" while leaving the stall
  untouched.
- **Option B (SGW-U 16 MiB) is rejected.** It requires a `sgwud` restart, which
  would disrupt the one protected session and - per section 4.1 - would first
  give the socket 212,992 B, not 16 MiB. A larger buffer also only buys more
  stall tolerance; it does not identify the stall.
- **Option D is not taken**, because a measurement-only run with no state change
  exists and is cheap.

---

## 17. Authorization and rollback requirements (FHR-G25)

This phase authorised only read-only inspection and isolated non-EPC testing,
and used exactly that. The gate record is:

| Gate | State |
|---|---|
| the 1 Gbps sustained acceptance Gate A (live benchmark) | **consumed** in 19-F-H, does not extend here |
| the 1 Gbps sustained acceptance Gate B (runtime changes) | **consumed** |
| the 1 Gbps sustained acceptance Gate C (profiling) | **consumed** |
| Real EPC traffic in this phase | **none**; no `lte-enb`, `lte-ue` or `iperf3` was started against the EPC |
| EPC restart in this phase | **none** |
| Host sysctl / qdisc / affinity change in this phase | **none** |
| OCS write in this phase | **none** (read-only `mongosh` queries) |
| Offline experiment scope | private network namespace, test-owned ports 5201/5202, no production endpoint bound |

The experiment in section 16 needs, separately and explicitly:

1. **Live-traffic approval** for one 10 s uplink run at 0.9 Gbps on IMSI
   460020000000400, with the single-UE performance H stop rule (abort on the first drop).
2. **Read-only profiling approval** for the running SGW-U process (no ptrace, no
   `perf`, no code change - only `/proc` reads at 200 Hz).
3. **Budget approval** for ~1.45 GB charged against the 15.37 GB headroom.

It does **not** need, and must not be bundled with, a `sgwud`/PGW-U restart, a
socket-buffer change, a qdisc change, or any Open5GS modification.

---

## 18. PERF-P1 and PERF-P2 status

**PERF-P1: `PERF_P1_SUSTAINED_BELOW_TARGET`.** Uplink 928.69 Mbps and downlink
947.24 Mbps at 60 s remain the only accepted sustained measurements, both below
1 Gbps. The 1,160.78 Mbps uplink peak over 20 s still does not count: it was
measured while the PGW-U socket was dropping (471 drops) and it is not a
60-second zero-drop result. This phase produced no new throughput number and
changed no verdict.

**PERF-P2: `REAL_512_UE_ACCEPTED`, untouched.** No registration, NAS, bearer,
TEID or TUN code was touched, and no 512-UE campaign was run.

---

## 19. Gate matrix

| Gate | Requirement | Status |
|---|---|---|
| FHR-G1 | Repository and baseline SHA verified | PASS - `49153cc`, `origin/develop` equal, worktree clean |
| FHR-G2 | Historical five-job CI baseline confirmed | PASS - run `44282695667` on `49153cc` |
| FHR-G3 | the 1 Gbps sustained acceptance failure evidence preserved | PASS - section 3, result kept, inferences narrowed |
| FHR-G4 | Nine-drop event correctly classified | PASS - `SGWU_FIRST_BURST_DROPS_OBSERVED`, mechanism not classified |
| FHR-G5 | PGW-U zero-drop observation appropriately limited | PASS - one-second window, `PGWU_LOSS_CHAIN_RESOLVED` not marked |
| FHR-G6 | Actual current SGW-U socket identified | PASS - inode 2075947, `sgwud` 628986, 10.10.0.139:2152 |
| FHR-G7 | Protected owner sessions inventoried | PASS - 1 data session, 6 MME-UEs, re-read live |
| FHR-G8 | No unauthorized EPC restart | PASS - no EPC process restarted at all |
| FHR-G9 | Current host memory and swap state inspected | PASS - section 6 |
| FHR-G10 | Active swap-in distinguished from used swap | PASS - 0 `pswpin`/`pswpout` over 10 s with 1.90 GiB occupied |
| FHR-G11 | SGW-U scheduling and page-fault evidence assessed | PASS (assessment) - lifetime counters only; time-aligned data absent and recorded as such |
| FHR-G12 | SGW-U packet-processing source path documented | PASS - section 4, file and line level |
| FHR-G13 | Socket-buffer initialization mechanism verified | PASS - inherited `rmem_default`, no `setsockopt`; three-case readback |
| FHR-G14 | Historical drop timeline reconstructed | PASS - section 7 |
| FHR-G15 | Sub-second evidence gaps explicitly stated | PASS - `INITIAL_QUEUE_PEAK_NOT_MEASURED`, `PAGE_IN_STALL_NOT_ESTABLISHED` |
| FHR-G16 | Offline burst and pacing controls validated where feasible | PASS - section 9, 16 isolated runs |
| FHR-G17 | No offline result misrepresented as real EPC throughput | PASS - scope limit stated in section 9 |
| FHR-G18 | TCP pacing limitations documented | PASS - section 10 |
| FHR-G19 | Residual Gy sessions classified | PASS - `;234` closed by supersession, `;272` active |
| FHR-G20 | Unexplained 2^32 OCS increment retained | PASS - section 11, no repair written |
| FHR-G21 | Current available quota checked | PASS - 135,368,846,070 B |
| FHR-G22 | 120-GB reserve preserved | PASS - unchanged |
| FHR-G23 | No unauthorized OCS writes | PASS - read-only queries only |
| FHR-G24 | Exactly one primary next experiment recommended | PASS - Option C, section 16 |
| FHR-G25 | Maintenance and live-load authorization boundaries honored | PASS - no traffic, no restart, no config change |
| FHR-G26 | PERF-P1 verdict retained accurately | PASS - section 18 |
| FHR-G27 | PERF-P2 512-UE acceptance preserved | PASS |
| FHR-G28 | Documentation updated without altering historical evidence | PASS - benchmark 16.9/16.10, roadmap 2.9 |
| FHR-G29 | Five-job exact-SHA CI if tracked changes | PASS - run `44444278481` on `53d23ff`, 5/5 success, four privileged cases individually green (section 20.1) |
| FHR-G30 | Local final report generated | PASS - this file |
| FHR-G31 | No subsequent performance optimization phase started | PASS |

---

## 20. Documentation and CI (FHR-G28, FHR-G29)

Tracked documentation changed:

- `docs/performance/lte-single-ue-1gbps-benchmark.md` - new sections 16.9 (what the nine
  drops do and do not establish, the single-datagram receive path, the inherited
  socket budget and the restart hazard) and 16.10 (the offline burst/stall
  characterisation).
- `docs/performance/lte-performance-scalability-roadmap.md` - new section 2.9 (first-burst
  attribution, the restart hazard, the single next measurement).

`AGENTS.md` is unchanged: no project instruction changed in this phase.

The commits are documentation-only, forward-only on `develop`, no amend, rebase
or reset:

| Commit | Subject |
|---|---|
| `53824edf675967160c549388d872310e521cfe05` | docs: record the sgw-u first-burst attribution and the next measurement |
| `53d23ff9515266b9feb2e309fbfee008e52ce9ea` | docs: tighten the sgw-u drop-threshold wording |

This environment cannot answer GitHub's HTTPS credential prompt, so the push was
performed by the repository owner. Remote state after the push, read back with a
fresh `git fetch`:

```text
origin/develop  53d23ff9515266b9feb2e309fbfee008e52ce9ea   (= HEAD)
origin/master   4f45e18f80b0684f7d6e29f1fea0f579e9243d68   (frozen, unchanged)
worktree        clean
```

### 20.1 Exact-SHA five-job CI

Workflow run **`44444278481`** (workflow `Test`, event `push`, branch `develop`)
on head SHA `53d23ff9515266b9feb2e309fbfee008e52ce9ea`: **completed successfully**,
2026-11-19T02:26:03Z.

| Job | Conclusion | Started -> finished |
|---|---|---|
| Build and test (gcc) | **success** | 02:26:06Z -> 02:30:23Z |
| Build and test (clang) | **success** | 02:26:07Z -> 02:30:20Z |
| Test (ASan + UBSan) | **success** | 02:26:06Z -> 02:32:13Z |
| Coverage | **success** | 02:26:05Z -> 02:30:40Z |
| Privileged LTE Mobility TUN Integration | **success** | 02:26:06Z -> 02:29:36Z |

The privileged job ran one invocation per skipped case, as `AGENTS.md` requires,
and all four are individually `success` inside job `135292490006`: the TUN
integration, the dedicated-bearer multi-round integration, the connected-mode
handover acceptance, and the core path migration and source release acceptance.

Both commits are documentation-only, so the run proves the suite, the sanitizer
build, the coverage report and the four privileged cases on the exact SHA that
carries the record; the offline experiments ran against this host's test
namespaces, never in CI, and no real-EPC throughput was executed in Actions.

`docs/history/` and `artifacts/` remain Git-excluded; raw artifacts stay local in
`/tmp/phase19-fh/` (the performance work-H) and `/tmp/phase19-fhr/` (this phase: `rx.c`,
`tx.c`, `case.sh`, `sampler.py`, per-case `.rx/.tx/.sample/.drops`).

---

## 21. Final verdict

**Engineering: `BLOCKED_PROFILING_ACCESS`.**

The phase establishes five things and refuses to establish a sixth:

- the nine drops are real, belonged to this UE, and happened inside a one-second
  window whose peak queue occupancy was never sampled;
- the SGW-U receives exactly one datagram per epoll wakeup, so any gap in that
  loop lands in the socket queue;
- the 4 MiB budget is inherited from `net.core.rmem_default`, is not
  configurable in Open5GS, and would become 212,992 B on any restart today;
- a receiver of this shape absorbs 1.6 Gbps with zero drops, so 1 Gbps does not
  overflow it by saturation;
- nine drops is a ~21 ms threshold event at this budget and rate.

What stays open is which of the two remaining mechanisms produced that gap,
because the run that would have shown it was aborted before any profiling sample
existed, and no later authorization to reproduce it with instrumentation has been
granted. Working around that by calling the page-in theory confirmed - or by
recommending a bigger SGW-U buffer, a restart, or a pacing change as though the
mechanism were known - would not be evidence.

**Performance: PERF-P1 remains `PERF_P1_SUSTAINED_BELOW_TARGET`** (UL 928.69,
DL 947.24 Mbps at 60 s). **PERF-P2 remains `REAL_512_UE_ACCEPTED`.** No
subsequent optimization phase was started.

**Delivery:** the two documentation commits are on `origin/develop`
(`53d23ff`), `origin/master` is still `4f45e18`, and workflow run `44444278481`
reports **5/5 success** on that exact SHA with all four privileged TUN cases
green.
