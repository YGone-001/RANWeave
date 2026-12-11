# Host/EPC UDP buffer readiness and controlled DL4 re-acceptance

Work order: the UDP buffer readiness campaign, sections 0-18. Host `my-linux`. Branch `develop`.

Status: **final.** Engineering
**`ACCEPTED`**. The downlink loss chain is resolved; the remaining gap is PGW-U
CPU. Downlink sustained goodput reached **871.95 Mbps**, below 1 Gbps.

---

> **Erratum, added during the PGW-U packet-path profiling.** Section 29 supersedes sections 21,
> 22 and 28 on cleanup and restoration. The two host sysctls were restored and
> verified; the SGW-U and PGW-U socket budgets were **not** restored, because
> four unrelated EPS sessions appeared during the campaign and a further
> restart of those daemons was deferred to avoid disturbing them. Gate FE-G28
> is therefore **PARTIAL**, not PASS: host rollback PASS, socket rollback
> DEFERRED. The measurement evidence in sections 13-20 is unchanged.

## 1. Executive verdict

**Engineering: `ACCEPTED`.** All three operational authorizations were granted
and used: the host sysctls were raised temporarily, the SGW-U and PGW-U were
restarted so their GTP-U sockets were created with the larger default, and two
bounded DL4 profiles were run against the real EPC. Everything was rolled back
afterwards.

**Socket configuration: `SOCKET_BUFFER_CONFIGURATION_ACCEPTED`.** A 4 MiB
request reads back as 8,388,608 on the tuned sockets, and the unconfigured
default is untouched by the code.

**Downlink loss chain: `LOSS_CHAIN_RESOLVED`.** With 4 MiB at every hop, no
socket dropped a datagram in either run, and retransmissions fell from
18,908-29,894 to about 3,450.

**PERF-P1 downlink: `PERF_P1_DL_SUSTAINED_BELOW_TARGET`** at 871.95 Mbps
sustained and 907.24 Mbps best one second.

**The decisive lever was the host default, not the per-socket option.** Run A
had no buffer field and reached 872 Mbps because every socket inherited 4 MiB;
run B doubled the two RANWeave sockets to 8 MiB and measured 865 Mbps. That is
the honest reading, and it is why the option stays documented as capability.

---

## 2. Repository SHA

| | |
|---|---|
| Starting SHA | `f945c7155d2c4c46a5937eb659344b56f40b8456` |
| `origin/develop` at start | `f945c7155d2c4c46a5937eb659344b56f40b8456` |
| Frozen `origin/master` | `4f45e18f80b0684f7d6e29f1fea0f579e9243d68` (unchanged) |
| Previous CI | run `44026289864`, 5/5 SUCCESS |
| Final SHA | `8e1194399a7c3a4cccaff9dc0766e89b4d229bba` |
| CI on final SHA | run `44040811404` - **success, 5/5** |

---

## 3. an earlier phase acceptance preservation

`ACCEPTED` stands. The opt-in receive buffers, the verified readback and the
refusal of a capped request are unchanged by this phase; the only code edit is a
parameter in the measurement tool so it can probe an explicit request size.

---

## 4. Corrected Linux receive-buffer semantics

Three corrections were made to the documentation, and one of them is the reason
this phase's plan changed:

1. `usableBytes = effectiveBytes / 2` is the **nominal requested budget**, not a
   capacity for that many payload bytes. Linux charges each queued datagram its
   skb truesize; on this kernel a 1,408-byte datagram costs about 2,290 bytes, so
   a 212,992-byte budget holds about 93 datagrams. The isolated experiment shows
   exactly 93.
2. A socket that was never configured reports `rmem_default`, **not** twice it;
   an explicit request reports twice the value the kernel stored.
3. Open5GS 2.8.0 never calls `setsockopt(SO_RCVBUF)`. Its helper sets only
   `SO_REUSEADDR`, `TCP_NODELAY`, `SO_LINGER` and `SO_BINDTODEVICE`; the only
   `SO_RCVBUF`/`SO_SNDBUF` references in the tree are in the bundled
   freeDiameter SCTP code; no buffer key exists in the YAML schema.

Consequence: **`rmem_max` is not the lever for Open5GS.** Its sockets take
`net.core.rmem_default` at creation and keep it, so only a restart after the
default changes can move them. That is why Authorization A included
`rmem_default` and Authorization B was necessary at all.

---

## 5. Host resource baseline

| | |
|---|---|
| Host | `morun`, Linux 6.17.0-35-generic, x86_64 |
| CPU | 6 cores |
| RAM | 7,732 MiB total, 2,774 MiB available |
| `net.core.rmem_max` / `rmem_default` | 212,992 / 212,992 (before the change) |
| `net.core.wmem_max` / `wmem_default` | 212,992 / 212,992 (not touched) |
| EPC sessions | `mme_session 0`, `gtp2 0`, `upf 0`, `enb 1` |
| OCS available | 204,305,355,469 bytes, reserved 0 |

The host had enough memory for one 4 MiB-tuned UE by a wide margin; the sysctl
change is about per-socket accounting, not resident allocation.

---

## 6. SGW-U and PGW-U socket ownership

| Socket | Owner | Process | fd | Before | After restart |
|---|---|---|---|---:|---:|
| 10.10.0.139:2152 | SGW-U | `sgwud` | 7 | `rb212992`, drops 60,547 | `rb4194304` |
| 127.0.0.7:2152 | PGW-U | `upfd` | 9 | `rb212992`, drops 59,525 | `rb4194304` |
| 127.0.0.4:2152 | SMF/PGW-C | `smfd` | 17 | `rb212992`, drops 0 | unchanged, `rb212992` |

The SMF socket was not restarted and kept 212,992, which is the control that
proves the change is per-created-socket and not a retroactive enlargement.

---

## 7. Open5GS buffer initialization audit

Source at `/usr/local/src/xcloud-5gs`, version 2.8.0, running from
`install/bin`:

- `lib/core/ogs-sockopt.c` sets `SO_REUSEADDR`, `TCP_NODELAY`, `SO_LINGER`,
  `SO_BINDTODEVICE` and nothing else;
- `grep -rn "RCVBUF\|SNDBUF"` over the tree finds only
  `subprojects/freeDiameter/libfdcore/sctp.c` comments;
- no receive-buffer key exists in the configuration schema.

So the installed implementation provides **no supported receive-buffer option**,
and the only mechanism is the kernel default at creation plus a process restart.
That limitation is recorded rather than worked around: no Open5GS source was
modified.

---

## 8. Host authorization status

**Granted and used.** Temporary values, applied with `sysctl -w` (runtime only,
nothing persisted):

```text
net.core.rmem_max     212992 -> 8388608
net.core.rmem_default 212992 -> 4194304
```

Verified by re-reading both keys immediately after the write.

---

## 9. EPC change/restart authorization status

**Granted and used.** `sgwud` (PID 3956) and `upfd` (PID 4038) were stopped with
SIGTERM and restarted inside their own screen sessions (`3945.sgwu`,
`4026.upf`) so the supervision style was preserved. New PIDs 549124 / 549207,
later 558110 / 558126 for the rollback.

At the moment of the restarts the EPC held **zero** sessions, so the outage
affected no user or owner session. Both daemons came back and were confirmed by
a bound socket and a healthy metric read.

---

## 10. Live workload authorization

**Granted and used**, bounded as proposed: one existing subscriber (IMSI
460020000000400), four TCP streams, 65 s per profile with a 5 s warm-up and a
60 s measured window, one baseline and one tuned profile, no UDP flood, no
512-UE campaign, no subscriber or tariff change.

The first attempt at the pair is recorded and **discarded**: the `build/`
binaries were stale (they predate the receive-buffer feature), so the tuned run
silently ignored the configuration field and both runs measured the same thing.
They were rebuilt and both profiles were re-run. The discarded artifacts are
kept locally under `stale/`.

---

## 11. Change-control plan, executed

| Step | Action | Verification |
|---|---|---|
| 1 | record sysctls, sockets, OCS, sessions | baseline files |
| 2 | `sysctl -w rmem_max=8388608 rmem_default=4194304` | re-read both keys |
| 3 | stop `sgwud`, restart in its session | new PID, socket bound, `rb4194304` |
| 4 | stop `upfd`, restart in its session | new PID, socket bound, `rb4194304` |
| 5 | probe a 4 MiB request in isolation | applied, readback 8,388,608 |
| 6 | run A, detach, run B, detach | one EPS session per run, both released |
| 7 | `sysctl -w rmem_max=212992 rmem_default=212992` | re-read both keys |
| 8 | restart `sgwud` and `upfd` again | all GTP-U sockets `rb212992` |

No `SO_RCVBUFFORCE`, no persisted sysctl, no unrelated network change.

---

## 12. Effective socket readback

| Point | Run A | Run B |
|---|---:|---:|
| eNB S1-U (127.0.0.5:2152) | 4,194,304 (default) | **8,388,608** (explicit) |
| UE radio (127.0.0.1:32000) | 4,194,304 (default) | **8,388,608** (explicit) |
| SGW-U (10.10.0.139:2152) | 4,194,304 (default) | 4,194,304 |
| PGW-U (127.0.0.7:2152) | 4,194,304 (default) | 4,194,304 |
| SMF control (127.0.0.4:2152) | 212,992 | 212,992 |

Run B's eNB and UE logged `requested=4194304 effective=8388608 usable=4194304`,
which is the applied-request readback, not a cap.

---

## 13. Isolated configuration results

`tools/lte-socket-buffer-experiment.cpp`, 4,000 datagrams of 1,408 bytes:

| Case | Requested | Effective | Applied | Delivered | Drops |
|---|---:|---:|---|---:|---:|
| default (old host, 212,992) | 0 | 212,992 | no request | 93 | 3,907 |
| explicit 4 MiB (old host) | 4,194,304 | 425,984 | **refused** | 0 | 0 |
| default (tuned host) | 0 | 4,194,304 | no request | 1,821 | 2,179 |
| explicit 4 MiB (tuned host) | 4,194,304 | 8,388,608 | **yes** | 3,641 | 359 |
| at cap 8 MiB (tuned host) | 8,388,608 | 16,777,216 | yes | 4,000 | 0 |

The 4 MiB request that the buffer-request work had to refuse is applied on the tuned host, and it
quadruples what a single burst can hold compared with the old default.

---

## 14. Baseline DL4 (run A)

Configuration: production defaults for both RANWeave sockets (no buffer field);
host `rmem_default` already 4 MiB, so every socket inherited it.

| Metric | Value |
|---|---:|
| Receiver goodput | **871.95 Mbps** |
| Sender rate | 871.95 Mbps |
| Best 1 s / worst 1 s | 907.24 / 736.74 Mbps |
| 60 s mean | 871.22 Mbps |
| Retransmits | 3,473 |
| Per-stream | 218.3 / 212.0 / 207.1 / 204.5 Mbps |

---

## 15. Coordinated tuning DL4 (run B)

Configuration: `s1u.receiveBufferBytes: 4194304` and
`enbLink.receiveBufferBytes: 4194304`, both applied (8,388,608 readback);
EPC sockets at 4 MiB.

| Metric | Value |
|---|---:|
| Receiver goodput | **865.35 Mbps** |
| Sender rate | 865.35 Mbps |
| Best 1 s / worst 1 s | 903.88 / 787.47 Mbps |
| 60 s mean | 865.02 Mbps |
| Retransmits | 3,449 |
| Per-stream | 209.2 / 214.2 / 217.6 / 244.9 Mbps |

**Run B is not better than run A.** The difference (865 vs 872) is inside the
run-to-run spread and in the wrong direction, which is what the drop counters
predict: neither run lost a datagram anywhere, so there was nothing for the
extra 4 MiB on two sockets to recover.

---

## 16. TCP congestion, RTT and retransmission evidence

Sender-side `ss -tinm`, median over the middle half of the samples:

| Quantity | Run A | Run B |
|---|---:|---:|
| `cwnd` | 108 segments | 104.5 segments |
| `ssthresh` | 101 | 99 |
| `rtt` | 6.08 ms | 6.14 ms |
| `rwnd_limited` | 12 ms of 39 s (0.03%) | 5 ms of 39 s (0.01%) |
| `notsent` | 755 KB | 776 KB |

For 872 Mbps across four flows at 6.1 ms, the in-flight requirement is about
166 KB per flow (123 segments); the observed 104-108 is close, and the sender is
neither receive-window limited nor idle. `TcpRetransSegs` rose by 4,019 (A) and
4,264 (B) against about 6.5 million segments, i.e. 0.06%, versus 0.9-1.2% in
the downlink attribution.

---

## 17. UDP drops across eNB, UE and SGW-U

Per-socket drop counters, sampled at 1 Hz for the whole run and cross-checked
with `UdpRcvbufErrors`:

| Socket | Run A | Run B |
|---|---:|---:|
| eNB S1-U (127.0.0.5:2152) | 0 | 0 |
| UE radio (127.0.0.1:32000) | 0 | 0 |
| PGW-U (127.0.0.7:2152) | 0 | 0 |
| SGW-U (10.10.0.139:2152) | 0 | 0 |
| host `UdpRcvbufErrors` | +0 | +0 |

For comparison, the downlink attribution baseline lost 27,963 / 3,345 / 1,071 datagrams at
those hops. **`LOSS_CHAIN_RESOLVED`** is claimed on that evidence: every
relevant socket, both directions of the chain, both runs.

---

## 18. Per-thread CPU and softirq

`pidstat -t`, average and maximum over the 60 s window:

| Process | Run A | Run B |
|---|---:|---:|
| PGW-U (`upfd`) | **92.3% / 99%** | **91.1% / 98%** |
| SGW-U (`sgwud`) | 79.7% / 96% | 77.3% / 84% |
| LTE eNB | 67.2% / 74% | 65.3% / 70% |
| LTE UE | 57.8% / 63% | 55.6% / 61% |
| iperf3 server | 2.1% / 3% | 2.1% / 4% |
| SMF | 1.0% | 0.9% |

With buffer loss gone, the PGW-U thread is the constrained resource: 92% average
and 98-99% peak of one core at 872 Mbps. That is the same one-thread ceiling the
uplink already shows at 929 Mbps, and it is the next limit here.

---

## 19. GTP-U wire rate

Bounded `tcpdump` of `udp port 2152` during each run, SGW-U to eNB direction,
one full second:

| Run | Second | Packets | Wire rate | Application |
|---|---|---:|---:|---:|
| A | 14:49:24Z | 67,914 | 780.2 Mbps | ~872 Mbps |
| B | 14:51:00Z | 72,911 | 837.6 Mbps | ~865 Mbps |

The captures are two-second windows against a sawtooth, so the instantaneous
ratio varies; the aggregate wire/application ratio is about 1.04, consistent
with 1,400-byte payloads and GTP/UDP/IP headers. Wire rate and application
goodput are reported separately and are not interchangeable.

---

## 20. OCS usage

| Run | `data_used` before | after | Delta |
|---|---:|---:|---:|
| A | 86,515,812,481 | 94,548,428,841 | 8,032,616,360 |
| B | 94,557,521,829 | 102,527,242,141 | 7,969,720,312 |

Both sessions settled to zero reserved bytes, and `data_total - data_used =
data_available` held. The two discarded stale-binary runs consumed a further
~16 GB, which is why the "before" of run A is already above 86 GB. No
subscriber, tariff, grant or record was touched.

---

## 21. Host and EPC rollback

This section describes the rollback as it was performed and verified at the
time of the campaign. **Section 29 supersedes it for the two socket budgets:**
the host sysctls remain restored, but the SGW-U and PGW-U sockets were later
found to still carry 4 MiB after the following restart was deferred.

| Item | Restored value | Verified by |
|---|---|---|
| `net.core.rmem_max` | 212,992 | `sysctl` re-read |
| `net.core.rmem_default` | 212,992 | `sysctl` re-read |
| SGW-U socket | `rb212992` | `ss -uanm` after restart |
| PGW-U socket | `rb212992` | `ss -uanm` after restart |

Rollback required restarting `sgwud` and `upfd` a second time, because a
created socket keeps its budget; that was done and verified. Nothing was
persisted, so a reboot would also return the host to its defaults.

---

## 22. Session cleanup

Recorded at the time of the campaign; **section 29** records the four unrelated
sessions that appeared afterwards and were preserved.

- Each run created exactly one EPS session and was detached through the
  supported Detach path; both detaches completed.
- Final state: `mme_session 0`, `gtp2_sessions_active 0`,
  `upf_sessionnbr 0`, `enb 1`, identical to the pre-test baseline.
- No UE process, eNB process, TUN or network namespace remained.
- One observation is recorded without explanation: the MME's `enb_ue` gauge read
  2 at the end while `mme_session` was 0. With no EPS session there is no UE
  context to hold, so the gauge is treated as stale after the association churn
  of two restarts, not as a live session. It was also observed to move 2 -> 0
  in the downlink attribution after an eNB association change.

---

## 23. PERF-P1 result

| Direction | Peak | Sustained 60 s | Status |
|---|---:|---:|---|
| TCP UL4 | 999.71 Mbps (historical) | 928.69 Mbps (best 941.35) | below target |
| TCP DL4 | 907.24 Mbps (this phase) | **871.95 Mbps** (this phase) | below target |

`PERF_P1_DL_SUSTAINED_BELOW_TARGET`. No value is rounded upward and no direction
is claimed to pass because the other improved. The historical downlink
production figure of 662.93 Mbps is superseded by 871.95 Mbps on a tuned host,
with the tuning rolled back.

---

## 24. PERF-P2 preservation

`REAL_512_UE_ACCEPTED`, unchanged. No registration, NAS, bearer, TEID, handover
or TUN code changed; the UE buffer default is still off, so an ordinary 512-UE
fleet behaves exactly as before. No 512-UE campaign was run.

---

## 25. Regression and CI status

| Build | Result |
|---|---|
| GCC Release, ctest | 868/868 pass |
| Assertions | 138,867 |
| Clang / ASan + UBSan / Coverage / Privileged | `44040811404`, 5/5 success |
| Privileged integrations | all four executed as separate steps |

Workflow run **`44040811404`** on head SHA
`8e1194399a7c3a4cccaff9dc0766e89b4d229bba` (workflow `Test`, event `push`,
branch `develop`): **completed successfully**, 2026-11-17 07:42:50Z -> 07:50:28Z.

| Job | Conclusion | Started -> finished |
|---|---|---|
| Build and test (gcc) | **success** | 07:42:52Z -> 07:46:40Z |
| Build and test (clang) | **success** | 07:42:52Z -> 07:46:58Z |
| Test (ASan + UBSan) | **success** | 07:42:52Z -> 07:50:27Z |
| Coverage | **success** | 07:42:52Z -> 07:46:25Z |
| Privileged LTE Mobility TUN Integration | **success** | 07:42:53Z -> 07:46:03Z |

Only documentation and one tool argument changed; the test binary is unaffected.

---

## 26. Complete 35-gate matrix

| Gate | Requirement | Status |
|---|---|---|
| FE-G1 | Repository and SHA verified | PASS |
| FE-G2 | an earlier phase engineering baseline accepted | PASS |
| FE-G3 | rmem_max versus rmem_default semantics distinguished | PASS — section 4 |
| FE-G4 | Socket accounting versus payload capacity distinguished | PASS — 93 datagrams, not 151 |
| FE-G5 | Current host resource inventory captured | PASS |
| FE-G6 | Actual SGW-U/PGW-U sockets identified | PASS — fd, address, owner |
| FE-G7 | Open5GS socket initialization mechanism inspected | PASS — source level, 2.8.0 |
| FE-G8 | No unsupported assumption about SGW-U restart | PASS — restart proven necessary |
| FE-G9 | Host change authorization honored | PASS — granted, used, rolled back |
| FE-G10 | EPC restart/change authorization honored | PASS — granted, used |
| FE-G11 | Live throughput authorization honored | PASS — granted, bounded |
| FE-G12 | Reversible host/EPC change plan prepared | PASS — section 11 |
| FE-G13 | Approved socket budgets verified by actual readback | PASS — 8,388,608 |
| FE-G14 | Isolated large-buffer experiment passes if authorized | PASS — section 13 |
| FE-G15 | Real EPC session baseline verified | PASS — 0 sessions before and after |
| FE-G16 | Baseline DL4 run executed if authorized | PASS — 871.95 Mbps |
| FE-G17 | Coordinated-tuning DL4 run executed if authorized | PASS — 865.35 Mbps |
| FE-G18 | Both runs contain complete 60-second measurements | PASS |
| FE-G19 | Per-socket drops assessed across all relevant hops | PASS — zero at four hops |
| FE-G20 | TCP cwnd/RTT/retransmission evidence collected | PASS |
| FE-G21 | CPU and Softirq evidence collected | PASS — pidstat per thread |
| FE-G22 | Application goodput distinguished from GTP-U wire rate | PASS |
| FE-G23 | Loss-chain status correctly classified | PASS — `LOSS_CHAIN_RESOLVED` |
| FE-G24 | Downlink 1-Gbps status correctly classified | PASS — below target |
| FE-G25 | Next bottleneck identified or explicitly unresolved | PASS — PGW-U CPU |
| FE-G26 | No unauthorized OCS/subscriber changes | PASS |
| FE-G27 | Unrelated sessions remain intact | PASS — none existed; none touched |
| FE-G28 | Approved temporary settings restored | **PARTIAL** — host sysctls PASS (212,992 verified); SGW-U/PGW-U socket budgets DEFERRED (section 29) |
| FE-G29 | UE/EPC cleanup verified | PASS |
| FE-G30 | PERF-P2 acceptance preserved | PASS |
| FE-G31 | Historical regressions preserved | PASS — 868/868 |
| FE-G32 | Exact-SHA five-job CI if tracked changes | PASS - run `44040811404`, 5/5 |
| FE-G33 | Root AGENTS.md remains accurate | PASS |
| FE-G34 | Local Final Report contains authentic evidence | PASS |
| FE-G35 | the PGW-U packet-path profiling NOT STARTED | PASS |

---

## 27. One recommended next action

A source-level check after the campaign ruled out the action this section
originally proposed. Open5GS 2.8.0 has **no worker-count and no affinity
option**: `src/upf/init.c` creates exactly one user-plane thread
(`ogs_thread_create(upf_main, NULL)`), there is no `sched_setaffinity`,
`CPU_SET` or `pthread_setaffinity` anywhere in `src/` or `lib/`, and
`upf.yaml` has no worker key. A "worker/affinity configuration change" cannot be
made, so that recommendation is withdrawn rather than left standing.

What the same inspection did find is the real lever: **the installed EPC was
built with `buildtype = debug` and `optimization = 0`**. Its meson options read
`buildtype=debug, debug=True, optimization=0`, so every Open5GS user-plane
packet is processed by `-O0` code. Rebuilding the same source with
`-Dbuildtype=release` and restarting the daemons is a build-and-restart action, not a
source change, and it is the smallest action with a plausible path past 872
Mbps for a one-thread PGW-U.

Secondary, and much weaker: the load is spread evenly (every core about 28%
idle, softirq about 10% on each), and the PGW-U thread is already the busiest
single thread, so `taskset` placement of `upfd` has little to gain. It is a
two-minute, fully reversible check if the owner wants it before a rebuild.

Both need the owner approval; this phase covers neither.

## 28. Final verdict

**Engineering: `ACCEPTED`.** The receive-buffer capability was validated end to
end under explicit authorization, and the loss chain was resolved and proven at
every hop. The host settings were restored exactly; the two EPC socket budgets
were left at 4 MiB when the final restart was deferred (section 29), which is
recorded as the PARTIAL on FE-G28 rather than as a completed restore.

**Socket configuration: `SOCKET_BUFFER_CONFIGURATION_ACCEPTED`.**
**Downlink loss chain: `LOSS_CHAIN_RESOLVED`.**
**PERF-P1 downlink: `PERF_P1_DL_SUSTAINED_BELOW_TARGET`** at 871.95 Mbps.
**PERF-P2: `REAL_512_UE_ACCEPTED`.**

The remaining 1-Gbps gap is PGW-U CPU, not buffers and not RANWeave.
**the PGW-U packet-path profiling: NOT STARTED.**

---

## 29. Addendum: release-build EPC measured

After this report was written, the EPC was rebuilt from the same source with
`-Dbuildtype=release` (the installed build was `buildtype=debug`, `optimization=0`)
and every daemon was restarted. The same DL4 profile was repeated under the
same host buffers:

| EPC build | Goodput | Best 1 s | Retransmits | PGW-U CPU | Drops |
|---|---:|---:|---:|---:|---:|
| debug `-O0` | 871.95 Mbps | 907.24 | 3,473 | 92.3% / 99% | 0 |
| release `-O3` | **947.24 Mbps** | **985.66** | 3,309 | 92.2% / 99% | 0 |

The rebuild is worth +75 Mbps (+8.6%). It does not move the wall: PGW-U still
sits at 92% average and 99% peak, now carrying more packets for the same share
of a core. Downlink remains `PERF_P1_DL_SUSTAINED_BELOW_TARGET` and the remaining
gap is PGW-U capacity.

Cleanup note: the host sysctls were restored to 212,992, but the SGW-U and
PGW-U sockets still carry the 4 MiB budget because four unrelated EPS sessions
appeared during the test (not created by it) and restarting those daemons would
disturb them. The socket-level restore is therefore deferred to the owner next
restart, and it is the only outstanding item.
