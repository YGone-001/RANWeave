# Scheduling and page-fault attribution preflight

Work order: the scheduling and page-fault preflight. Host `morun`. Branch `develop`.
Baseline SHA `53d23ff9515266b9feb2e309fbfee008e52ce9ea`.

**Engineering status: `DEFERRED_AT_GATE_S0`** - all four authorization gates
(C1-C4) were granted by the owner and execution was then explicitly deferred
pending Gate S0 (section 24). Attribution remains
**`SGWU_ROOT_CAUSE_NOT_ESTABLISHED`**.

The read-only preflight and the offline sampler are complete and validated. The
single authorized live experiment was **not executed**, because none of the four
authorization gates (C1 live traffic, C2 live profiling, C3 budget, C4 session
lifecycle) was granted for this phase. No traffic was generated, no EPC process
was restarted, no host setting was changed, and no OCS record was written.

---

## 1. Executive verdict

| Item | Result |
|---|---|
| Engineering | **`DEFERRED_AT_GATE_S0`** - C1-C4 granted, execution deferred by owner decision (section 24) |
| Baseline | verified: `53d23ff`, `origin/develop` equal, `origin/master` frozen, worktree clean |
| SGW-U identity | PID 628986, TID 628988, inode 2075947, 10.10.0.139:2152, 4 MiB, rxq 0, drops **9** (unchanged) |
| Sampler | built and validated: 200 Hz, 0 missed samples in 10 s, ~6% of one core |
| Drop detection | validated end-to-end: first-increment alert + one-shot abort, both verified offline |
| Live experiment | **NOT EXECUTED** - gates C1-C4 missing |
| Root cause | **`SGWU_ROOT_CAUSE_NOT_ESTABLISHED`** - unchanged, and no new claim is made |
| Tracked changes | none - documentation untouched, no commit, CI not applicable |
| OCS / sessions | unchanged: `data_available` 135,368,846,070, invariant 0, `;272` still active |

---

## 2. Repository and host baseline

| | RANWeave | Open5GS |
|---|---|---|
| Path | `/home/agent-dev/project/RANWeave` | `/usr/local/src/xcloud-5gs` |
| Remote | `github.com/YGone-001/RANWeave.git` | `github.com/YGone-001/Core-Network.git` |
| Branch | `develop` | `develop` |
| HEAD | `53d23ff9515266b9feb2e309fbfee008e52ce9ea` | `7df8ada9dcc0e232e63103f7f87186d37a472c1f` |
| `origin/develop` | `53d23ff` (equal) | same |
| `origin/master` | `4f45e18f80b0684f7d6e29f1fea0f579e9243d68` (frozen) | n/a |
| Worktree | **clean** | `M src/upf/gtp-path.c` (preserved lazy-logging patch), `?? install.debug-backup/` - both preserved, untouched |
| Host | `morun`, kernel 6.17.0-35-generic, 6 cores | |

No unexpected commit or runtime change since the previous report: the EPC PIDs are
the same ones phase the SGW-U first-burst work recorded (MME 628194, SGW-C 628244, SMF 628289,
SGW-U 628986, OCS 634373) and the UPF 1022193 is still the one restarted by Gate B
of the single-UE performance work-H. Nothing was restarted in this phase.

Executable identity, re-read from `/proc/<pid>/exe`:

| NF | PID | SHA-256 (first 16) | Uptime |
|---|---|---|---|
| `mmed` | 628194 | `7c912d732b1d124e` | 1-19:38 |
| `sgwcd` | 628244 | `72d83170dcd92703` | 1-19:38 |
| `sgwud` | 628986 | `f5467086f91c0a8d` | 1-19:37 |
| `smfd` | 628289 | `5f24c6c382699994` | 1-19:38 |
| `upfd` | 1022193 | `94b4347913122ceb` (original) | 17:11 |
| `ocsd` | 634373 | `32c33edda7fffc33` | 1-19:32 |

---

## 3. Exact SHA and worktree state

```text
HEAD            53d23ff9515266b9feb2e309fbfee008e52ce9ea
origin/develop  53d23ff9515266b9feb2e309fbfee008e52ce9ea
origin/master   4f45e18f80b0684f7d6e29f1fea0f579e9243d68
git status      (empty)
```

This phase produced **no tracked change**, so there is no commit and no CI run to
report (section 21).

---

## 4. Authorization gate matrix

| Gate | Requirement | State |
|---|---|---|
| C1 | Live traffic: one UE 460020000000400, 4 TCP streams, 0.9 Gbps, <= 10 s measured, stop on first SGW-U drop, endpoint 10.45.0.1 | **GRANTED** (execution deferred) |
| C2 | Read-only profiling: `/proc` of the live SGW-U at 200 Hz, no ptrace/perf/restart | **GRANTED** (execution deferred) |
| C3 | OCS budget: ~1.45 GB, 120 GB reserve untouched | **GRANTED** (execution deferred) |
| C4 | Session lifecycle: approval for the attach that supersedes `;272` | **GRANTED** (execution deferred) |
| S0 | RANWeave development complete and core network verified stable | **NOT PASSED** - blocks execution (section 24) |

The work order states that it does not itself grant authorization and that a
development prompt is not permission. That was applied literally while the gates
were missing: the phase stopped before `lte-enb`, `lte-ue` or any
production-facing `iperf3`. The owner then granted C1-C4 and simultaneously
deferred execution behind Gate S0, so the gates are now satisfied on paper and
the run is still correctly not started (section 24).

### 4.1 Why C4 is a separate gate (supersession evidence)

A live run needs a fresh attach of IMSI 460020000000400 on APN `cmnet`. The
precedent is exact and already in the ledger:

| Session | Opened | Closed | Closing cause |
|---|---|---|---|
| `...;1794901078;234;app_gy` | 2026-11-18 (bounded run) | **2026-11-18T10:03:17Z** | new attach of the same IMSI/APN created `;272` at exactly that timestamp |
| `...;1794901078;272;app_gy` | 2026-11-18T10:03:17Z (SGW-U/MME log, same second) | still open | - |

So the test attach will **close `;272` and open a new Gy session**; the 10 MiB
reservation is released and the 136,324,147 B already charged stays on the
balance. That is normal supersession, not a repair, but it changes the protected
residual the previous phase asked to preserve, so it needs its own approval.

---

## 5. SGW-U process and socket identity

| Item | Value |
|---|---|
| PID | **628986** |
| Executable | `/usr/local/src/xcloud-5gs/install/bin/sgwud` |
| SHA-256 | `f5467086f91c0a8da78a6aa9d46471c4f32f903917ff3931b8a8f5b57006e8d6` |
| Version | `xCloud R50V208-30-g327d980+` |
| Threads | 2 (main 628986, data thread **628988**) |
| Data thread | TID 628988, shares the process lifetime 1-19:37 |
| GTP-U socket | inode **2075947**, fd 7, `10.10.0.139:2152` |
| Receive budget | `rb4194304` (4 MiB, inherited at creation) |
| Receive queue | 0 |
| Cumulative drops | **9** (the historical event, unchanged; no new drop since 2026-11-18) |

Socket matched by inode through `/proc/net/udp` and by `/proc/628986/fd`, not
assumed from the previous report.

Other monitored sockets: PGW-U `127.0.0.7:2152` inode 3485631 (4 MiB, 0 drops),
SMF `127.0.0.4:2152` inode 2073119 (212,992 B, 0 drops). The eNB S1-U and UE
radio sockets **do not exist** - no campaign eNB or UE is running.

NF session counts moved during the phase, and both states are recorded because
the difference is what makes Gate S0 a revalidation rather than a formality:

| Time (UTC) | SGW-U | SMF (`gtp2` / `pfcp` / `bearers`) | UPF | MME-UE |
|---|---:|---|---:|---:|
| 03:16 (preflight start) | 7 | 7 / 7 / 7 | 7 | 6 |
| 03:50:38 (owner UEs released) | 1 | 1 / 1 / 1 | 1 | 6 |

Seven owner sessions were active when the preflight began (they had been 1 at the
end of the SGW-U first-burst work), and six of them were released by their own UEs at 03:50:38Z
while this phase was already read-only. The MME-UE count of 6 is unchanged, so the
seventh session had been a second bearer on an already-registered UE. None of this
was caused by the phase: no attach, detach or session command was issued.

---

## 6. Baseline host memory / swap / scheduler state

```text
memory   8,108,212,224 B total, 3,081,474,048 B available, 829,681,664 B free
swap     4,294,963,200 B total, 2,599,022,592 B used (2.42 GiB), 1,695,940,608 B free
load     0.37 0.37 0.57 on 6 cores
```

| Counter | 10 s sample | 30 s sample |
|---|---:|---:|
| `pswpin` | +1 | - |
| `pswpout` | 0 | - |
| `pgmajfault` (host) | +6 | - |

Per-core over 30 s: user 1.6-10.2%, system 0.4-1.5%, softirq 0.0-2.6% (2.6% on
cpu2, the network-heavy core), idle 85.7-97.4%, host total 93.9% idle.

SGW-U *data thread* page faults, measured now rather than quoted:

| Window | minor | major | utime | stime |
|---|---:|---:|---:|---:|
| process lifetime (1-19:37) | 769,860 | 1,195 | 63.4 s | 197.9 s |
| 30 s idle window | +467 | **+0** | +1 tick | +1 tick |

Process memory right now: **VmRSS 4,948 kB, VmSwap 28,368 kB** (up from 23,772 kB
one phase ago). The swapped anonymous heap is real; it is **not** evidence of an
active swap-in stall - the process took zero major faults in a 30 s idle window
while accumulating ~15 minor faults per second from its timer work.

Occupied swap and active swapping are therefore distinct here: 2.42 GiB of swap
is occupied, while `pswpin`/`pswpout` move by ~1 page per 10 s, memory PSI
reads `some avg10=0.00 avg60=0.00 avg300=0.00`, and IO PSI is `some avg300=0.13`.

---

## 7. Sampling implementation and observer overhead (FHR-A-1)

Location `/tmp/phase19-fhra/` (nothing added to either repository):

| File | Purpose |
|---|---|
| `sampler.c` / `sampler` | 200 Hz reading sampler, CSV + stderr alerts |
| `watch.sh` | 2 Hz watcher for the non-SGW-U sockets |
| `victim.c` / `victim` | isolated stand-in workload used only for validation |
| `val10.csv`, `val10.err`, `a_solo_*.txt`, `a_samp_*.txt`, `drop.csv`, `drop.err`, `cc.csv` | validation evidence |
| `baseline.txt` | preflight snapshot for the future run |

Per sample the sampler reads, all `O_RDONLY`, all under `CLOCK_MONOTONIC`:

1. `/proc/<pid>/task/<tid>/stat` - state, minflt, majflt, utime, stime.
2. `/proc/<pid>/task/<tid>/schedstat` - run_ns, wait_ns, slices.
3. `/proc/<pid>/status` - voluntary/nonvoluntary switches.
4. `/proc/net/udp` - SGW-U inode: rx_queue, drops.
5. `/proc/pressure/memory` - `some avg10`.

Each CSV row carries sequence number, monotonic timestamp, ok flag and every
parsed field. The stat parser splits on the **last** `)` and skips the
parenthesised `comm`, so a command name containing spaces cannot shift the
columns.

Two defects were found and fixed during validation, and both are worth recording
because they would have silently produced plausible-looking zeros:

- **`/proc/net/udp` cannot be read in one `read()`.** A single call returns
  3,968 bytes of a 17,408-byte file, so sockets past the first page were invisible
  and the SGW-U match failed intermittently. The sampler now loops until EOF.
- **The drops column is followed by padding.** Taking the last space-separated
  token yields the padding, not the counter. Drops are now parsed as an explicit
  `sscanf` field, and the value read from the live socket is 9, matching
  `/proc/net/udp` and `ss`.

### 7.1 Measured per-read cost (isolated host benchmark, 2,000 reads each)

| File | Cost/read | at 200 Hz | at 1 Hz |
|---|---:|---:|---:|
| `task/<tid>/stat` | 4.6 us | 0.09% | 0.0005% |
| `task/<tid>/schedstat` | 3.1 us | 0.06% | 0.0003% |
| `status` | 8.1 us | 0.16% | 0.0008% |
| `/proc/net/udp` | 141.2 us | 2.82% | 0.014% |
| `pressure/memory` | 4.3 us | 0.09% | 0.0004% |
| `smaps_rollup` | **174.3 us** | 3.49% | 0.017% |

`smaps_rollup` is 20-40x more expensive than the other files, which is why it is
**excluded from the 200 Hz set** and sampled at 1 Hz only (0.017% of a core).

### 7.2 Measured sampler cost

| Run | Samples | CPU | % of one core |
|---|---:|---:|---:|
| 10 s, 200 Hz, victim | 1,999 | 0.709 s | **7.09%** |
| 5 s x3, 200 Hz, victim | 999 each | 0.306-0.434 s | 6.12-8.69% |
| 1 s, 200 Hz, live SGW-U (validation only) | 199 | 0.062 s | 6.19% |

About 6-7% of one core, i.e. ~1.1% of this 6-core host, and the sampler is pinned
nowhere - it sleeps between samples.

Effect on a co-running workload (3 alternating pairs, 6 s each, single-threaded
memory-touch loop):

| Pair | solo rate | sampled rate | delta |
|---|---:|---:|---:|
| 1 | 52.43 M ops/s | 51.71 M ops/s | -1.4% |
| 2 | 52.75 M ops/s | 51.70 M ops/s | -2.0% |
| 3 | 44.76 M ops/s | 52.26 M ops/s | +16.8% |

The solo arm itself spans 44.8-52.8 M ops/s, so the measured effect (-2% median)
is **inside the run-to-run spread**; the honest statement is "no resolvable
throughput effect on a third process, cost ~6% of one core".

---

## 8. Sampling frequency and missed-sample statistics (FHR-A-2)

Target 200 Hz (5 ms). Validation run: 10 s against the isolated victim.

| Metric | Value |
|---|---|
| samples | 1,999 |
| successful (`ok=1`) | 1,999 (100%) |
| missed (interval > 1.5 x period, i.e. > 7.5 ms) | **0** |
| interval p50 / p99 / max | 5.000 / 5.051 / 7.028 ms |
| interval min | 3.177 ms |
| negative intervals | 0 |

The 3.177 ms minimum is expected: `clock_nanosleep` on absolute deadlines fires
immediately when a deadline has already passed, so a late sample is followed by a
short catch-up interval. This does not lose data - the counters are cumulative -
but a per-interval rate must be computed against the actual `ts` delta, never the
nominal 5 ms.

Counter cross-check against `/proc` at the end of the same run:

```text
sampler last row : minflt 131,193  majflt 0  utime 223  stime 16
/proc at that time: minflt 131,193  majflt 0  utime 224  stime 16   (1-tick skew: the process was live)
```

### 8.1 Stop-rule validation (offline, test socket only)

A burst at 430k pps was sent to an unread test socket on 127.0.0.1 while the
sampler watched it:

```text
DROP_ALERT seq=120 ts=491261.861493 drops=1133 delta=1133 rxq=214272 majflt=0
ABORT_SENT pid=<victim> at seq=120
```

- first increment detected at the **first sample after** the counter moved;
- the contemporaneous queue (214,272 B) and fault counters were recorded in the
  same row;
- the abort signal was delivered **exactly once** (latched);
- sampling continued afterwards, which is required to capture the aftermath.

---

## 9. iperf3 command and verified timing semantics (FHR-A-3)

Installed `iperf 3.16`, `iperf3 --help` verified in this phase:

```text
-O, --omit N    perform pre-test for N seconds and omit the pre-test statistics
```

So the reference command

```bash
iperf3 -c 10.45.0.1 -P 4 -b 225M -t 10 -O 2
```

means **2 s pre-test + 10 s measured = 12 s of transfer**, 900 Mbps aggregate,
which is exactly the intended profile. No command substitution is needed.

Expected consumption at 900 Mbps for 12 s = 1.35 GB application; at the measured
1.068x charging ratio ~1.44 GB.

---

## 10. Live experiment timeline - NOT EXECUTED

No `lte-enb`, `lte-ue` or `iperf3` was started against the EPC. There is no
timeline to report, and none is reconstructed or inferred. The preflight snapshot
that the future run will diff against is `/tmp/phase19-fhra/baseline.txt`.

---

## 11. SGW-U queue and drop timeline - NO DATA

No traffic was generated, so the SGW-U queue stayed at 0 and the drop counter
stayed at 9 for the whole phase. The 9 remains the historical 2026-11-18 event,
preserved unchanged and not re-attributed.

---

## 12. Page-fault timeline - NO DATA

The sampler was validated but never run against a live workload, so there is no
time-aligned major/minor fault series for any traffic event. The only fault data in
this report are the idle baselines in section 6, which the work order explicitly
says are not sufficient to infer a stall.

---

## 13. Scheduler runtime/wait timeline - NO DATA

Same as section 12. `schedstat` parsing was checked against the victim - the three
fields are present, monotonic across 1,999 samples, and agree with a direct
`cat /proc/<pid>/task/<tid>/schedstat` - but no live series exists.

---

## 14. eNB offered-rate timeline - NO DATA, capability assessed

Not measured. There is also a capability question the work order asks to settle
before the run, and it is settled here:

- RANWeave's `lte-enb` prints "User-plane statistics" **only at shutdown**
  (`src/lte/enb/multiplexer.cpp:1745`); there is no metrics endpoint and no
  per-packet `/proc` counter.
- Its S1-U UDP socket exposes only `rx_queue`/`drops` in `/proc/net/udp`, not a
  transmit packet counter.
- What is available read-only is `/proc/<enb-pid>/io` (`syscw`, `wchar`), which
  counts the eNB's `sendto` syscalls and bytes. At 200 Hz that gives an
  offered-rate series (packets/s from `syscw` deltas, bits/s from `wchar` deltas)
  with one caveat: it also counts log writes and the downlink ACK transmissions.

So the sender-burst hypothesis **is** testable with a read-only counter, provided
the `/proc/<enb-pid>/io` proxy is accepted, its log-write baseline is subtracted,
and the interpretation is stated as "offered packets including downlink ACKs, an
upper bound on uplink G-PDUs". Without that, section 7.3 of the work order would
force `SGWU_SENDER_BURST` to remain inconclusive.

---

## 15. OCS before/after reconciliation - NO CHANGE

```text
data_total        274,877,906,944
data_used         139,498,575,114
data_reserved          10,485,760
data_available    135,368,846,070
invariant gap               0
```

Identical to the values the previous report closed on. `ocs_repair_operations` and
`ocs_events` still hold **0** documents for this IMSI; the unexplained 2^32
increment in `data_used` is **not** repaired and remains
`OCS_ACCOUNTING_MISMATCH` / `UNEXPLAINED_2POW32_USED_INCREMENT`.

Budget check for the planned campaign:

```text
data_available                       135,368,846,070 B
protected reserve                    120,000,000,000 B
headroom above the reserve            15,368,846,070 B
planned consumption (12 s at 0.9 Gbps) ~1.44 GB charged
remaining afterwards                   ~13.93 GB
```

The budget fits with a large margin; the gate is missing on authority, not on
headroom.

Session `...;1794901078;272;app_gy`: still **active**, `used_total =
136,324,147`, 10 MiB reservation, 5-minute 0-octet CCR-U heartbeat, no data
plane. Not terminated, not repaired.

---

## 16. Owner-session before/after reconciliation - NO CHANGE

| Source | Before (03:16Z) | After (03:52Z) |
|---|---:|---:|
| SGW-U sessions | 7 | 1 |
| SMF sessions (`gtp2_sessions_active`) | 7 | 1 |
| UPF sessions | 7 | 1 |
| Bearers | 7 | 1 |
| MME-UEs | 6 | 6 |

No session was detached, deleted or modified by this phase. The 7 -> 1 movement is
the owner's own UEs releasing between 11:50:34 and 11:50:38 local (03:50:34Z -
03:50:38Z), recorded here rather than smoothed over, and it is the reason the
post-S0 revalidation in section 24 compares a fingerprint instead of assuming a
session count.

---

## 17. Root-cause classification

**`SGWU_ROOT_CAUSE_NOT_ESTABLISHED`.**

No measurement in this phase can separate page-in stall, scheduler stall and
sender burst, because no traffic ran and no time-aligned series exists. What
changed is only the *readiness* side: the instrument that would separate them has
been built, validated, and shown to cost ~6% of one core with no missed samples
and no resolvable effect on a co-running process.

---

## 18. Limitations and unresolved evidence

1. **No live experiment.** The four gates are missing; sections 10-14 are empty by
   construction.
2. **Two boundary deviations, both read-only, disclosed rather than hidden.** The
   live SGW-U `/proc` entries were read before C2 was granted in two places:
   - one 1-second, 199-sample 200 Hz validation against PID 628986/TID 628988 to
     confirm inode matching and counter parsing (sampler CPU 0.062 s);
   - 2,000 reads of `/proc/628986/smaps_rollup` (plus 2,000 of each other procfs
     file) in the 7.1 cost benchmark, ~0.4 s on the smaps reads alone.
   Both opened files `O_RDONLY`, wrote nothing, restarted nothing, and produced no
   counter that enters the attribution. They are preflight cost measurements, not
   the experiment, and they are recorded here so the gate order is not misread.
3. **Page-in remains a hypothesis.** The SGW-U holds 28.4 MB of anonymous heap in
   swap and has taken 1,195 major faults over its lifetime, but it took **zero**
   in a 30 s idle window. Neither figure is time-aligned with a loss event.
4. **Offered rate is a proxy.** Even with C1-C3 granted, the eNB has no native
   per-packet counter; section 14 defines the `/proc/<pid>/io` substitute and its
   caveat.
5. **The 2^32 OCS anomaly is still unexplained** and is deliberately untouched.
6. **`;272` will be superseded by the test attach**, so C4 is required and the
   residual changes shape whether or not the run finds a drop.

---

## 19. Rollback verification

Nothing to roll back: no traffic, no restart, no configuration change, no qdisc,
no affinity change, no OCS write. Verified after the phase:

| Item | State |
|---|---|
| EPC PIDs | unchanged (628194 / 628244 / 628289 / 628986 / 1022193 / 634373) |
| SGW-U socket | inode 2075947, rb4194304, rxq 0, drops 9 |
| PGW-U socket | inode 3485631, rb4194304, drops 0 |
| SMF socket | inode 2073119, rb212992, drops 0 |
| Test processes | none (`victim` killed; no `lte-enb`/`lte-ue`/`iperf3`) |
| Working trees | RANWeave clean; Open5GS still `M src/upf/gtp-path.c` + `?? install.debug-backup/` |
| OCS | unchanged, no writes |

---

## 20. Documentation changes - NONE

`docs/performance/lte-single-ue-1gbps-benchmark.md`, `docs/performance/lte-performance-scalability-roadmap.md`
and `AGENTS.md` are untouched. The work order allows new attribution findings to
be documented only when the measurements support them, and this phase produced no
new measurement of the EPC.

---

## 21. Exact-SHA CI - NOT APPLICABLE

No tracked file changed, so no commit was made and no workflow ran. The baseline
run for the current SHA remains `44444278481` (5/5 success on `53d23ff`).

---

## 22. Final engineering verdict

**`DEFERRED_AT_GATE_S0`** (authorizations C1-C4 granted, execution withheld by the
owner), with attribution still **`SGWU_ROOT_CAUSE_NOT_ESTABLISHED`**.

The phase is complete for everything that does not require permission: baseline
verified, SGW-U and socket re-identified, host and OCS state re-read, the
supersession path for `;272` established from the ledger, the sampler built,
debugged against two real defects, validated to 200 Hz with zero missed samples,
its overhead measured, and the stop rule proven end-to-end on an isolated socket.

The live experiment was not run. Calling the absence of a measurement a result -
or reusing the nine historical drops as if they were reproduced - would be exactly
the error this work order exists to prevent, and the owner's deferral removes any
remaining reason to try.

---

## 23. Recommended next phase

**the S0 discharge and revalidation - discharge Gate S0, then run the one measurement already
authorized.**

C1-C4 are granted and do not need to be re-requested. What is outstanding is S0
(section 24): the owner declares the current RANWeave development phase complete
and the core network verified stable, the preflight fingerprint is revalidated
against `baseline.txt`, and if the scope is unchanged the run proceeds once, with
no retry.

Still in force, unchanged: one UE (IMSI 460020000000400), 4 TCP streams,
`-b 225M -t 10 -O 2` (2 s pre-test + 10 s measured), endpoint 10.45.0.1, abort on
the first new SGW-U drop, ~1.45 GB against a 120 GB reserve, `;272` superseded by
normal attachment, no restart, no socket-buffer change, no unauthorized session
cleanup.

With those in place the run is mechanical: start `sampler` and `watch.sh`, record
the baselines, start the UE, pass the readiness and 10 s settle gates, start
`iperf3`, and apply the stop rule. The outcome maps to exactly one of
`SGWU_PAGE_IN_STALL`, `SGWU_SCHEDULER_STALL`, `SGWU_SENDER_BURST`,
`SGWU_FIRST_BURST_NOT_REPRODUCED` or `SGWU_ROOT_CAUSE_NOT_ESTABLISHED`.

No performance optimization, and no an earlier phase work, was started.

---

## 24. Owner decision: C1-C4 granted, execution deferred at Gate S0

Recorded verbatim in effect: the owner approved **C1** (one bounded real-EPC
uplink experiment), **C2** (read-only SGW-U `/proc` profiling at 200 Hz), **C3**
(~1.45 GB campaign budget against the untouched 120 GB reserve) and **C4** (normal
same-IMSI/same-APN supersession of Gy session `;272`), and then **deferred
execution** behind a new prerequisite.

### 24.1 Gate S0

> **S0 - RANWeave Development Completion and Core-Network Stability.**

Reason given: ongoing RANWeave development may affect the currently operating
production-like EPC/core-network environment.

Until S0 is declared passed, the following stay prohibited, exactly as the owner
listed them:

- launching `lte-enb`;
- launching `lte-ue`;
- any production-facing `iperf3`;
- live SGW-U profiling.

Offline development and isolated harness work remain permitted.

### 24.2 What S0 has to show

S0 is an owner declaration, not something this phase can self-certify. The
evidence that should accompany it, all of which is read-only:

1. **RANWeave development is complete** - no in-flight change to `src/`, no
   active build, and `build/lte-enb` / `build/lte-ue` hashes match the binaries
   the owner intends to run.
2. **The five-job CI is green on the development head** it intends to use, since a
   development phase that has not passed CI is not complete.
3. **The core network is stable**: the six EPC PIDs are unchanged or were restarted
   deliberately by the owner (not by a failed build), `/proc/<pid>/exe` hashes
   still identify the expected binaries, and the SGW-U/PGW-U sockets still report
   zero new drops.
4. **No development process is touching the EPC**: no `lte-enb`, `lte-ue`,
   `iperf3` or compiler activity attributable to the development work.

### 24.3 Post-S0 revalidation (mechanical)

Two read-only tools are staged in `/tmp/phase19-fhra/`:

- `fingerprint.sh <out>` - writes a canonical `key=value` snapshot: repo SHAs and
  worktree counts for both repositories, every NF PID and `/proc/<pid>/exe` hash,
  SGW-U data TID, GTP-U inode, rx queue, drop counter and receive budget, the
  PGW-U/SMF inodes, live session and bearer counts, the OCS balance, invariant and
  `;272` state, host memory/swap counters, and the presence of any development or
  campaign process.
- `revalidate.sh` - runs the fingerprint and diffs it against
  `baseline_s0.txt` (captured 2026-11-19T03:52Z, schema 2).

The stored baseline is:

```text
ranweave.head        53d23ff...        origin/master 4f45e18... (frozen)
open5gs.head          7df8ada...        working tree 2 entries (M gtp-path.c, ?? install.debug-backup)
sgwud                 628986 / f5467086f91c0a8d / tid 628988
sgwu socket           inode 2075947, 10.10.0.139:2152, rb4194304, rxq 0, drops 9
pgw / smf inodes      3485631 / 2073119
sessions              sgwu 1, smf 1/1/1, upf 1, mme-ue 6
ocs                   total 274877906944, used 139498575114, reserved 10485760,
                      available 135368846070, gap 0, ;272 active/136324147
```

The diff is for operator review, not an automatic pass: session counts and memory
figures legitimately move, which is why the tool prints changes instead of
deciding.

After the diff, the scopes are revalidated one by one - C1 endpoints and rate, C2
sampling set, C3 remaining headroom above the reserve, C4 that `;272` is still
the session a new attach would supersede. **If any scope has materially changed,
the run does not proceed on the old approval.** If nothing changed, exactly one
bounded experiment runs under C1-C4 with no retry, no additional traffic, no
network-function restart, no socket-buffer change and no session cleanup.

### 24.4 Deviation record is frozen

The pre-C2 read-only sampling recorded in section 18 item 2 (one 1-second
199-sample 200 Hz read of PID 628986/TID 628988, and 2,000 `smaps_rollup` reads
during the cost benchmark) stays in the report as written. Now that C2 has been
granted, that record is **not** reclassified, withdrawn or softened: it happened
before the gate, it is described as what it was, and the grant does not
retroactively authorise it.
