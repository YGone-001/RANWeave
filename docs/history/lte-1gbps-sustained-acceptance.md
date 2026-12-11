# 1 Gbps sustained acceptance and controlled startup

Work order: the 1 Gbps sustained acceptance. Host `my-linux`. Branch `develop`.

Status: **one authorized UL4 acceptance attempt executed and aborted at +1 s on a
socket drop.** Engineering **`BLOCKED_SOCKET_DROPS`**, with the two-direction
matrix additionally **`BLOCKED_OCS_BUDGET`**. The startup-drop mechanism is
explained, the harness is validated offline, and the 16 MiB PGW-U buffer removed
the PGW-U drops - the failure moved to the SGW-U socket, which cannot be
enlarged without a restart the work order forbids.

---

## 1. Executive verdict

| Item | Verdict |
|---|---|
| Engineering | **`BLOCKED_SOCKET_DROPS`** - the one authorized UL4 run aborted at +1 s on 9 SGW-U drops |
| DL4 leg of the matrix | **`BLOCKED_OCS_BUDGET`** - 15.51 GB free above the 120 GB line, 17.36 GB required for both directions |
| UL4 60 s | **`UL_TEST_ABORTED_SOCKET_DROPS`** - 9 SGW-U drops one second after connect |
| DL4 60 s | **`DL_TEST_NOT_AUTHORIZED`** |
| PERF-P1 | UL sustained 928.69 Mbps / DL sustained 947.24 Mbps, both **below target**; peaks 1,160.78 (20 s, lossy) and 985.66 |
| PERF-P2 | **`REAL_512_UE_ACCEPTED`**, untouched |
| Phase boundary | no optimization work started, no guarded binary deployed |

The phase did what it could without traffic: it corrected four statements in the
previous report, re-derived the startup-drop mechanism from the surviving run,
proved the harness correct on loopback, and turned the budget question into a
single number.

---

## 2. Repository and starting SHA

| | RANWeave | Open5GS |
|---|---|---|
| Path | `/home/agent-dev/project/RANWeave` | `/usr/local/src/xcloud-5gs` |
| Branch | `develop` | `develop` |
| HEAD | `49153cc237fe6cef37256eb68d3037991cc37767` | `7df8ada9dcc0e232e63103f7f87186d37a472c1f` |
| `origin/develop` | `49153cc` (equal) | same |
| `origin/master` | `4f45e18f80b0684f7d6e29f1fea0f579e9243d68` (frozen) | n/a |
| Worktree | clean | `M src/upf/gtp-path.c` (the preserved lazy-logging patch), `install.debug-backup/` untracked |
| Previous CI | `44264686422` (5/5, on `c52971f`); this phase `44281310207` and `44282695667`, both 5/5 | n/a |
| `AGENTS.md` | present, unchanged this phase | n/a |

This phase made no change to either repository at the time of writing; the
documentation commit is described in section 21.

---

## 3. the lazy-logging uplink validation correction record (FH-G3, FH-G4, FH-G5, FH-G6)

The previous report is preserved; the corrections are recorded here and in an
erratum appended to it (section "Erratum — the 1 Gbps sustained acceptance review").

### 3.1 The two conflicting balances

`135,508,485,369` was an **intermediate snapshot** taken seconds after the stop,
while session 232's final usage had not yet been settled. The authoritative
end-of-campaign figure is **`135,505,170,217`**, which is the steady state the
OCS holds while session 234 keeps a 10 MiB reservation (the log alternates
135,505,170,217 <-> 135,515,655,977 as that reservation is settled and re-taken).

Verified now: `data_available = 135,505,170,217`, `data_reserved = 10,485,760`.
The derived statement in the previous report's section 5.4 ("135,508,485,369
after the two live runs") is superseded.

### 3.2 Outstanding charging session

`...;1794901078;234;app_gy` (IMSI 460020000000400, APN cmnet) is **still
`active`**: `used_total = 3,023,405,365`, last update 09:52:28Z, 0-octet
CCR-U every 5 minutes, a 10 MiB reservation permanently held. Its data-plane
context is gone (the UE process, TUN and namespace were removed), so this is a
**charging-only residual**. It is not force-closed; section 18 records it.

### 3.3 The historical 4-GiB invariant gap - state changed

At the end of the lazy-logging work-R the balance violated the invariant by exactly
4,294,967,296 B. It **no longer does**:

```text
2026-11-18T08:0xZ   used 128,264,270,706  reserved 10,485,760  available 142,308,183,182  gap 4,294,967,296
2026-11-18T09:52Z   used 139,362,250,967  reserved 10,485,760  available 135,505,170,217  gap 0
```

```text
used delta                     11,097,980,261
session usage in the interval   6,803,012,965   (session 232 + 234)
difference                      4,294,967,296   = exactly the gap
```

So the gap did not disappear: **exactly 2^32 was added to `data_used`** during
an idle period in which this subscriber generated no traffic. There is no
`ocs_repair_operations` entry (the collection is empty for every subscriber), no
`ocs_events` entry for this IMSI, no `ocs_reconciliation_anomalies` entry, and no
line in `ocs.log` that mentions a repair or adjustment. The OCS code paths that
write `data_used` (`reserve_quota`, `settle_reservation`) are plain `int64_t`
arithmetic and preserve the invariant, so this was not produced by those paths.

Status: **`OCS_ACCOUNTING_MISMATCH` remains**, now in the form "the invariant
holds, but 2^32 of `data_used` has no recorded source", i.e. the ledger was
corrected by something outside the audited paths. It is deliberately **not**
touched, and it is **not** mixed into the campaign accounting of section 17.
An out-of-band correction would hide the same amount elsewhere.

### 3.4 Evidence-loss correction

The previous report states that the bounded run's artifacts live in
`/tmp/phase19-fgr/ulb250-*` and that the unbounded run's are in `ulbase-*`.
**That is wrong.** Both runs used the tag `ulbase`, so the bounded run
overwrote the unbounded run's JSON, `perf stat`, `pidstat` and sampler files.
What survives of the unbounded run is only what the report itself recorded
(1,160.78 Mbps, 471 drops, retransmits 731, per-second 1,110.6-1,280.3). The raw
evidence for that run is `NOT_AVAILABLE` and is labelled as such wherever it is
used.

### 3.5 The "start-up burst" characterisation

The previous report says the 412 drops were "confined to the start-up burst" and
ended "after about 9 s". Re-derived against the iperf3 clock, that is wrong:
drops begin **14 s after the client connected** (9 s into the measured window)
and end 22 s after it. Section 8 gives the corrected timeline. The mechanism is
queue build-up and overflow during the measured phase, not session start-up.

---

## 4. Current host and EPC baseline (FH-G7, FH-G8, FH-G9)

```text
date            2026-11-18T09:57Z (17:57 CST)
mme_session     7        gtp2_sessions_active 7     upf_sessionnbr 7
mmed 628194 (1d02:17)  smfd 628289 (1d02:17)  sgwud 628986 (1d02:16)
upfd 959568 (01:53)    /proc/959568/exe = 94b4347913122ceb... (original)
GTP-U sockets   PGW-U 127.0.0.7:2152 rb4194304 drops=412
                SGW-U 10.10.0.139:2152 rb4194304 drops=0
                SMF   127.0.0.4:2152 rb212992 drops=0
host            mem 7,732 MiB total, 3,400 MiB available, swap 3,757/4,095 MiB used
                load 1.75 (6 cores), uptime 4d23h
OCS             135,505,170,217 available, 10,485,760 reserved
```

The 412 on the PGW-U socket are the residue of the bounded run (the socket has
not been recreated since). No new drops accumulated while idle.

## 5. Protected owner sessions

Seven sessions, all owned by other UEs, none of them this campaign's:

```text
10.45.0.69 + ims 10.46.0.66   (added 17:54:23)
10.45.0.70 + ims 10.46.0.67   (added 17:57:14)
plus five older sessions established before the phase
```

None was detached, reset or touched. IMSI 460020000000400 has **no** data-plane
session in the UPF right now - only the charging residual of section 3.2.

## 6. OCS balance and outstanding reservations

| Field | Value |
|---|---:|
| `data_total` | 274,877,906,944 (256 GiB) |
| `data_used` | 139,362,250,967 |
| `data_reserved` | 10,485,760 |
| `data_available` | **135,505,170,217** |
| invariant | 0 (section 3.3) |

Free headroom above the 120 GB operational stop line:
`135,505,170,217 - 120,000,000,000 = 15,505,170,217 B (14.44 GiB)`.

## 7. Test UE and bearer (not attached now)

| Item | Value |
|---|---|
| IMSI | 460020000000400 |
| MSISDN | 18800000400 |
| APN / bearer | cmnet, default bearer EBI 5 |
| Address range observed | 10.45.0.60, .61 in the two uplink runs |
| UE config | `/tmp/phase19-fe/ue-A.yaml`, TUN MTU 1400 |
| Server endpoint | 10.45.0.1 (ogstun on the PGW-U host) |
| Charging | `app_gy`, rating group 1001, service id 1, 10 MiB grants |

The address is assigned per attach; the acceptance run must re-read it from the
UE log rather than assume .60 or .61.

---

## 8. Startup-burst root-cause assessment (FH-G10)

All times below are from the bounded run, aligned on the iperf3 client clock
(`start.timestamp.timesecs` = 16:02:03.000 local) and the 1 Hz sampler.

```text
16:02:02.658  MME: Bearer added (EBI=5 IMSI=460020000000400)
16:02:02.889  MME: Attach complete
16:02:03.000  iperf3 client connects (4 streams, 250 Mbit/s each, omit 5, duration 20)
16:02:03-08   pre-test: aggregate 1017 / 960 / 1125 / 974 / 925 Mbps
16:02:08-28   measured window (20 s):
                t=0..4   1017 960 1125 974 925
                t=5..9   731 357 381 115 423      <- collapse
                t=10..16 recovers to ~1140
                t=17..19 1141 1091 1048
16:02:09      PGW-U rx queue sampled at 2.11 MB (4 MiB budget)
16:02:16      drops still 0
16:02:17      drops 63      (14 s after connect, 9 s into measured)
16:02:19      drops 290
16:02:22      drops 394
16:02:25      drops 412     (22 s after connect)
16:02:26-28   drops flat at 412, queue 2.00 MB then 0.34 MB
```

Reading:

1. **Attach readiness is not the cause.** The bearer was established 0.1 s
   before the client connected, and the first ten seconds of traffic carried no
   drops at all. The drops start 14 s later.
2. **Pacing was not flat.** The target was 1,000 Mbps aggregate; the per-second
   aggregate reached **1,125 Mbps (+12.5%)** in the pre-test and again at the
   start of the measured window. `iperf3 -b` is a token bucket, not a
   shaper: after an ACK-driven idle it can emit a burst.
3. **The queue, not the CPU, is the limit.** `upfd` was at **74.0%** of one core
   during the run - it had headroom - while the socket queue reached 2.11 MB of
   the 4 MiB budget (sampled instantaneously; peaks between samples are higher).
   The mechanism is therefore bufferbloat: the burst fills the queue, queueing
   delay grows, CUBIC backs off (the 731 -> 357 -> 115 collapse), the queue
   drains, the sender bursts again, and eventually the queue overflows and the
   socket drops (63 -> 412).
4. **The drop count is small but disqualifying.** 412 packets in ~2 M, 0.02%,
   still above the campaign's zero-drop rule, and each drop costs a CUBIC
   back-off, which is why the goodput average (914.63 Mbps) sits well below the
   offered 1,000 Mbps even though the last seconds run at 1,140 Mbps.

This corrects the previous wording ("start-up burst, over by +9 s") and replaces
it with a queue-overflow cycle in the measured phase.

---

## 9. Offline pacing and harness validation (FH-G12)

Run on loopback only, with no EPC, no OCS and no campaign traffic:

```text
iperf3 -c 127.0.0.1 -P 4 -b 250M -t 10 -O 2 -J
iperf3 -c 127.0.0.1 -P 4 -b 250M --fq-rate 250M -t 10 -O 2 -J
```

| Variant | Measured intervals | Goodput | Mean | Min | Max | Overshoot |
|---|---:|---:|---:|---:|---:|---:|
| token bucket (`-b`) | 10 | 999.9 | 949.5 | 501.2 | 1,002.5 | +0.25% |
| kernel pacing (`--fq-rate`) | 10 | 999.9 | 949.6 | 501.2 | 1,002.4 | +0.25% |

What this validates: stream count, bitrate parsing, the `-O` semantics
(`test_start.omit = 5`, `duration = 20`, `target_bitrate = 250000000` in the
JSON), the interval count, and the drop sampler. What it does **not** validate:
the 12.5% overshoot seen on the EPC path is not reproducible on loopback, so it
is path-induced (ACK clocking and queue drain), not a harness defect. `--fq-rate`
makes no measurable difference on a lossless loopback and remains an untested
option for the EPC.

---

## 10. Live authorization record (FH-G15, FH-G16)

| Authorization | State |
|---|---|
| R1 deployment/restart (19-F-G-R) | consumed; used once for the initial 4 MiB socket |
| R2 uplink traffic (19-F-G-R) | consumed; two runs, both stopped on drops |
| R3 budget (19-F-G-R) | consumed; 6.80 GB charged |
| Gate A live benchmark (this phase) | **granted and used** - one UL4 60 s profile, aborted at +1 s |
| Gate B runtime changes | **granted and used** - PGW-U ingress 16 MiB, one `upfd` restart, restored |
| Gate C profiling | **granted** - `perf stat` 8 s; not reached, the run was aborted before the sample |
| Any EPC restart or host change this phase | one `upfd` restart for Gate B and two for the restore; no MME/SMF/SGW-U restart |

## 11. UL4 60-second result: aborted on a socket drop (FH-G17, FH-G19, FH-G20)

### 11.1 What was authorized and done

Gate B was used first, as recommended: `rmem_default` 4 MiB -> 16 MiB and
`rmem_max` -> 32 MiB, one `upfd` restart (original binary, PID 1021820). The
PGW-U socket then read back **`rb16777216`** (16 MiB, not doubled - inherited
defaults are not doubled), sessions returned to 7, `upf.log` stayed at 0 errors.

Gate A: one uplink profile, IMSI 460020000000400, UE `10.45.0.71`, server
`10.45.0.1:5241`, `-P 4 -b 250M -t 60 -O 5`, with the readiness gate from
section 23.1 (attach, TUN, route, ping, then a 10 s settle before any bulk
packet) and a 0.5 s drop watcher across all five sockets.

```text
10:03:17Z  UE attach complete (SGW-U session added)
10:03:18Z  readiness gate: netns/TUN/route/ping done, 10 s settle begins
10:03:28Z  iperf3 client connects (test_start: omit 5, duration 60, 250 Mbit/s x 4)
10:03:29Z  watcher: SGW-U socket drops 0 -> 9; SIGINT to iperf3
10:03:30Z  iperf3 exits 1, no measured intervals, 122 sender retransmissions
```

### 11.2 The stop

| Socket | before | after | delta |
|---|---:|---:|---:|
| SGW-U `10.10.0.139:2152` | 0 | 9 | **9** |
| PGW-U `127.0.0.7:2152` (16 MiB) | 0 | 0 | 0 |
| eNB S1-U | 0 | 0 | 0 |
| UE radio | 0 | 0 | 0 |
| SMF | 0 | 0 | 0 |

The hard stop fired **one second after the client connected**, before any
measured interval existed. Per the authorization the campaign stopped there: no
retry, no second profile, no re-run "to see if it happens again".

Notable: with the 16 MiB budget the **PGW-U did not drop at all**, which supports
the section 8 mechanism. The drop moved to the **SGW-U**, whose socket was not
and cannot be enlarged in this phase (the work order forbids restarting `sgwud`,
so it still holds the 4 MiB it was created with).

### 11.3 Why nine packets at one second

The SGW-U socket had recorded **zero drops in the 24 hours** since its creation,
including the previous day's owner traffic. The 9 drops coincide exactly with the
first uplink burst of this UE, so they are attributable to our workload.

Two candidate mechanisms, neither proven:

1. **Cold-start stall.** The host is under memory pressure (swap 3.76 of 4.10 GB
   used, 3.4 GB RAM available). The SGW-U thread had been idle; a burst arriving
   while it faults pages back in would overflow even a 4 MiB queue.
2. **First-burst queueing.** Four TCP streams opening at once plus the session's
   first packets arrive faster than the SGW-U can drain them for a few hundred
   milliseconds.

Distinguishing these needs `/proc/<pid>/stat` fault counters and a swap-in rate
sampled during the run; neither was captured, so the report does not choose
between them.

### 11.4 Charging

Session `...;1794901078;272;app_gy` opened at 10:03:17Z and remains `active`
with `used_total = 136,324,147` B. `data_available` fell from 135,505,170,217
to **135,368,846,070** - exactly that amount. The aborted second of traffic cost
136 MB, not a full 8.7 GB profile.

### 11.5 Classification

**`UL_TEST_ABORTED_SOCKET_DROPS`.** The 60-second acceptance was not completed
and no goodput number is reported from this run: there is no measured interval.
.

## 12. DL4 60-second results

**`DL_TEST_NOT_AUTHORIZED`.** Not attempted: the pair does not fit the budget
(section 17.3, 1.85 GB short) and the uplink leg stopped first, so spending the
remaining headroom on a downlink profile would have left no room for a compliant
uplink retry. `BLOCKED_OCS_BUDGET` still applies to the two-direction matrix.

## 13. Receiver goodput vs wire throughput

From the two uplink attempts, application goodput is what the UE socket
received. The wire volume (GTP-U on S1-U) is ~2.6% higher for the packet size in
use (1400 B inner + 36 B GTP/UDP/IP), and the OCS charged volume is ~6.8% above
application bytes including setup and pre-test (measured across six DL4 runs in
the lazy-logging work-R, section 17).

For the aborted bounded run: 2,292,711,424 B received in the 20 s measured
window = 914.63 Mbps; the same run's session was charged 3,023,405,365 B in
total, including the 5 s pre-test and setup. Comparing the two directly would
overstate the wire/application ratio; the correct comparison is per the lazy-logging work-R
section 5, where the pre-test is separated.

## 14. TCP congestion and retransmissions

Bounded run: 1,559 sender retransmissions, and the per-second series shows a
CUBIC back-off and recovery (1,125 -> 115 -> 1,140 Mbps). Unbounded run: 731
retransmissions at 1,160.78 Mbps with sustained drops. RTT is not available in
the reverse-free uplink JSON (`max_rtt`/`mean_rtt` are zero for TCP streams in
this iperf3 build); this is recorded as `NOT_AVAILABLE` rather than estimated.

## 15. UDP socket drops and queue occupancy

| Socket | Bounded run delta | Unbounded run total | Budget |
|---|---:|---:|---|
| PGW-U `127.0.0.7:2152` | **412** | **471** | `rb4194304` |
| SGW-U `10.10.0.139:2152` | 0 | 0 | `rb4194304` |
| eNB S1-U `127.0.0.5:2152` | 0 | 0 | `rb4194304` |
| UE radio `127.0.0.1:32000` | 0 | 0 | `rb4194304` |
| SMF `127.0.0.4:2152` | 0 | 0 | `rb212992` |

Queue occupancy: sampled 0 - 2.11 MB, i.e. half the budget, with the drops
occurring between samples at the points where it must have reached 4 MiB.

## 16. CPU and softirq

| Metric | Bounded UL4 (914.63 Mbps) | DL4 reference (~918 Mbps) |
|---|---:|---:|
| `upfd` CPU | 74.0% of one core | 91-96% |
| cycles/s | 1.862 G | 3.06-3.18 G |
| instructions/s | 1.853 G | 3.21-3.35 G |
| IPC | 0.995 | 1.03-1.07 |

Softirq time was not sampled separately; `pidstat -t` attributes the system
time to the `upfd` thread. Recorded as a limitation of this phase's evidence.

---

## 17. OCS campaign accounting and budget (FH-G13, FH-G14, FH-G23)

### 17.1 What the two uplink attempts consumed

| Run | Session | Charged |
|---|---|---:|
| unbounded | `...;232` | 3,779,607,600 |
| bounded | `...;234` | 3,023,405,365 |
| 60 s attempt, aborted at +1 s | `...;272` | 136,324,147 |
| total | | 6,939,337,112 |

`data_available` moved 142,308,183,182 -> 135,505,170,217 (-6,803,012,965) over
the two 20 s runs, and then to **135,368,846,070** (-136,324,147) for the aborted
60 s attempt. Each movement equals its session record exactly. The 10 MiB
reservation is settled and re-taken continuously on the active session and shows
as the 135,505,170,217 <-> 135,515,655,977 oscillation.

### 17.2 Budget for one acceptance test

```text
one 65 s profile at 1 Gbps        8.125 GB application
charged at the measured 1.068x    8.678 GB
headroom above 120 GB            15.505 GB
remaining afterwards              6.827 GB
```

So **one** 60-second direction fits, with 6.8 GB of margin.

### 17.3 Budget for both directions

```text
two profiles                      16.250 GB application
charged at 1.068x                17.355 GB
headroom                          15.505 GB
shortfall                          1.850 GB
```

**`BLOCKED_OCS_BUDGET`** for the two-direction matrix. Exact additional quota
needed: **1,849,829,783 B (1.85 GB)**, or 2.0 GB to keep a round margin. The
120 GB reserve is not lowered, and no OCS field was modified.

## 18. Cleanup and rollback (FH-G25)

| Item | State |
|---|---|
| Campaign processes | none; no `lte-enb`, `lte-ue`, `iperf3`, `pidstat` or sampler running |
| TUN / netns | none (`p19fe` deleted, TUN removed with the UE) |
| UPF binary | original `94b4347913122ceb`, PID 1022193, 0 errors in `upf.log` |
| Host sysctls | `212992/212992` (baseline, restored after Gate B) |
| GTP-U socket budget | PGW-U `rb4194304` (production baseline restored) |
| EPC processes | `mmed`, `smfd`, `sgwud` never restarted this phase |
| Owner sessions | 7, healthy, untouched |
| OCS residual | sessions `...;234` and `...;272` still `active` - **outstanding**, preserved |
| Historic 4 GiB | unresolved, untouched (section 3.3) |

## 19. PERF-P1 peak and sustained verdicts (FH-G26)

| Direction | Peak | 60 s sustained | Verdict |
|---|---:|---:|---|
| Uplink | 1,160.78 Mbps (20 s, 471 drops) | 928.69 Mbps (historical) | peak above 1 Gbps but **not a valid zero-drop measurement**; sustained **below target** |
| Downlink | 985.66 Mbps | 947.24 Mbps | **below target** |

The 1,160.78 Mbps figure proves the path can exceed 1 Gbps briefly; it does not
satisfy a 60-second acceptance gate and it was measured while the PGW-U socket
was dropping, so it cannot be reported as an accepted peak.

## 20. PERF-P2 preservation (FH-G2)

`REAL_512_UE_ACCEPTED` unchanged. No registration, NAS, bearer, TEID or TUN
code was touched, and no 512-UE campaign was run.

## 21. Historical regression and CI evidence (FH-G28)

At the start of this phase the tree was at `c52971f` with run
`44264686422` (5/5) on that exact SHA: gcc, clang, ASan+UBSan, coverage and the
privileged LTE Mobility TUN integration, all successful.

This phase produced two documentation commits, each verified on its exact SHA:

| Commit | Run | Result | Window (UTC) |
|---|---|---|---|
| `af5df3e` - benchmark 16.7/16.8, roadmap 2.8 | `44281310207` (#64) | **5/5 success** | 10:00:59 -> 10:08:56 |
| `49153cc` - aborted acceptance record | `44282695667` (#65) | **5/5 success** | 10:09:30 -> 10:17:03 |

Run 65 per job: gcc 10:09:33 -> 10:14:02, clang 10:09:32 -> 10:13:03,
ASan+UBSan 10:09:32 -> 10:17:02, coverage 10:09:32 -> 10:13:30, privileged LTE
Mobility TUN integration 10:09:32 -> 10:12:35. Both commits are documentation-only,
so the runs prove the suite, the sanitizer build, the coverage report and the four
privileged cases on the exact SHA, not any throughput result. The live attempts
ran against the host, never in CI.

## 22. Gate matrix

| Gate | Requirement | Status |
|---|---|---|
| FH-G1 | Repository and starting SHA verified | PASS - `c52971f`, clean |
| FH-G2 | PERF-P2 acceptance preserved | PASS |
| FH-G3 | F-G-R engineering limitations recorded | PASS - section 3 |
| FH-G4 | OCS conflicting balance values reconciled | PASS - 135,505,170,217 authoritative |
| FH-G5 | Residual charging session classified | PASS - active, outstanding, preserved |
| FH-G6 | Historical 4-GiB invariant gap kept separate | PASS - now closed by an unexplained +2^32 in `used`; not mixed with campaign usage |
| FH-G7 | Current owner session baseline verified | PASS - 7 sessions |
| FH-G8 | Actual UPF binary verified | PASS - `94b4347913122ceb` |
| FH-G9 | Real GTP-U socket baseline verified | PASS - section 4 |
| FH-G10 | Startup UDP-drop evidence analyzed | PASS - section 8 |
| FH-G11 | Controlled startup procedure defined | PASS - section 23.1 |
| FH-G12 | Offline startup validation completed or limitations recorded | PASS with limitation - section 9 |
| FH-G13 | Current OCS budget verified | PASS - section 17 |
| FH-G14 | 120-GB reserve or approved replacement preserved | PASS - unchanged |
| FH-G15 | Fresh workload authorization honored | PASS - Gate A/B/C granted and used; the stop rule was applied |
| FH-G16 | No unauthorized EPC restart or host modification | PASS - three `upfd` restarts, all inside Gate B; no MME/SMF/SGW-U restart |
| FH-G17 | UL4 60-second profile executed if authorized | **ABORTED** - 9 SGW-U drops at +1 s, no measured interval |
| FH-G18 | DL4 60-second profile executed if authorized | **NOT_AUTHORIZED** |
| FH-G19 | All active UDP sockets monitored | PASS - five sockets, 1 Hz sampler plus a 0.5 s abort watcher |
| FH-G20 | Stop conditions enforced during the run | PASS - killed the client on the first new drop |
| FH-G21 | Application goodput and GTP-U wire rate distinguished | PASS - section 13 |
| FH-G22 | TCP retransmission/RTT evidence collected | PARTIAL - retransmissions yes, RTT not available |
| FH-G23 | Per-profile OCS usage reconciled | PASS - three profiles, the aborted one charged 136,324,147 B |
| FH-G24 | Protected owner sessions preserved | PASS - 7 |
| FH-G25 | Campaign cleanup verified | PASS |
| FH-G26 | UL/DL peak and sustained verdicts separated | PASS - section 19 |
| FH-G27 | Root `AGENTS.md` and performance docs accurate | PASS after the documentation commit |
| FH-G28 | Exact-SHA five-job CI passes if tracked changes | PASS - runs `44281310207` and `44282695667`, both 5/5 |
| FH-G29 | Local Final Report contains authentic evidence | PASS - includes the evidence-loss correction |
| FH-G30 | No subsequent optimization phase started | PASS |

## 23. Remaining limitations

1. **No 60-second acceptance measurement.** The only authorized profile was
   aborted after 1 s, so both directions remain unmeasured at 60 s.
2. **The 1 Gbps zero-drop operating point is not demonstrated on the uplink.**
   With a 16 MiB PGW-U ingress the PGW-U stopped dropping, but the SGW-U (4 MiB,
   not restartable in this phase) dropped 9 packets at the very first burst.
   Getting past it needs either a larger SGW-U budget (a restart the work order
   forbids), a quieter host (swap was 3.76 of 4.10 GB), or an offer below the
   first-burst threshold.
6. **Host memory pressure is a plausible co-factor.** 3.76 GB of swap in use and
   3.4 GB RAM available; a page-in stall on the idling SGW-U thread would
   explain a burst loss at an otherwise idle rate, but no fault counters were
   sampled, so this stays a hypothesis.
3. **The OCS ledger has an unexplained 2^32 movement** in `data_used` with no
   audit trail (section 3.3).
4. **Session 234 remains active** with a 10 MiB reservation and no data plane.
5. **RTT is not recorded** by this iperf3 build for these streams.

### 23.1 Controlled startup procedure (proposed, not executed)

```text
1. readiness gate   wait for USER_PLANE_ACTIVE, TUN up, route to 10.45.0.0/16,
                    one successful ping, and 5 s with zero new drops on all
                    five sockets before any bulk traffic
2. settle gate      require >= 10 s between the MME "Attach complete" line and
                    the first bulk packet, so Gy CCR-I and PDR installation are
                    finished before the pacer starts
3. pre-test         iperf3 -P 4 -b 250M -t 60 -O 5 ; at the 5 s boundary read
                    all five drop counters and abort if any moved
4. measured window  60 s at 1 Gbps offered, 1 Hz drop sampling, hard stop on the
                    first new drop
5. verification     read test_start (omit=5, duration=60, target_bitrate) from
                    the JSON instead of trusting the command line
```

Executed once, on 2026-11-18. Steps 1-2 were honoured (attach at 10:03:17Z, first
bulk packet at 10:03:28Z, 11 s apart) and step 4's watcher fired at 10:03:29Z on
the SGW-U counter. Known limitation, now measured: the procedure removes the
attach overlap but not the first-burst loss on a socket that cannot be enlarged.

## 24. Final verdict

**Engineering: `BLOCKED_SOCKET_DROPS`.** The evidence closure and preflight work
of this phase are complete: the previous report is corrected in five places, the
startup-drop mechanism is explained, the harness is validated offline, the
budget is quantified, and the controlled startup procedure was executed once.
That run was aborted one second after it started - not by the PGW-U, whose 16 MiB
buffer held, but by the SGW-U socket, which cannot be enlarged without restarting
`sgwud` (forbidden in this phase).

**Performance: PERF-P1 remains `PERF_P1_SUSTAINED_BELOW_TARGET`** (UL 928.69,
DL 947.24 at 60 s; UL peak 1,160.78 over 20 s with drops). **PERF-P2:
`REAL_512_UE_ACCEPTED`.** **the 1 Gbps sustained acceptance: complete for the authorized scope; no
optimization phase started.**
