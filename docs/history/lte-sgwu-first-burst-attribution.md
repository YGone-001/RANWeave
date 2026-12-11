# Single live SGW-U first-burst attribution

Work order: the live SGW-U first-burst attribution. Host `morun`. Branch `develop`.
Baseline SHA `53d23ff9515266b9feb2e309fbfee008e52ce9ea`.

**Engineering: `ACCEPTED`. Root cause: `SGWU_FIRST_BURST_NOT_REPRODUCED`.**

One authorized live uplink experiment ran to completion under C1-C4. The SGW-U
socket recorded **zero new drops** (9 -> 9), the receive queue never left the
first 6.5% of its budget, the SGW-U thread never exceeded 78% of one core, and the
data thread took **zero major faults** during the run. The historical nine-drop
event did **not** recur under the same first-burst conditions. That is a
non-reproduction, not a fix.

---

## 1. Owner declaration and S0 approval

The work order records the owner's explicit declaration: the RANWeave development
phase is complete; the final baseline is `53d23ff` with `lte-enb`
`fddc11f6...` and `lte-ue` `204c8ce0...`; development and deployment operations
that could affect the EPC have stopped; the core network is stable; and execution
within C1-C4 is approved. **Gate S0: GRANTED.**

Both binaries hash to exactly the values the declaration named (section 4), so the
declaration and the artefact agree.

## 2. Final repository baseline

```text
RANWeave   develop  53d23ff9515266b9feb2e309fbfee008e52ce9ea   worktree clean
            origin/develop = 53d23ff        origin/master = 4f45e18 (frozen)
Open5GS     develop  7df8ada9dcc0e232e63103f7f87186d37a472c1f
            M src/upf/gtp-path.c   ?? install.debug-backup/   (both preserved)
```

No source change was made in this phase, in either repository.

## 3. Exact CI results

Run **`44444278481`** (workflow `Test`, push, `develop`) on `53d23ff`:
**5/5 success**, re-verified through the API in this phase.

| Job | Conclusion |
|---|---|
| Build and test (gcc) | success |
| Build and test (clang) | success |
| Test (ASan + UBSan) | success |
| Coverage | success |
| Privileged LTE Mobility TUN Integration | success (all four cases) |

## 4. Binary hashes

```text
build/lte-enb  fddc11f6ded95a5180b0259f278d0730748d2069ead5a9c5bff1367fe1830447
build/lte-ue   204c8ce01bfadfb4130ba8265f39be78720a1e1be195c0676afee17b19f36dcf
```

Both match the owner's declaration byte for byte, and the run's meta file records
their 16-character prefixes at execution time.

## 5. Final revalidation diff

`revalidate.sh baseline_s0_current.txt` was run immediately before the experiment.
The only differences against the A-2 baseline were volatile host counters:

```text
host.mem_available_kb   2,730,180 -> 2,769,900
host.swap_free_kb       1,637,728 -> 1,567,236
host.pswpin / pswpout   +0.02M / +0.04M
host.load1              1.47 -> 0.46
```

Every identity field - repository SHAs, six NF PIDs and exe hashes, SGW-U TID,
GTP-U inode, receive budget, drop counters, PGW-U/SMF inodes, session counts, OCS
balance, `;272` state, build hashes - was **unchanged**. The historical baseline
`baseline_s0.txt` was not touched.

## 6. EPC process and socket identities

| NF | PID | exe SHA-256 (first 16) | Uptime at run |
|---|---|---|---|
| MME | 628194 | `7c912d732b1d124e` | 1-20:37 |
| SGW-C | 628244 | `72d83170dcd92703` | 1-20:37 |
| SGW-U | 628986 | `f5467086f91c0a8d` | 1-20:37 |
| SMF | 628289 | `5f24c6c382699994` | 1-20:37 |
| UPF/PGW-U | 1022193 | `94b4347913122ceb` | 18:10 |
| OCS | 634373 | `32c33edda7fffc33` | 1-20:31 |

| Socket | Inode | Endpoint | `rb` | drops before | drops after |
|---|---|---|---:|---:|---:|
| **SGW-U** | 2075947 | 10.10.0.139:2152 | 4,194,304 | 9 | **9** |
| PGW-U | 3485631 | 127.0.0.7:2152 | 4,194,304 | 0 | 0 |
| SMF | 2073119 | 127.0.0.4:2152 | 212,992 | 0 | 0 |
| eNB S1-U | (run) | 127.0.0.5:2152 | 4,194,304 | 0 | 0 |
| UE radio | (run) | 127.0.0.1:32000 | 4,194,304 | 0 | 0 |

SGW-U data thread TID **628988**, unchanged. No network function was restarted.

## 7. C1-C4 authorization matrix

| Gate | Approved scope | Revalidated | Executed |
|---|---|---|---|
| C1 | 1 UE 460020000000400, 4 streams x 225 Mbps, 2 s pre-test + 10 s measured, 10.45.0.1, abort on first drop | PASS | **yes, once** |
| C2 | SGW-U `/proc` at 200 Hz, PID 628986 / TID 628988, read-only | PASS | **yes** |
| C3 | ceiling 1,450,000,000 B, reserve 120,000,000,000 B | PASS | **consumed 1,080,102,667 B** |
| C4 | normal same-IMSI/same-APN supersession of `;272` | PASS | **yes, at 04:57:52Z** |

## 8. Sampler integrity

`sampler.c` `9054fb797a8985ec...`, `sampler` `f6e89f37b3b0d1d0...`; recompiling the
source reproduces the binary byte for byte, so the staged executable is the
audited source. The four parsing fixes are present (EOF loop over `/proc/net/udp`,
explicit drops field, last-`)` stat parsing, inode matching), timestamps are
`CLOCK_MONOTONIC`, and `smaps_rollup` stayed out of the 200 Hz set.

Two new read-only tools were built and validated offline for this phase:
`ebnio` (200 Hz `/proc/<pid>/io` sampler, validated against a `dd` writer) and
`guard.sh` (aborts on a non-SGW-U socket drop, validated against a synthetic
watcher file).

## 9. Actual sampling frequency and missed samples

| Metric | Value |
|---|---|
| samples | 5,377 |
| successful | 5,377 (100%) |
| missed (> 7.5 ms) | **10 (0.19%)** |
| interval p50 / p99 / max | 5.000 / 6.042 / **59.690** ms |
| sampler CPU | 1.683 s (6.26% of one core) |

Missed samples, with traffic window `t+0` = iperf3 start:

```text
t -10.40 s   51.48 ms   before traffic (netns/attach setup)
t  -3.17 s   59.69 ms   before traffic (settle window)
t  +0.52 s    7.51 ms   traffic
t  +2.77 s    7.51 ms   traffic
t +11.78 s   22.48 ms   traffic (final, low-rate second)
t +11.79 s   10.72 ms   traffic
t +12.01 s    7.54 ms   traffic (after client exit)
t +12.79 s    7.87 ms   after
t +13.33 s   12.99 ms   after
t +13.61 s    9.34 ms   after
```

No sampling gap falls inside a drop event, because there was no drop event. The
largest in-traffic gap (22.48 ms) sits in the final second, after throughput had
already collapsed to 221 Mbps, and it is reported rather than smoothed away.

## 10. Observer overhead

6.26% of one core over 5,377 samples (1.683 s of CPU for 26.9 s of sampling),
consistent with the 6-9% measured in the earlier offline work. The eNB proxy
sampler and the 2 Hz watcher add under 1%.

## 11. Exact iperf3 command

```bash
ip netns exec p19fe iperf3 -c 10.45.0.1 -p 5301 -B 10.45.0.78 -P 4 -b 225M -t 10 -O 2 -J
```

The JSON `start.test_start` confirms the executed profile: `num_streams=4`,
`omit=2`, `duration=10`, `target_bitrate=225000000`, `reverse=0`. Transfer length
was 12.38 s (`MONO_T0` 497037.17 -> `MONO_T1` 497049.55), i.e. 2 s pre-test plus
10 s measured as intended.

## 12. Full experiment timeline (UTC)

| Time | Event |
|---|---|
| 04:57:50 | run start; SGW-U 628986 / TID 628988 / inode 2075947 |
| 04:57:52 | 200 Hz sampler started (201 rows already written at the check) |
| 04:57:53 | attach complete: IMSI ...0400, IPv4 **10.45.0.78**, TUN `p19fe0`, EBI 5 |
| 04:57:53 | readiness gate: netns up, TUN moved, `10.45.0.78/32`, route 10.45.0.0/16, ping OK |
| 04:58:03 | settle complete (10 s); iperf3 starts (`MONO_T0`) |
| 04:58:03-05 | pre-test: 575, 576 Mbps |
| 04:58:05-15 | measured: 768, 894, 918, 864, 833, 876, 630, 508, 569, 221 Mbps |
| 04:58:15 | iperf3 exit **0** (completed, not aborted); `MONO_T1` |
| 04:58:18 | post-run socket read: all five deltas zero |
| 04:58:21 | test UE/eNB/server stopped, netns deleted |

No abort fired: the stop rule was armed (sampler on the SGW-U counter, guard on
the other sockets) and never triggered.

## 13. SGW-U receive-queue and drop timeline

Per second during the run (`t+0` = iperf3 start, queue peak from 200 Hz samples):

| t (s) | queue peak (B) | % of 4 MiB | drops |
|---:|---:|---:|---:|
| 0-1 | 207,360 | 4.9% | 9 |
| 1-2 | 163,584 | 3.9% | 9 |
| 2-3 | 194,496 | 4.6% | 9 |
| 3-4 | 168,384 | 4.0% | 9 |
| 4-5 | 189,504 | 4.5% | 9 |
| 5-6 | 138,240 | 3.3% | 9 |
| 6-7 | 195,840 | 4.7% | 9 |
| 7-8 | 155,520 | 3.7% | 9 |
| 8-9 | 205,056 | 4.9% | 9 |
| 9-10 | 195,840 | 4.7% | 9 |
| 10-11 | 149,760 | 3.6% | 9 |
| 11-12 | 225,408 | 5.4% | 9 |
| 12-13 | **274,176** | **6.5%** | 9 |
| 13-14 | 0 | 0.0% | 9 |

The peak is 6.5% of the budget and occurs in the final, already-collapsed second
(t+12.12 s); by t+13 s the queue is empty. The queue never approached the level at
which this receiver overflows: the SGW-U first-burst offline work showed a 4 MiB queue
absorbs about 21 ms of stall at ~900 Mbps, which is roughly 2.5 MB of standing
backlog - an order of magnitude above anything observed here.

## 14. Page-fault timeline

```text
major faults, entire 26.9 s of sampling: 0
minor faults: one +31 sample at t+5.0 s, otherwise 0 per interval
```

No page-in activity of any kind coincided with the traffic. The 28 MB of anonymous
heap that sits in swap was never touched during this run.

## 15. Scheduler timeline

Per 0.5 s the SGW-U data thread accrued 226-390 ms of run time, i.e. **45-78% of
one core**, and 12-87 ms of run-queue wait accumulated over each half second.

The quantity that matters for a stall is the largest *single-interval* increase:

```text
max single-interval wait_ns increase : 8.72 ms  (at t+12.14 s, after the client exited)
max single-interval run_ns increase  : 5.86 ms  (bounded by the 5 ms sampling period)
```

No interval shows anything close to the ~20 ms of lost service that a 4 MiB queue
at this rate would need in order to overflow. The thread had roughly a quarter of
a core spare throughout.

## 16. eNB offered-rate proxy and its limitations

The `/proc/<enb-pid>/io` proxy **failed as a traffic-rate instrument**, and this
matters for the record: over the whole run it measured `wchar = 2,002` bytes and
`syscw = 25` writes, which is the eNB's log output only. The 761,698 GTP-U
`sendto` calls do not appear in `wchar` on this kernel (6.17), so the proxy
carries no information about the offered packet rate.

Offer-rate evidence therefore comes from two other sources:

- **iperf3 per-second sender series** (section 12): 575-918 Mbps, i.e. at most
  ~80k packets/s at 1,436 B on the wire - an order of magnitude below the 300k pps
  the sender-burst hypothesis requires;
- **whole-run eNB totals**: `radio-ul = 761,698 packets / 1,066,329,665 B` over
  12.38 s = **61.5k pps average**.

Neither is a sub-second packet-rate series, so a sub-second burst cannot be proven
or excluded *from packet counts alone*. What can be excluded is a sustained burst:
the token bucket emits in 1 ms slices of 28 kB per stream, and the per-second data
never exceeds 918 Mbps.

## 17. OCS reconciliation

| Field | Before | After | Delta |
|---|---:|---:|---:|
| `data_used` | 139,498,575,114 | 140,578,677,781 | **+1,080,102,667** |
| `data_available` | 135,368,846,070 | 134,288,743,403 | -1,080,102,667 |
| `data_reserved` | 10,485,760 | 10,485,760 | 0 |
| invariant gap | 0 | **0** | 0 |

The charged volume equals the new session's `used_total` exactly. It is also
within 0.2% of the UE's own TUN counters (1,077,884,065 B), which for an uplink
run is the expected relationship: the application bytes are the wire bytes.

Campaign ceiling 1,450,000,000 B; consumed **1,080,102,667 B (74.5%)**; remaining
headroom above the 120 GB reserve **14,288,743,403 B**. The protected reserve was
never approached, and no OCS document was written by the harness.

## 18. Session reconciliation

| Event | Evidence |
|---|---|
| `;272` superseded | `state=closed`, `closed_at = 2026-11-19T04:57:52Z`, the attach instant |
| new session | `...;1794901078;298;app_gy`, APN `cmnet`, active, `used_total = 1,080,102,667` |
| old data-plane context removed | MME 12:57:52.803 "Removed Session: UE IMSI:[460020000000400] APN:[cmnet]", SMF 12:57:52.798 "IPv4:[10.45.0.71]" |
| new data-plane context | SMF 12:57:53.008 "IMSI 460020000000400 APN cmnet IPv4[10.45.0.78]" |
| unrelated owner sessions | **none existed at run time** - the one session present before the run was this campaign's own IMSI on APN `cmnet` |

No session was force-closed or deleted by the harness; the transition is the
normal same-IMSI/same-APN supersession C4 approved.

### 18.1 Correction to the first-burst inventory

The A-2 report described the single pre-existing bearer as an owner UE and the
`;272` residual as data-plane-less. The 12:57:52 logs show otherwise: the bearer
that existed before this run was **IMSI 460020000000400 / APN cmnet / IPv4
10.45.0.71** - the previous campaign's own data-plane context, whose Gy session was
the idle `;272`. So `;272` was charging-only, but its SGW-U/SMF/PFCP context was
not. C4 covered exactly this supersession, so no authorization was exceeded; the
inventory statement in A-2 section 9 was wrong and is corrected here rather than
edited into the earlier report.

## 19. Root-cause decision

**`SGWU_FIRST_BURST_NOT_REPRODUCED`.**

| Candidate | Evidence in this run | Verdict |
|---|---|---|
| `SGWU_PAGE_IN_STALL` | 0 major faults in 26.9 s of sampling; no queue growth | **not supported** |
| `SGWU_SCHEDULER_STALL` | max single-interval wait 8.72 ms; thread at 45-78% of a core | **not supported** |
| `SGWU_SENDER_BURST` | no sub-second packet series; per-second ceiling 918 Mbps (~80k pps) | **not supported, and unprovable either way from packet counts** |
| no new drops | 9 -> 9 on the SGW-U socket, all other sockets zero | **reproduction failed** |

The historical event is preserved exactly as recorded: nine drops on 2026-11-18
on socket inode 2075947 during the first uplink second. **The issue is not fixed,
and this phase does not claim it is.** What this run shows is that the same
nominal first-burst profile, on the same socket, with the same binary set, did not
reproduce it.

### 19.1 Limitation that must travel with that verdict

The run **did not reach the historical rate**. Achieved goodput was **707.6 Mbps**
over the measured window (best second 918 Mbps, worst 221 Mbps), against roughly
1.0 Gbps in the first second of the historical failure. The sender offered 900 Mbps
but the path could not carry it: iperf3 recorded 6,943 retransmissions, and the
UE counted 769,952 uplink packets against the eNB's 761,698 - **8,254 packets
(1.07%) unaccounted at the radio ingress**, on a socket that was not part of the
monitored set. The most likely explanation is loss on the simulated radio path
that then drove TCP back-off, but it was not instrumented in this phase and is
recorded as an observation, not a conclusion.

So the correct reading is: **the historical drop did not recur, but the load that
preceded it was ~30% lower than the historical burst.** That is a genuine
non-reproduction, and it is weaker evidence than a non-reproduction at full rate.

## 20. Rollback verification

| Item | State |
|---|---|
| EPC processes | all six PIDs unchanged, none restarted |
| SGW-U socket | inode 2075947, rb4194304, rxq 0, drops **9** (unchanged) |
| PGW-U / SMF | inode 3485631 / 2073119, drops 0 / 0 |
| Test processes | none: no `lte-enb`, `lte-ue`, `iperf3`; `p19fe` deleted |
| Repositories | RANWeave clean at `53d23ff`; Open5GS `M gtp-path.c` + `?? install.debug-backup/` preserved |
| OCS | only the normal session records; no manual write |
| Host config | no sysctl, qdisc, affinity or scheduler change |

## 21. Unresolved limitations

1. **Non-reproduction at a lower rate.** 707.6 Mbps achieved vs ~1.0 Gbps
   historical; a repeat at a rate the path can actually sustain would be needed to
   make the negative result conclusive.
2. **The radio-path packet discrepancy (1.07%) is unexplained** and is the likely
   cause of the retransmission-driven throughput collapse in the last three
   seconds. The UE-to-eNB radio socket was not monitored; that gap is now known and
   is a candidate for a future measurement, not a fix.
3. **The eNB `/proc/io` proxy is unusable** on kernel 6.17: `wchar` counts only
   `write()`, not `sendto`. Any future sender-burst test needs either the eNB's own
   counters (a source change, out of scope) or per-socket netlink statistics.
4. **Sampling missed 10 intervals (0.19%)**, the largest 59.69 ms before traffic
   and 22.48 ms inside the final low-rate second. No drop event was affected.
5. **The historical nine drops remain unexplained.** This phase narrowed the
   question; it did not answer it.
6. **The 2^32 OCS anomaly is untouched** and still unexplained.

## 22. Engineering conclusion

**`ACCEPTED`** for the phase scope, with **`SGWU_FIRST_BURST_NOT_REPRODUCED`** as
the attribution outcome.

Every acceptance criterion was met: owner declaration held, S0 passed, a fresh
baseline was recorded and diffed, the core network was stable before and after,
C1-C4 stayed in scope, the sampler was integrity-checked, exactly one experiment
ran, the stop rule was armed and correctly not triggered, OCS and session state
reconcile to the byte, and nothing outside the test was touched.

Engineering acceptance and root-cause acceptance are separate: this phase is
accepted as an experiment, and the root cause is "not reproduced", not "fixed".

## 23. Formal development handoff

**PERF-P1** remains `PERF_P1_SUSTAINED_BELOW_TARGET`: UL 928.69 Mbps and DL
947.24 Mbps are still the only accepted 60-second numbers, both below 1 Gbps. This
phase adds a new, useful fact for that workstream: at 900 Mbps offered, the uplink
path delivered 707.6 Mbps with 6,943 retransmissions and ~1% packet loss at the
radio ingress - so the current uplink ceiling on this host is **not** the SGW-U
socket.

**PERF-P2** remains `REAL_512_UE_ACCEPTED`, untouched.

**SGW-U attribution:** the nine historical drops did not reproduce; page-in,
scheduler-stall and sender-burst explanations are all unsupported by this run, and
none is confirmed.

**Recommendation:** close the LTE performance and scalability work attribution workstream here and return
development priority to the RANWeave formal feature groups. Any further
performance work - a higher-rate uplink re-test, radio-path loss instrumentation,
or an SGW-U receive-buffer study - should be planned and authorized as a separate
phase, with the radio-path discrepancy as the first candidate, because it is now
the measured limiter rather than a hypothesis.
