# Gate S0 discharge, revalidation and live attribution

Work order: the S0 discharge and revalidation. Host `morun`. Branch `develop`.

**Engineering decision: `BLOCKED_GATE_S0_OWNER_DECLARATION`.**

The owner declaration required by section 1.1 of the work order is **not
present** in this task context. Every technical S0 criterion that can be checked
read-only was checked and passes, but section 1.1 is explicit that a clean
worktree, a green CI run, absent compilers and unchanged PIDs are **not**
substitutes for that declaration. The live experiment was therefore not started:
no `lte-enb`, no `lte-ue`, no production-facing `iperf3`, and no 200 Hz
profiling of the running SGW-U.

Attribution remains **`SGWU_ROOT_CAUSE_NOT_ESTABLISHED`**.

---

## 1. Executive verdict

| Item | Result |
|---|---|
| Engineering | **`BLOCKED_GATE_S0_OWNER_DECLARATION`** - stopped before live execution |
| S0 owner declaration | **ABSENT** (section 2) |
| S0 technical evidence | passes on every checkable criterion (section 2.2) |
| RANWeave development SHA | `53d23ff` - unchanged, no new development commit exists |
| Exact-SHA CI | run `44444278481`, 5/5, four privileged cases green (re-verified) |
| Core network | stable over 60 s: SGW-U 9 drops (historical), PGW-U 0, SMF 0, inodes unchanged |
| C1 / C2 / C3 / C4 | revalidated **PASS** (no scope change) |
| Sampler | integrity verified (byte-identical rebuild), stop rule re-validated offline |
| Live experiment | **NOT EXECUTED** |
| Root cause | **`SGWU_ROOT_CAUSE_NOT_ESTABLISHED`** |
| Repository | clean at `53d23ff`; no tracked change made; no CI triggered by this phase |
| OCS | unchanged: available 135,368,846,070, gap 0, `;272` still active |

---

## 2. Owner S0 declaration

### 2.1 What the work order requires

Section 1.1 requires the owner to state, explicitly, that: the current
RANWeave development phase is complete; the intended commit and binaries are
finalised; development operations affecting the core network have stopped; the
core network has been restored to a stable state; and the deferred execution may
now proceed within C1-C4.

It also states that this may **not** be inferred from a clean worktree, a
successful build, a successful CI workflow, the absence of a compiler, or an
unchanged EPC PID.

### 2.2 What exists

| S0 criterion | Status | Evidence |
|---|---|---|
| Owner declaration (1.1) | **ABSENT** | the instruction in this task context is to execute the work order, not a declaration that development is complete |
| Development completion (1.2) | **not declarable by me** | tree at `53d23ff`, worktree clean, no source file newer than the build |
| Final SHA has green five-job CI (1.2) | PASS | run `44444278481` on `53d23ff`, 5/5 |
| Open5GS protection (1.3) | PASS | `7df8ada`, `M src/upf/gtp-path.c`, `?? install.debug-backup/` preserved |
| Core-network stability (1.4) | PASS | 60 s observation, section 8 |
| No development activity touching the EPC (1.5) | PASS | no `lte-enb`, `lte-ue`, `iperf3`, compiler or deployment process |

The work order's own preamble states the condition is *not yet* met - "the current
RANWeave development phase must finish first, and the core network must be
restored to a verified stable state before this phase can execute". A statement
that the prerequisite is still outstanding is the opposite of the declaration.

Result: **`BLOCKED_GATE_S0_OWNER_DECLARATION`**, not `BLOCKED_GATE_S0`, because
the technical half of S0 is satisfied and only the declaration is missing.

---

## 3. RANWeave final development SHA

```text
HEAD            53d23ff9515266b9feb2e309fbfee008e52ce9ea
origin/develop  53d23ff9515266b9feb2e309fbfee008e52ce9ea
origin/master   4f45e18f80b0684f7d6e29f1fea0f579e9243d68  (frozen)
git status      (empty)
```

No development commit exists beyond the one phase the SGW-U first-burst work delivered. The last
five commits are documentation-only. There is therefore no "new development SHA"
to adopt: `53d23ff` remains both the historical and the current development
baseline, and nothing was built or deployed between the two phases.

---

## 4. Exact-SHA CI results

Re-verified through the API in this phase, not copied from the earlier report:

```text
run 44444278481  workflow=Test  event=push  branch=develop  head=53d23ff  conclusion=success
```

| Job | Conclusion |
|---|---|
| Build and test (gcc) | success |
| Build and test (clang) | success |
| Test (ASan + UBSan) | success |
| Coverage | success |
| Privileged LTE Mobility TUN Integration | success |

All four privileged cases are individually green in job `135292490006`: TUN
integration, dedicated-bearer multi-round integration, connected-mode handover
acceptance, and core path migration / source release acceptance.

---

## 5. Build artifact hashes

```text
build/lte-enb  fddc11f6ded95a5180b0259f278d0730748d2069ead5a9c5bff1367fe1830447
build/lte-ue   204c8ce01bfadfb4130ba8265f39be78720a1e1be195c0676afee17b19f36dcf
built          2026-11-17T14:48:46Z
```

No tracked file under `src/` is newer than these binaries, so they correspond to
the current source at `53d23ff`. This is a consistency check, not a claim that
the owner has finalised them - that is part of the missing declaration.

---

## 6. Open5GS repository and worktree state

```text
path    /usr/local/src/xcloud-5gs
HEAD    7df8ada9dcc0e232e63103f7f87186d37a472c1f
status  M src/upf/gtp-path.c
        ?? install.debug-backup/
```

Both preserved exactly. No revert, no reset, no rebuild, no reinstall, and no
network-function restart was performed in this phase.

---

## 7. Core-network process inventory

| NF | PID | Executable | SHA-256 (first 16) | Uptime | State |
|---|---|---|---|---|---|
| MME | 628194 | `install/bin/mmed` | `7c912d732b1d124e` | 1-20:37 | S (sleeping) |
| SGW-C | 628244 | `install/bin/sgwcd` | `72d83170dcd92703` | 1-20:37 | S |
| SGW-U | 628986 | `install/bin/sgwud` | `f5467086f91c0a8d` | 1-20:37 | S |
| SMF | 628289 | `install/bin/smfd` | `5f24c6c382699994` | 1-20:37 | S |
| UPF/PGW-U | 1022193 | `install/bin/upfd` | `94b4347913122ceb` | 18:10 | S |
| OCS | 634373 | `install/bin/ocsd` | `32c33edda7fffc33` | 1-20:31 | S |

Identical to the identities recorded at the start of the first-burst inventory record. No process was
restarted by the owner during the intervening development phase, so there is no
deliberate restart to document under section 1.3.

---

## 8. Fresh socket identity and drop baseline

| Role | Inode | Endpoint | `sk_rcvbuf` | rx queue | drops |
|---|---|---:|---:|---:|---:|
| **SGW-U GTP-U** | 2075947 | 10.10.0.139:2152 | 4,194,304 | 0 | **9** |
| PGW-U GTP-U | 3485631 | 127.0.0.7:2152 | 4,194,304 | 0 | 0 |
| SMF GTP-U | 2073119 | 127.0.0.4:2152 | 212,992 | 0 | 0 |

SGW-U data thread TID **628988** - same as the identity C2 was granted for.

### 8.1 60-second stability observation (section 1.4)

60 samples at 1 Hz, `/tmp/phase19-fhra/stability_60s.txt`, 2026-11-19T04:15:46Z
to 04:16:46Z:

```text
distinct SGW-U rows: 60 x rxq=0 drops=9 inode=2075947
distinct PGW-U rows: 60 x rxq=0 drops=0 inode=3485631
distinct SMF   rows: 60 x rxq=0 drops=0 inode=2073119
```

No counter moved in the observation window. The **9 is the historical
2026-11-18 event on a socket that has never been recreated**; it is not a
repaired counter and it is not a new loss. The work order (section 1.4) requires
old and new socket identities to be recorded separately; here they are the same
identity, so nothing was silently reset by a restart.

---

## 9. Fresh session inventory

| Source | Count |
|---|---:|
| SGW-U sessions | 1 |
| SMF `gtp2_sessions_active` / `pfcp_sessions_active` / `bearers_active` | 1 / 1 / 1 |
| UPF sessions | 1 |
| MME-UEs | 6 |

Unchanged from the end of the first-burst inventory record (7 -> 1 at 03:50:38Z, released by the owner's
own UEs). The single active bearer belongs to an owner UE: the campaign IMSI
460020000000400 has exactly one OCS record, the data-plane-less residual `;272`,
so nothing of the campaign is attached.

---

## 10. OCS budget and protected reserve

```text
data_total        274,877,906,944
data_used         139,498,575,114
data_reserved          10,485,760
data_available    135,368,846,070
invariant gap               0
```

```text
protected reserve                    120,000,000,000 B
headroom above the reserve            15,368,846,070 B
campaign hard ceiling (C3)             1,450,000,000 B
remaining after the campaign          13,918,846,070 B
```

The budget is sufficient with a wide margin. The 2^32 `data_used` anomaly is
unchanged and was not touched; `ocs_repair_operations` and `ocs_events` remain
empty for this IMSI. No OCS write was performed in this phase.

---

## 11. C1-C4 revalidation matrix

| Gate | Previous approval | Current revalidation |
|---|---|---|
| C1 | GRANTED | **PASS** - `ogstun` up at 10.45.0.1/16; `iperf 3.16`; `-b 225M -P 4 -t 10 -O 2` = 900 Mbps aggregate, 2 s pre-test + 10 s measured; no competing campaign process |
| C2 | GRANTED | **PASS** - target unchanged: PID 628986, data thread TID 628988, socket inode 2075947; no restart, so no renewed approval needed |
| C3 | GRANTED | **PASS** - headroom 15.37 GB against a 1.45 GB ceiling; reserve intact; invariant 0 |
| C4 | GRANTED | **PASS** - `;272` is still `active`, IMSI 460020000000400, APN `cmnet`, RG 1001, and it is the **only** active session for that IMSI, so a new attach supersedes exactly the approved session |
| S0 | DEFERRED | **BLOCKED** - owner declaration absent |

No scope changed, so no additional authorization would be needed. Execution is
blocked on S0 alone.

---

## 12. Sampler integrity and offline validation

Files verified present in `/tmp/phase19-fhra/` (not cleared by a reboot):

| File | SHA-256 (first 16) |
|---|---|
| `sampler.c` | `9054fb797a8985ec` |
| `sampler` | `f6e89f37b3b0d1d0` |
| `watch.sh` | `e40e79aab69ad09d` |
| `fingerprint.sh` | `88afc4f8e5f8b7c3` |
| `revalidate.sh` | `0b43f2fd7322105c` |

Integrity: `sampler.c` recompiled with `gcc -O2` produces a binary with the same
SHA-256 as the staged `sampler` (`f6e89f37b3b0d1d0...`), so the source and the
binary in the directory are the same artefact.

The four parsing fixes are still in the source: `/proc/net/udp` is read to EOF,
the drops field is an explicit `sscanf` field rather than a trailing token, the
`stat` parser splits on the last `)`, and sockets are matched by inode.
`smaps_rollup` remains outside the 200 Hz set.

### 12.1 Stop-rule re-validation (offline, test socket only)

```text
burst            339,075 pps / 3.90 Gbps for 0.3 s at an unread socket on 127.0.0.1
first alert      seq=120 ts=494579.235845 drops=749 delta=749 rxq=214272 majflt=0
abort            ABORT_SENT pid=<victim> at seq=120   (exactly one)
samples after    sampling continued to seq 998
```

The same-row capture of queue and fault counters, the one-shot SIGINT and the
continued post-abort sampling all behave as required. No live profiling was
performed for this validation.

---

## 13. Actual sampling frequency and missed-sample statistics

| Run | Samples | ok | missed | p50 | p99 | max |
|---|---:|---:|---:|---:|---:|---:|
| historical 10 s validation | 1,999 | 1,999 | 0 | 5.000 | 5.051 | 7.028 |
| stop-rule re-validation (under 339k pps host load) | 999 | 999 | **2** | 5.00 (row 120: 4.989) | - | - |

The 2 missed samples (0.2%) occurred while the host was also running the 339k pps
burst generator at ~100% of one core. That is the expected behaviour and is
recorded rather than hidden: **during the live experiment, missed samples must be
counted from the CSV interval column, not assumed to be zero.**

---

## 14. Observer overhead

Unchanged from the previous phase and re-measured only against isolated processes:

| Condition | Sampler CPU | % of one core |
|---|---:|---:|
| 10 s at 200 Hz, idle-ish host | 0.709 s | 7.09% |
| 3 x 5 s at 200 Hz | 0.31-0.43 s | 6.12-8.69% |
| stop-rule run under 339k pps load | 0.462 s | 9.25% |

Per-read costs (isolated benchmark): `stat` 4.6 us, `schedstat` 3.1 us,
`status` 8.1 us, `/proc/net/udp` 141.2 us, `pressure/memory` 4.3 us,
`smaps_rollup` 174.3 us (1 Hz only).

---

## 15. iperf3 exact command and timing

```text
iperf 3.16
-O, --omit N   perform pre-test for N seconds and omit the pre-test statistics
```

Command for the deferred run:

```bash
iperf3 -c 10.45.0.1 -P 4 -b 225M -t 10 -O 2
```

4 x 225 Mbps = 900 Mbps aggregate; 2 s pre-test + 10 s measured = 12 s transfer;
~1.35 GB application, ~1.44-1.45 GB charged at 1.068x. **Not executed.**

---

## 16. Live measurement timeline - NOT EXECUTED

No attach, no settle window, no traffic. Nothing is reconstructed.

---

## 17. SGW-U receive-queue and drops timeline - NO DATA

The only SGW-U data in this phase is the 60 s constant observation in section 8.1
(rxq 0, drops 9 throughout). No queue dynamics were produced because no traffic
was offered.

---

## 18. Page-fault timeline - NO DATA

The sampler was not run against the live SGW-U. No time-aligned minor/major fault
series exists for any traffic event. The historical lifetime totals (1,195 major
faults as of the first-burst inventory record) are deliberately not reused as evidence.

---

## 19. Scheduler runtime/wait timeline - NO DATA

Same as section 18, for the same reason.

---

## 20. eNB offered-rate proxy and limitations

No eNB was launched, so nothing was measured. The methodology stands as recorded
in the first-burst inventory record section 14 and is repeated here so the deferred run does not
improvise:

- `/proc/<enb-pid>/io` `syscw` and `wchar` are the only read-only proxies;
- they count write syscalls and bytes, including log writes and downlink ACK
  traffic, so they are an **upper bound**, not a GTP-U packet counter;
- a log-write baseline must be captured before the run and subtracted;
- if the proxy cannot show a spike above 300,000 pps with sufficient evidence,
  the sender-burst hypothesis stays inconclusive; exact uplink G-PDU PPS must not
  be claimed from it.

---

## 21. OCS before/after reconciliation - NO CHANGE

Balance, invariant and `;272` are byte-identical to section 10 because nothing
was consumed. `;272` remains `active` at 136,324,147 B with its 10 MiB
reservation and its five-minute CCR-U heartbeat. It was not force-closed.

---

## 22. Owner-session before/after reconciliation - NO CHANGE

| Source | Before | After |
|---|---:|---:|
| SGW-U sessions | 1 | 1 |
| SMF sessions | 1 | 1 |
| UPF sessions | 1 | 1 |
| Bearers | 1 | 1 |
| MME-UEs | 6 | 6 |

No session was created, detached, deleted or modified by this phase.

---

## 23. Root-cause classification

**`SGWU_ROOT_CAUSE_NOT_ESTABLISHED`.**

The blocking condition is procedural, not technical: the measurement that would
separate page-in stall, scheduler stall and sender burst did not run. Nothing in
this phase changes the standing conclusion of the first-burst inventory record, and the historical
nine-drop event is preserved untouched as a 2026-11-18 observation on socket
inode 2075947.

---

## 24. Rollback verification

| Item | State |
|---|---|
| EPC processes | unchanged (628194 / 628244 / 628289 / 628986 / 1022193 / 634373), none restarted |
| SGW-U socket | inode 2075947, rb4194304, rxq 0, drops 9 |
| PGW-U / SMF sockets | inode 3485631 / 2073119, drops 0 / 0 |
| Test processes | none left; `victim` killed, no `lte-enb`/`lte-ue`/`iperf3` |
| RANWeave worktree | clean at `53d23ff` |
| Open5GS worktree | `M src/upf/gtp-path.c`, `?? install.debug-backup/` - preserved |
| OCS | no writes |
| Historical baseline | `/tmp/phase19-fhra/baseline_s0.txt` preserved; the new one is `baseline_s0_current.txt` |

The two baselines differ only in volatile host counters (`MemAvailable`,
`SwapFree`, `pswpin`, `pswpout`, `load1`); every identity, inode, counter and
session field is identical, which is itself the evidence that no development
deployment touched the core network.

---

## 25. Unresolved evidence and limitations

1. **The S0 declaration is missing** - the single blocking item. It cannot be
   produced by any amount of read-only checking.
2. **No new development evidence exists.** If the owner intends a different final
   commit than `53d23ff`, that commit, its build and its CI run do not exist yet
   in this environment.
3. **The historical nine drops are still unexplained.** The discriminating
   measurement has been ready since the first-burst inventory record and has still never run.
4. **Missed samples rise under load** (2 of 999 at 339k pps host load). The live
   run must report its own missed count rather than assume zero.
5. **The eNB offered-rate proxy remains an upper bound**, so a sender-burst
   attribution may still be inconclusive even after a successful run.
6. **The 2^32 OCS anomaly is untouched** and remains unexplained.
7. **The pre-C2 deviation record stands unchanged** in the first-burst inventory record, as
   the work order requires; it was not reclassified when C2 was granted, and it
   has not been edited in that report.

---

## 26. Final engineering decision

**`BLOCKED_GATE_S0_OWNER_DECLARATION`.**

Engineering acceptance and root-cause acceptance are separate, and neither is
granted here. The phase is complete and defensible as a *preflight*: the
repository and build are pinned, the core network is demonstrated stable for
60 s, the socket identity and counters are re-read rather than assumed, C1-C4 all
survive revalidation with no scope change, and the sampler is proven intact and
capable of enforcing the stop rule.

What is missing is one sentence from the owner. Substituting the green CI run, the
clean worktree or the unchanged PIDs for that sentence is exactly what section 1.1
forbids, and it would convert a controlled experiment into an unauthorized one.

---

## 27. Recommended next phase

**the live SGW-U first-burst attribution — the same work order, with the declaration present.**

The only new input needed is the owner's explicit S0 declaration covering the
five statements in section 1.1, including that the final development commit and
binaries are `53d23ff` with `build/lte-enb` = `fddc11f6...` and
`build/lte-ue` = `204c8ce0...` (or that a new commit and build supersede them,
with its own green five-job CI).

On that input the phase is mechanical: re-run `revalidate.sh` against
`baseline_s0_current.txt`, confirm the diff contains only expected drift, then
execute exactly one run - 4 streams at 225 Mbps, 2 s pre-test, 10 s measured,
abort on the first new SGW-U drop, no retry, no restart, no socket change.

If instead the owner intends a different final commit, that commit must complete
the five-job CI first, because S0 requires the *final* SHA to be green, not the
previous one.

No performance optimization and no an earlier phase work was started.
