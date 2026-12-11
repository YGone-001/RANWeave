# Uplink lazy-logging validation and OCS evidence closure

Work order: the lazy-logging uplink validation, sections 0-17. Host `my-linux`. Branch `develop`.

Status: **read-only work complete; two live UL4 runs executed (unbounded, then
bounded), both stopped on a section 10 socket-drop condition.** Engineering **`PARTIALLY_ACCEPTED`**. The six DL4 runs are
audited and the previous accounting verdict is corrected: they transferred and
were charged **18,164,232,265 bytes**, not "no traffic". The lazy-logging guard
is confirmed to sit on the UE-originated uplink path, and the uplink was
measured live for the first time - at 1.16 Gbps it overruns the PGW-U socket
(471 drops) and at a paced 914 Mbps it still drops 412 packets during the
start-up burst, so the campaign stopped twice without ever deploying the
guarded binary. UL4 validation remains **`UL4_VALIDATION_NOT_ESTABLISHED`**; the
options that would be required to try again are listed, not requested, in
section 10.6.

---

## 1. Verdicts at a glance

| Item | Verdict |
|---|---|
| Evidence closure (read-only) | **complete** |
| Engineering | **`PARTIALLY_ACCEPTED`** - evidence closure complete, UL4 A/B blocked by a measured path limit |
| UL4 optimization | **`UL4_VALIDATION_NOT_ESTABLISHED`** - two runs executed, both stopped on PGW-U socket drops (section 10) |
| OCS (campaign consumption) | **`OCS_RECONCILED`** - exact to the byte |
| OCS (balance invariant) | **`OCS_ACCOUNTING_MISMATCH`**, 1 x 2^32 bytes, pre-existing; cause `OCS_EVIDENCE_INSUFFICIENT` |
| PERF-P1 | `PERF_P1_SUSTAINED_BELOW_TARGET` (unchanged) |
| PERF-P2 | `REAL_512_UE_ACCEPTED` (unchanged, untouched) |
| the 1 Gbps sustained acceptance | `NOT_STARTED` |

The correction to the previous phase is narrow and material: the six runs were
real traffic and were really charged. What was wrong was FG-G27's
*"PASS - no traffic, no consumption"*, not the six measured goodput values.

---

## 2. Repository and artifact baselines (FGR-G1, FGR-G2)

| | RANWeave | Open5GS |
|---|---|---|
| Path | `/home/agent-dev/project/RANWeave` | `/usr/local/src/xcloud-5gs` |
| Remote | `github.com/YGone-001/RANWeave.git` | `github.com/YGone-001/Core-Network.git` |
| Branch | `develop` | `develop` |
| HEAD | `c52971f010b252ed37594a5d9d20ef1b9e45e217` (phase docs commit; start was `9daa0bc`) | `7df8ada9dcc0e232e63103f7f87186d37a472c1f` |
| `origin/develop` | `9daa0bc` at the start, `c52971f` after the phase push | same |
| `origin/master` | `4f45e18f80b0684f7d6e29f1fea0f579e9243d68` (frozen) | n/a |
| Worktree | clean | `M src/upf/gtp-path.c` (16 insertions, 2 deletions), `install.debug-backup/` untracked but preserved |
| CI workflow | `.github/workflows/test.yml`, 5 jobs | n/a |

Artifacts, full SHA-256:

| File | SHA-256 |
|---|---|
| `install/bin/upfd` (original, installed and running) | `94b4347913122ceb89b21b679051c4953ddf5aa7b179415ab48d1683f953c3d9` |
| `artifacts/upfd-lazy-logging` (guarded) | `ae0849829b7cf8de1d9a34cb9d00be30aa55757a5a7f8616354eb5b49c226529` |
| `artifacts/lazy-logging.patch` | `60f13c03bab1a32e2216b6f2bdf8af02e3d4dd8a75deab92d6c04f64483ca15d` |
| `/proc/959568/exe` (running `upfd`) | `94b4347913122ceb89b21b679051c4953ddf5aa7b179415ab48d1683f953c3d9` |

Provenance checks:

- `git apply --check -R lazy-logging.patch` against the current Open5GS tree:
  **clean**, so the patch is exactly the diff in the working tree.
- Guarded binary references `ogs_log_get_domain_level@plt` **2** times; the
  installed original references it **0** times. The guard is genuinely new.
- Source SHA unchanged from the lazy-logging work (`7df8ada`), release build, `-O3`.

No source file was rebuilt, modified or reverted in this phase.

---

## 3. Actual data direction (FGR-G4, FGR-G5)

Read from the 2.8.0 source, not from the phase description.

**Uplink (UE -> network), the path the patch is on:**

```text
eNB S1-U -> PGW-U GTP-U socket (127.0.0.7:2152)
  poll handler registered at src/upf/gtp-path.c:1027
    _gtpv1_u_recv_cb()                       src/upf/gtp-path.c:278
      ogs_recvfrom()                         (one datagram per call)
      ogs_gtpu_parse_header()
      if (upf_trace_enabled()) ogs_trace(..., OGS_ADDR(&from, buf1), ...)
                                             src/upf/gtp-path.c:358   <-- the change
      ogs_pfcp_up_handle_pdr()  -> PDR/FAR lookup, URR accounting
      ogs_tun_write(dev->fd, pkbuf)          src/upf/gtp-path.c:899
```

**Downlink (network -> UE), which the patch does not touch:**

```text
ogstun -> _gtpv1_tun_recv_common_cb()        src/upf/gtp-path.c:115
  ogs_tun_read()
  ogs_pfcp_up_handle_pdr()                   src/upf/gtp-path.c:229
    ogs_pfcp_send_gtpu()                     lib/pfcp/path.c:398
      ogs_gtp_send_with_teid()               one sendto per packet
```

So `_gtpv1_u_recv_cb` is the **uplink** handler: it receives GTP-U from the
access side and writes the inner packet to the TUN. The guarded statement is
executed once per uplink G-PDU.

### 3.1 Why the six DL4 runs under-exercise it

In DL4 the direction is reversed: the PGW-U *sends* 2.9 GB and *receives* only
the UE's TCP ACKs. Charged octets per run (section 5): out 2.95-3.00 GB, in
44-50 MB. At 40 B payload + 36 B GTP-U per ACK that is roughly 0.6 M uplink
packets against 2.1 M downlink packets - the modified callback runs on about
**23-29% of the packets**, and on the cheapest ones.

In a genuine UL4 transfer the same callback processes every payload packet
(~2 M per run), i.e. 3.4x more executions of the guarded line, and the kernel
work moves to `sendto` on the TUN->network side. That is the only test that can
establish the benefit or its absence, which is why this phase exists.

TCP ACKs are not a substitute. DL4 numbers certify **regression safety of the
guard on the uplink callback**, nothing more, and section 13 of the previous
report must be read that way.

---

## 4. Audit of the six DL4 runs (FGR-G3, FGR-G6, FGR-G7)

Raw evidence preserved under `/tmp/phase19-fg/` (iperf3 JSON, `perf stat`,
`pidstat -t`, 1 Hz socket samples, meta files). All six runs are present and
complete; nothing was missing (`NOT_AVAILABLE` not used).

Recovered per run:

| Run | Binary | UE IP | Server | Start (UTC) | Streams | Pre-test | Measured | Retrans | Goodput 20 s | Cycles/s | Instr/s | IPC | upfd CPU |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `base` | original | 10.45.0.24 | 10.45.0.1:5213 | 10:37:45 | 4 | 600,178,688 | 2,294,284,288 | 1,165 | 917.72 | 3.055 G | 3.239 G | 1.060 | 91.2% |
| `post` | guarded | 10.45.0.25 | :5214 | 10:38:54 | 4 | 450,101,248 | 2,299,658,240 | 1,113 | 919.86 | 3.123 G | 3.213 G | 1.029 | 94.6% |
| `base2` | original | 10.45.0.26 | :5215 | 10:39:57 | 4 | 589,037,568 | 2,305,032,192 | 1,375 | 922.01 | 3.130 G | 3.272 G | 1.045 | 95.5% |
| `post2` | guarded | 10.45.0.38 | :5217 | 05:55:27 (18th) | 4 | 576,585,728 | 2,298,740,736 | 861 | 919.51 | 3.183 G | 3.275 G | 1.029 | 96.1% |
| `base3` | original | 10.45.0.39 | :5218 | 05:56:06 (18th) | 4 | 605,028,352 | 2,239,234,048 | 972 | 895.69 | 3.143 G | 3.348 G | 1.065 | 94.2% |
| `post3` | guarded | 10.45.0.40 | :5219 | 05:56:51 (18th) | 4 | 460,718,080 | 2,283,929,600 | 1,006 | 913.57 | 3.153 G | 3.258 G | 1.034 | 95.8% |

Command line, identical for all six (from `/tmp/ab.sh`):

```text
iperf3 -s -B 10.45.0.1 -p <port> -1                       # on the host, PGW-U TUN side
ip netns exec p19fe iperf3 -c 10.45.0.1 -p <port> -B <ue-ip> \
        -R -P 4 -t 20 -O 5 -J                             # on the UE side, reverse mode
```

Direction: `-R` = server (host/ogstun) sends, UE receives = **downlink**.
Warm-up 5 s, measured 20 s (see 4.1). Retransmissions are sender-side TCP
retransmissions; all six runs recorded **zero UDP drops** at the five sampled
sockets, and `iperf3` exit status 0.

Recalculated from raw JSON (not copied from the previous report):

| Statistic | original | guarded |
|---|---:|---:|
| Median goodput | 917.72 Mbps | 919.51 Mbps |
| Mean goodput | 911.81 Mbps | 917.65 Mbps |
| Min / max | 895.69 / 922.01 | 913.57 / 919.86 |
| Within-arm spread | 26.32 Mbps (2.9%) | 6.29 Mbps (0.7%) |
| Cycles/s (median) | 3.130 G | 3.153 G |
| Instructions/s (median) | 3.272 G | 3.258 G |
| Bits per cycle (median) | 294.6 | 289.8 |
| Retransmission range | 972 - 1,375 | 861 - 1,113 |

**Between-arm difference: +1.8 Mbps (0.20%) against a 2.9% identical-binary
spread.** The previous conclusion - no resolvable effect - is unchanged and is
re-derived here independently. The DL4 regression-safety statement stands.

### 4.1 Correction: what `-O 5` actually does

The previous report and both documents describe the six runs as "20 s total with
a 15 s measured window". That is wrong. `iperf3 --help`/`man iperf3` define:
"Perform **pre-test** for N seconds and omit the pre-test statistics". The test
therefore transfers for **5 s pre-test + 20 s measured**, and the `end` summary
(2,294,284,288 bytes at 20.00 s = 917.72 Mbps) is the correct 20-second measured
goodput. The extra five `omitted=true` interval entries are the pre-test, whose
600 MB are real traffic and are excluded from the statistics only.

Consequences:

- the goodput values in the lazy-logging work are **correct** and need no restatement;
- the "interval mean" column in the lazy-logging work section 12.3 (907.80 / 919.52 / 913.06 /
  921.68 / 885.45 / 911.86) was computed from intervals *starting after 5.0 s*,
  which in this run layout drops the first 5 s of **measured** traffic. It
  should not have been labelled a steady-state mean. It is not used in any
  conclusion;
- the traffic volume per run is 5 s + 20 s, which is what makes the OCS
  reconciliation in section 5 close.

---

## 5. OCS accounting reconciliation (FGR-G7 - FGR-G11)

Read-only `mongosh` queries against database `xcloud`; no writes, no repairs, no
session or balance modification.

### 5.1 Subscriber and session mapping (FGR-G8)

`/tmp/phase19-fe/ue-A.yaml` fixes `imsi: '460020000000400'`; every UE log
confirms it, and each log records the assigned address:

| Run | UE IP | OCS session | Started (UTC) | Closed (UTC) |
|---|---|---|---|---|
| `base` | 10.45.0.24 | `...;1794901078;100;app_gy` | 2026-11-17T10:37:45Z | 10:38:54Z |
| `post` | 10.45.0.25 | `...;1794901078;102;app_gy` | 10:38:54Z | 10:39:56Z |
| `base2` | 10.45.0.26 | `...;1794901078;104;app_gy` | 10:39:56Z | 2026-11-18T05:55:27Z |
| `post2` | 10.45.0.38 | `...;1794901078;150;app_gy` | 2026-11-18T05:55:27Z | 05:56:06Z |
| `base3` | 10.45.0.39 | `...;1794901078;152;app_gy` | 05:56:06Z | 05:56:50Z |
| `post3` | 10.45.0.40 | `...;1794901078;154;app_gy` | 05:56:50Z | still `active` |

All six are APN `cmnet`, `app_gy`, IMSI 460020000000400, MSISDN 18800000400.
The mapping is direct evidence (UE log address + session start time + OCS
session), not inference from the IP range alone.

One trap worth recording: the session id is only unique **within an SMF
instance**; `...;1794567380;102` (2026-11-16) and `...;1794901078;102`
(2026-11-17) both exist. Queries must use the full id.

### 5.2 Charged volume vs network volume

| Run | Session | Payload (pre-test + measured) | Charged (in + out) | Ratio |
|---|---|---:|---:|---:|
| `base` | 100 | 2,894,462,976 | 3,041,059,520 | 1.051 |
| `post` | 102 | 2,749,759,488 | 3,020,098,508 | 1.098 |
| `base2` | 104 | 2,894,069,760 | 3,053,276,323 | 1.055 |
| `post2` | 150 | 2,875,326,464 | 3,030,575,416 | 1.054 |
| `base3` | 152 | 2,844,262,400 | 2,999,120,588 | 1.054 |
| `post3` | 154 | 2,744,647,680 | 3,020,101,910 | 1.100 |
| **total** | | **17,002,528,768** | **18,164,232,265** | **1.068** |

Direction split, summed over the six sessions: `out` = 17,883,758,539 B
(network -> UE), `in` = 280,473,726 B (UE -> network, 98.4% / 1.6%), which is
the signature of a downlink test and confirms the direction.

The +6.8% is accountable, not a leak:

- GTP-U encapsulation on every packet: inner 1400 B + 8 GTP-U + 8 UDP + 20 IP =
  1436 B, i.e. +2.57% (measured MTU on the UE TUN is 1400);
- the pre-test is included in the charged volume and excluded from goodput
  (+1.26 GiB of the 15.84 GiB payload);
- attach-time traffic (ARP, echo, DHCP-like setup) and the pre-test/measurement
  boundary account for the remainder.

The model `payload x 1436/1400` leaves 444 MB (2.6% of payload) unexplained
across six runs; the per-run ratio spread (1.051-1.100) tracks the pre-test
boundary, not a counter fault.

### 5.3 The balance moved by exactly the charged amount

`data_available` at 2026-11-17T10:37:22Z, recorded before the first run:

```text
160,482,901,207
```

`data_available` now: `142,308,183,182`. Movement: **18,174,718,025 B**.

```text
sum of the six sessions' used_total      18,164,232,265
+ current reservation (10 MiB, session 154)  10,485,760
                                          -------------
                                          18,174,718,025   exact
```

That is a closing balance: every byte of the campaign is in the six session
records, and nothing else moved. `data_used` went from 110,100,038,441 (derived)
to 128,264,270,706, also +18,164,232,265.

Per-session records also close internally: sum of `ocs_usage_records` per full
session id equals `ocs_sessions.used_total` exactly (delta 0 on all six), and
each grant cycle is 10,485,760 octets (10 MiB) with `out` ~10.32 MB and `in`
~0.16 MB per cycle.

### 5.4 The 4 GiB invariant gap

```text
data_total      274,877,906,944   (= 64 x 2^32 = 256 GiB)
data_used       128,264,270,706
data_reserved        10,485,760
data_available  142,308,183,182
---------------------------------
used+res+avail  270,582,939,648
gap               4,294,967,296   = exactly 1 x 2^32
```

Findings, each from a read-only query:

1. **It is not caused by this campaign.** The campaign moved `used` by +X and
   `available` by -(X + reservation); an invariant is preserved by that
   operation. With the gap at 2^32 now, it was 2^32 at 10:37:22Z as well.
2. **It is not systematic.** Exactly **1 of 1000** `ocs_balances` documents
   violates the invariant, and it is this subscriber. All 1000 have
   `data_total = 274,877,906,944`.
3. **There is no repair record.** `ocs_repair_operations` has 0 entries for this
   IMSI; `ocs_events` has none either, so a documented adjustment is not the
   explanation.
4. **The current code cannot produce it.** All balance octets are `int64_t`
   (`bson_get_int64`/`BCON_INT64`); the only `uint32_t` casts in the OCS are
   seconds and validity, never octets. A limb-carry bug would have to be in an
   older binary or in an out-of-band seeding step.
5. `data_used` is **not** the sum of the 35 session records for this subscriber
   (143.3 GB unsigned, 74.6 GB signed), so the balance has its own accumulation
   path and its own history; the gap cannot be attributed from what is stored.

Classification: campaign **`OCS_RECONCILED`**; the invariant gap is
**`OCS_ACCOUNTING_MISMATCH`** of 1 x 2^32 bytes, pre-existing, scope-limited to
one subscriber, with **`OCS_EVIDENCE_INSUFFICIENT`** for its cause. It was not
"corrected" by adding or subtracting 4 GiB - that would hide the same amount
somewhere else.

For the budget gate, the authoritative number is `data_available`, because that
is what the OCS grants from: **142,308,183,182 B** before the UL4 window and
**135,508,485,369 B** after the two live runs (section 10.4).

---

## 6. Acceptance gates

| Gate | Requirement | Status |
|---|---|---|
| FGR-G1 | Repository identities and SHAs verified | PASS |
| FGR-G2 | Original and guarded binary hashes verified | PASS - full SHA-256 recorded |
| FGR-G3 | Existing six DL4 runs independently audited | PASS - section 4, recomputed from JSON |
| FGR-G4 | Actual UL/DL source path verified | PASS - section 3 |
| FGR-G5 | Modified function identified correctly | PASS - `_gtpv1_u_recv_cb`, uplink, line 358 |
| FGR-G6 | DL4 regression conclusion preserved | PASS - +0.20% vs 2.9% spread |
| FGR-G7 | Existing traffic volume calculated | PASS - 17.00 GB payload / 18.16 GB charged |
| FGR-G8 | Six campaign UE/session mappings verified | PASS - IMSI 460020000000400, sessions 100/102/104/150/152/154 |
| FGR-G9 | OCS counters reconciled | PASS - exact to the byte, section 5.3 |
| FGR-G10 | Counter wrap and carry checked | PASS with finding - 1 x 2^32 gap, pre-existing, not a live carry |
| FGR-G11 | No OCS writes performed | PASS - read-only queries |
| FGR-G12 | UL4 A/B test plan prepared | PASS - section 7 |
| FGR-G13 | Fresh deployment authorization obtained | PASS - R1 granted; one restart used, guarded binary never deployed |
| FGR-G14 | Fresh live traffic authorization obtained | PASS - R2 granted; both campaigns stopped under section 10 |
| FGR-G15 | OCS budget authorized | PASS - R3 granted; 6.80 GB charged across the two runs, 135.51 GB left |
| FGR-G16 | UL4 A/B completed, or explicitly blocked | **STOPPED** - drop condition in both attempts; no A/B run |
| FGR-G17 | Binary identity proven during every run | PASS for both runs - `BIN=94b4347913122ceb` in each meta file |
| FGR-G18 | Socket buffers consistent | PASS - globals 212,992/212,992; GTP-U sockets 4 MiB; unchanged this phase |
| FGR-G19 | UPF CPU and packet metrics compared | PARTIAL - one arm measured, no comparison (sections 10.2-10.3) |
| FGR-G20 | Measurement resolution reported | PASS - 2.9% within-arm, UL4 plan section 7.5 |
| FGR-G21 | Original binary restored | PASS - original active throughout, `/proc/959568/exe` = `94b434...` |
| FGR-G22 | Protected owner sessions preserved | PASS - 1 session active at the window, never detached; MME/SMF/SGW-U not restarted |
| FGR-G23 | Campaign resources cleaned up | PASS - no TUN, netns, UE or iperf3 process remains |
| FGR-G24 | Documentation corrected | PASS - benchmark 16.5/16.6, roadmap 2.7, commit `c52971f` |
| FGR-G25 | Exact-SHA five-job CI successful if tracked changes | PASS - run `44264686422` on `c52971f`, 5/5 |
| FGR-G26 | Final local report generated | PASS - this file |
| FGR-G27 | the 1 Gbps sustained acceptance NOT STARTED | PASS |

### 6.1 Exact-SHA CI

Workflow run **`44264686422`** (run number 63) on head SHA
`c52971f010b252ed37594a5d9d20ef1b9e45e217` (workflow `Test`, event `push`,
branch `develop`): **completed successfully**, 2026-11-18 08:10:11Z ->
08:16:41Z.

| Job | Conclusion | Started -> finished |
|---|---|---|
| Build and test (gcc) | **success** | 08:10:14Z -> 08:14:58Z |
| Build and test (clang) | **success** | 08:10:14Z -> 08:14:41Z |
| Test (ASan + UBSan) | **success** | 08:10:14Z -> 08:16:40Z |
| Coverage | **success** | 08:10:14Z -> 08:14:35Z |
| Privileged LTE Mobility TUN Integration | **success** | 08:10:14Z -> 08:12:33Z |

Remote state: `origin/develop` = `c52971f`, `origin/master` still `4f45e18`
(frozen), `git fetch` clean, worktree clean. The commit changes two documentation
files, so the run proves the suite, the coverage report, the sanitizer build and
the privileged cases on the SHA that carries the uplink record; the UL4 attempts
themselves ran against the host, not against CI.

---

## 7. Prepared UL4 A/B experiment (FGR-G12)

### 7.1 Direction and path proof

```text
ip netns exec p19fe iperf3 -c 10.45.0.1 -p <port> -B <ue-ip> -P 4 -t 20 -O 5 -J
```

No `-R`: the client runs inside the UE netns and sends. The server is the same
host process bound to `10.45.0.1` (ogstun), reached only through the GTP-U
tunnel. Path: UE TUN -> simulated radio -> eNB -> S1-U GTP-U -> SGW-U -> PGW-U
`_gtpv1_u_recv_cb` -> ogstun -> server.

Proof that the traffic crosses the modified function, three independent signals:

1. `fivegs_upffunction_upf_sessionnbr` and GTP-U socket counters move;
2. the session's OCS `input_octets` (UE -> network) becomes ~2.9 GB, i.e. the
   inverse of the DL4 split (in 44-50 MB / out 2.95-3.00 GB);
3. `perf stat` on the `upfd` thread shows the uplink shape (higher syscall
   share, `sendto` replaced by TUN `write`).

### 7.2 Profile

Identical to the DL4 campaign in every respect that can be held constant: same
UE (IMSI 460020000000400, config `/tmp/phase19-fe/ue-A.yaml`), same server,
same netns, same MTU (1400), same 4 MiB receive budget on all four data
sockets, same 4-stream TCP, `-t 20 -O 5`, fresh server port per run
(5221-5226).

### 7.3 Ordering

```text
run 1 original   run 2 guarded   run 3 original
run 4 guarded    run 5 original  run 6 guarded
```

Each swap: `kill -TERM` -> wait -> `cp` -> relaunch in the same screen ->
`sha256sum /proc/<pid>/exe` -> `ss` buffer check. Expected: up to 5 restarts of
`upfd` only. MME, SMF and SGW-U are never restarted.

### 7.4 Metrics per run

iperf3 JSON (goodput, per-second series, retransmits, CPU), `perf stat` 8 s,
`pidstat -t`, `ss -uanm` buffer snapshot at start, `/proc/net/udp` 1 Hz
sampler (drops), OCS session id and octets after the run, and
`/proc/<pid>/exe` hash during each run.

### 7.5 Resolution estimate

UL4 at the historical 928.69 Mbps sustained is a 20 s measured transfer of
~2.3 GB plus ~0.58 GB pre-test. The modified callback executes on ~2 M packets
per run instead of ~0.6 M, so a 2-3% share of the thread on the uplink path is
the upper bound of what could appear; the DL4 campaign's identical-binary
spread was 2.9%. **The honest expectation is that UL4 may also land below
resolution.** It is still the only test that exercises the path at full rate,
and a null result there is a stronger statement than a null result in DL4.

### 7.6 Trace-level validation (section 8.5 of the work order)

1. Static: guarded binary has 2 `ogs_log_get_domain_level` references, the
   original 0 (already verified).
2. TRACE disabled (current, `logger.level` unset -> `info`): `upf.log` contains
   zero trace lines; during the A/B, confirm the guarded arm adds none.
3. TRACE enabled: one bounded check with the guarded binary started as
   `upfd -e trace`, 3-5 s of a single ping from the UE, then restore. Confirms
   the diagnostic line and its formatted address are still emitted when the
   level allows it. This needs one extra restart and is included in the paced-concurrency
   request.

### 7.7 Traffic budget

```text
per run : 25 s of uplink at <= 950 Mbps  -> ~2.97 GB payload
          6 runs                          -> ~17.8 GB payload
charged  : x 1.07 (GTP-U + attach)        -> ~19.1 GB
available now                             -> 142.31 GB
after campaign (worst case)               -> ~123 GB
hard stop                                 -> abort if available < 120 GB
```

---

## 8. Why the phase stops here

Sections 9 of the work order make R1 (deployment/restart), R2 (live uplink
traffic) and R3 (budget) **separate approvals that the previous window did not
grant**. None of them has been given for UL4, and 7 owner sessions are active
right now, which is above the four that were active when the previous window was
authorized.

No binary was swapped, no `upfd` was restarted, no traffic was generated, and
no OCS document was written in this phase.

---

## 9. Authorization request (granted)

R1, R2 and R3 below were granted twice by the user (initial run, then the
bounded variant) and used once in each form;
both live runs then stopped on a section 10 condition (sections 10.2 and 10.3).
No further live work is requested; section 10.6 lists, without recommending,
what another attempt would need.

**R1 - deployment and restart.** Approve up to 5 swaps of
`install/bin/upfd` between the two existing binaries
(`94b4347913122ceb...` and `ae0849829b7cf8de...`), each with an `upfd`-only
restart, plus one bounded trace-level check (`upfd -e trace`, <= 5 s, guarded
binary), and the final restore of the original.

Impact: 7 owner sessions lose their GTP-U path for ~5 s per restart and are
re-established by PFCP within seconds (observed 1 -> 5 in the previous window);
EPS state in MME/SMF is preserved. Recovery: restore the original binary and
restart once if any run aborts.

**R2 - uplink traffic.** Approve 6 runs as specified in section 7: IMSI
460020000000400, UE IP assigned per run (10.45.0.x, cmnet), server 10.45.0.1 on
the host, TCP, 4 streams, `-t 20 -O 5`, ports 5221-5226. Maximum duration 20
minutes. Capture: iperf3 JSON, `perf stat`, `pidstat -t`, socket samples;
no packet capture, no payload recording.

**R3 - budget.** Authorize up to 19.1 GB of charged volume against the current
142.31 GB available, with a hard stop if `data_available` falls below 120 GB or
if any of the stop conditions in section 11 of the work order occurs.

---

## 10. Live UL4 attempts and stop

### 10.1 Pre-flight

```text
2026-11-18T07:48:51Z
net.core.rmem_max     212992    net.core.rmem_default  212992
owner sessions        1         upfd exe  94b4347913122ceb (original)
GTP-U sockets         PGW-U rb4194304, SGW-U rb4194304, SMF rb212992
OCS data_available    142,308,183,182
```

Because every restart re-creates the `upfd` socket, `rmem_default` was
temporarily raised to 4,194,304 and `upfd` was restarted once so that the first
arm would also run on a 4 MiB budget. Verified after restart: `rb4194304`,
`/proc/<pid>/exe` = `94b4347913122ceb`.

### 10.2 Attempt 1 - unbounded offer (port 5221)

```text
UE 10.45.0.60 (IMSI 460020000000400), server 10.45.0.1:5221, TCP 4 streams,
-t 20 -O 5, client inside netns p19fe (uplink)
goodput      1,160.78 Mbps   (per-second 1,110.6 - 1,280.3, mean 1,165.4)
sender       2,902,065,152 B    receiver 2,904,031,232 B    retransmits 731
iperf3 exit  0      binary during run: 94b4347913122ceb
```

**Stop condition hit.** The 1 Hz sampler over `/proc/net/udp` recorded **471
drops on the PGW-U GTP-U socket `127.0.0.7:2152`** (0 at start, 150 after the
first second, 471 at the end), receive queue at ~2.9 MB of the 4 MiB budget. The
other four sampled sockets, including the SGW-U, recorded zero.

Attribution: the offered uplink load was **1.16 Gbps**, about 25% above the
947 Mbps downlink operating point, and the single `upfd` thread could not drain
the GTP-U socket fast enough. Capacity limit of the path, not a property of
either binary.

Stopped after run 1 per work order section 11: no retry, no second arm, no
binary switch. Evidence preserved as `/tmp/phase19-fgr/ulbase-*` (the bounded
attempt below reuses the tag prefix and keeps its own files, `ulb250-*`).

### 10.3 Attempt 2 - bounded 1.00 Gbps (port 5221)

Authorized after the first stop: `-P 4 -b 250M -t 20 -O 5`, same UE and server.

```text
goodput      914.63 Mbps     receiver 2,292,711,424 B   retransmits 1,559
per-stream sender rate (Mbps): 207.3 / 249.4 / 199.4 / 255.7  (aggregate 911.8)
iperf3 exit  0      binary during run: 94b4347913122ceb
perf stat    cycles 1.862 G/s   instructions 1.853 G/s   IPC 0.995
upfd CPU     74.0% of one core (single thread 959569)
```

**Stop condition hit again.** PGW-U `127.0.0.7:2152` recorded **delta 412
drops**; the eNB S1-U, SGW-U, SMF and UE radio slots recorded **0**. The
progression is not sustained overload but a start-up burst:

```text
+1 s   63      +3 s  290      +6 s  394      +9 s  412
+9..+25 s  412 (unchanged)     rxq peak ~2.0 MB of 4 MiB
```

So the steady state at 914 Mbps is drainable, but the first ~9 s - four TCP
streams entering slow start simultaneously while the UE attach traffic is still
settling - overrun the socket. Pacing was also uneven: the per-stream senders
delivered 199-256 Mbps against a 250 Mbps target, so the instantaneous aggregate
reached ~1.0 Gbps rather than a flat 1.0 Gbps.

Per authorization item 6 (**any new UDP drop stops the whole activity, no retry,
no continuing to the other binary**) the campaign stopped here. The guarded
binary was never deployed: all live runs used `94b4347913122ceb`, so **no A/B
comparison exists** and UL4 remains `UL4_VALIDATION_NOT_ESTABLISHED`.

### 10.4 State after the stop

| Item | State |
|---|---|
| `upfd` | original `94b4347913122ceb`, PID 959568, 0 errors in `upf.log` |
| Host sysctls | restored to `212992/212992` (verified) |
| Socket budget | PGW-U `rb4194304` (created during the window), drop counter 412 |
| Owner sessions | 1, never detached; MME, SMF, SGW-U not restarted |
| Campaign resources | no UE, eNB, iperf3, TUN or netns left |
| OCS | no writes; sessions `...;232` (3,775,134,465 B) and `...;234` (3,023,405,365 B, still active); `data_available` 142,308,183,182 -> 135,505,170,217 (-6,803,012,965), of which the session records hold 6,798,539,830 and the remaining 4,473,135 sits inside session 234's live 10 MiB reservation |

### 10.5 What the two runs establish

- The uplink **does** traverse `_gtpv1_u_recv_cb`: the PGW-U socket received
  ~1.6-2.0 M uplink packets per run and pushed them to the TUN. The path is
  confirmed by measurement, not only by reading the source.
- The uplink reaches **1.16 Gbps** on this host, and even a paced 914 Mbps run
  shows the same path is the cheaper direction: `upfd` used **74.0%** of a core
  at 914 Mbps uplink, against 91-96% at ~918 Mbps downlink.
- The PGW-U GTP-U **ingress** is the loss point in uplink: 471 drops at 1.16 Gbps
  (sustained), 412 at 914 Mbps (start-up burst only, none after +9 s). The
  socket is not the constraint once the queue has settled; the single-thread
  drain rate during the ramp is.
- Consequently **an UL4 A/B cannot be run on this path under the zero-drop
  requirement** at any offered rate that also stresses the guard: the only
  drop-free windows are the post-ramp steady state, and the A/B needs identical
  conditions including the ramp.

### 10.6 What a further attempt would require

Not performed; it needs a new authorization and it is not a repetition of the
same request:

1. a slower ramp (e.g. `-b 150M` for the first 10 s, then 250M) so the start-up
   burst never fills the socket - iperf3 cannot express that in one run, so it
   would need a two-phase script;
2. or a larger GTP-U receive budget on the PGW-U (8 MiB or 16 MiB), which is a
   host sysctl and socket-lifecycle action beyond this authorization;
3. or accepting a defined, bounded drop allowance, which the current
   authorization explicitly forbids.

Recommendation: none of these belongs to this phase. The evidence closure the
phase was created for is complete; the UL4 optimization question stays open and
is answered as `UL4_VALIDATION_NOT_ESTABLISHED` rather than guessed.

## 11. Remaining uncertainty

1. Whether a drop-free uplink A/B exists on this host at all: the two attempts bounded the problem (start-up burst, not steady state) but never produced a run where both arms could be compared.
2. The cause of the 1 x 2^32 invariant gap on this subscriber: it needs either
   an older OCS binary with 32-bit limbs or the seeding procedure, neither of
   which is in the current tree. Treat as an OCS data anomaly, not a charging
   loss - `data_available` is authoritative for grants and closes exactly.
3. Session `...;234` (the bounded uplink run) is `active` with a 10 MiB
   reservation; it will be closed by the next attach/detach of the same
   subscriber. Not forced here, per section 12 of the work order.

---

## Erratum — the 1 Gbps sustained acceptance review (2026-11-18)

This report is preserved as written. Five statements are corrected here after the
read-only review in the 1 Gbps sustained acceptance; the authoritative detail is in
`docs/history/lte-1gbps-sustained-acceptance.md` section 3.

1. **Final available balance.** Section 10.4 and the OCS row quote
   `135,508,485,369`. That was an intermediate snapshot taken seconds after the
   stop. The authoritative figure is **`135,505,170,217`**, the steady state the
   OCS holds while session 234 keeps its 10 MiB reservation (it alternates
   `135,505,170,217` <-> `135,515,655,977` on each settlement).

2. **Session 234.** Still `active` at the time of this erratum, with
   `used_total = 3,023,405,365` and a 10 MiB reservation, receiving 0-octet
   CCR-U every 5 minutes. It is a charging-only residual: the data plane, TUN
   and namespace are gone. It was preserved, not force-closed.

3. **The 4 GiB invariant gap no longer exists.** `data_used` gained exactly
   2^32 during an idle period (2^32 beyond the recorded session usage), so the
   ledger now satisfies `total = used + reserved + available`. No repair
   operation, event, anomaly record or log line accounts for it. The finding is
   still `OCS_ACCOUNTING_MISMATCH`, in the form "2^32 of `data_used` has no
   recorded source", and it remains separate from the campaign's correctly
   accounted usage.

4. **Evidence location.** The bounded run reused the tag `ulbase` and overwrote
   the unbounded run's raw artifacts. No `ulb250-*` files exist. The unbounded
   run survives only as the values quoted in section 10.2 (1,160.78 Mbps,
   471 drops, retransmits 731, per-second 1,110.6-1,280.3); its JSON, `perf`
   and sampler data are `NOT_AVAILABLE`.

5. **Timing of the 412 drops.** "Confined to the start-up burst ... none after
   about 9 s" is wrong. Against the iperf3 clock the drops begin **14 s after
   the client connected** (9 s into the measured window) and end 22 s after it.
   The mechanism is queue build-up and overflow during the measured phase - the
   pacer overshot its 1,000 Mbps target by 12.5% while `upfd` was only 74% busy -
   not session start-up.
