# PGW-U single-thread packet-path profiling and bottleneck attribution

Work order: the PGW-U packet-path profiling, sections 0-15. Host `my-linux`. Branch `develop`.

Status: **final.** Engineering **`ACCEPTED`**. The PGW-U ceiling is attributed with a real profile: about 75%
of the thread is the kernel side of one `read`/`write` and one `sendto` per
packet, and the user-space forwarding logic is about 4%.

---

## 1. Executive verdict

**Engineering: `ACCEPTED`.** The profile was authorized, executed and bounded,
and it answers the question the phase asked without guessing.

**Performance diagnosis: `PGWU_CPU_BOTTLENECK_CONFIRMED`.** One PGW-U thread is
the limit at 947 Mbps, and its cost is syscall- and kernel-dominated rather than
GTP-parsing-dominated:

| Path | Share of samples |
|---|---:|
| `sendto` (GTP-U toward the SGW-U) | 44.7% |
| `write` (TUN, uplink to the data network) | 17.8% |
| `read` (TUN, downlink from the data network) | 7.2% |
| `epoll_wait` | 3.4% |
| `recvfrom` (GTP-U from the SGW-U) | 1.9% |
| **syscall path total** | **~75%** |
| `inet_ntop` from per-packet log arguments | ~2-3% |
| libogscore (allocator/talloc) | 4.9% |
| libogspfcp + libogsgtp + upfd logic | ~4% |

**PERF-P1: `PERF_P1_SUSTAINED_BELOW_TARGET`** (DL 947.24 Mbps, UL 928.69 Mbps
sustained). **PERF-P2: `REAL_512_UE_ACCEPTED`**.

No source, configuration, sysctl or process state was changed by this phase
beyond the bounded profiling setup, which was reverted.

---

## 2. Repository and SHA

| | |
|---|---|
| Starting SHA | `8e1194399a7c3a4cccaff9dc0766e89b4d229bba` |
| `origin/develop` at start | `8e1194399a7c3a4cccaff9dc0766e89b4d229bba` |
| Frozen `origin/master` | `4f45e18f80b0684f7d6e29f1fea0f579e9243d68` |
| Previous CI | run `44040811404`, 5/5 SUCCESS |
| Final SHA | `99369d8b99f0ba7f21cfa3242d85d6b0a3f71ba9` |
| CI on final SHA | run `44052777259` - **success, 5/5** |

Workflow run **`44052777259`** on head SHA `99369d8b99f0ba7f21cfa3242d85d6b0a3f71ba9`
(workflow `Test`, event `push`, branch `develop`): **completed
successfully**, 2026-11-17 09:08:15Z -> 09:14:32Z.

| Job | Conclusion | Started -> finished |
|---|---|---|
| Build and test (gcc) | **success** | 09:08:17Z -> 09:12:26Z |
| Build and test (clang) | **success** | 09:08:18Z -> 09:12:36Z |
| Test (ASan + UBSan) | **success** | 09:08:17Z -> 09:14:31Z |
| Coverage | **success** | 09:08:17Z -> 09:12:14Z |
| Privileged LTE Mobility TUN Integration | **success** | 09:08:17Z -> 09:11:02Z |

All four privileged integrations ran as separate steps and passed. The commit
changed two documentation files only, so the suite and the privileged cases
are the same code that produced 868/868 locally.

---

## 3. the UDP buffer readiness campaign performance baseline

```text
DL4 sustained            947.24 Mbps       best 1 s 985.66 Mbps
UL4 sustained            928.69 Mbps       best historical 1 s 999.71 Mbps
PGW-U thread             92.2% average, 99% peak of one core
SGW-U                    81.2%   eNB 72.4%   UE 63.4%
UDP drops                0 at eNB S1-U, UE radio, SGW-U and PGW-U
host buffers             4 MiB at every hop during the run
EPC build                release, -O3
```

---

## 4. Final-report erratum and rollback status

**The authorized buffer campaign report was temporarily absent and has been restored.** `docs/history/`
was empty when this phase started (directory mtime 2026-11-17 16:34); the owner
put `docs/history/lte-udp-buffer-readiness-dl4-reacceptance.md` back, and the erratum below was then
applied to that file in place rather than only recorded here. The directory is
Git-excluded, so nothing in Git changed either way.

Applied to the restored file: an erratum block after the status paragraph saying
that section 29 supersedes sections 21, 22 and 28; a marker at the head of
sections 21 and 22 pointing at section 29; gate FE-G28 changed from an
unconditional PASS to **PARTIAL** (host sysctl rollback PASS, SGW-U/PGW-U
socket rollback DEFERRED); and the section 28 verdict qualified the same way.

The erratum content itself:

- **§21/§22/§28 of the UDP buffer readiness campaign report are superseded by its §29 Addendum**,
  which recorded the deferred socket rollback. Anything in those sections that
  reads as "environment fully restored" is corrected by this section.
- **FE-G28 must not be an unconditional PASS.** The correct classification is:
  - host sysctl rollback: **PASS** — `rmem_max` and `rmem_default` were
    restored to 212,992 and re-read;
  - SGW-U and PGW-U socket budget rollback: **PARTIAL / DEFERRED** — both
    sockets still report `rb4194304`, because returning them to 212,992 needs a
    restart of those daemons and four unrelated EPS sessions were live.
- No EPC process was restarted in this phase to complete that rollback, as the
  work order requires.

The original measurement evidence is unchanged; nothing was rewritten.

---

## 5. Current host state (read-only)

| | |
|---|---|
| Host | `morun` |
| Kernel | `6.17.0-35-generic` |
| CPU | Intel Core i5-9600K, 6 physical cores, 1 thread per core, 1 socket, no NUMA |
| Frequency | base 3.7 GHz, max 4.6 GHz; 82% scaling at read time, ~3.1 GHz effective under load |
| Memory | 7,732 MiB total, ~3,000 MiB available |
| Load | 0.21 / 0.47 / 0.49 |
| `rmem_max` / `rmem_default` | 212,992 / 212,992 |
| `wmem_max` / `wmem_default` | 212,992 / 212,992 |
| perf | 6.17.13, `kernel.perf_event_paranoid = 4`, `CAP_PERFMON` present so counters work as root |

No sysctl was written for the inventory.

---

## 6. Current EPC process state

| Process | PID | Started | Threads | Executable |
|---|---|---:|---:|---|
| hssd | 628146 | 15:37:54 | 28 | `install/bin/hssd` |
| mmed | 628194 | 15:37:55 | 27 | `install/bin/mmed` |
| sgwcd | 628244 | 15:37:56 | 2 | `install/bin/sgwcd` |
| **sgwud** | 628986 | 15:38:39 | **2** | `install/bin/sgwud` |
| smfd | 628289 | 15:37:58 | 42 | `install/bin/smfd` |
| **upfd** | 629097 | 15:38:43 | **2** | `install/bin/upfd` |
| pcrfd | 628369 | 15:38:00 | 42 | `install/bin/pcrfd` |
| ocsd | 634373 | 15:43:52 | 30 | `install/bin/ocsd` |

The two user-plane daemons have two threads each: the process's initial thread
and the one user-plane worker. That is the whole parallelism of the PGW-U.

---

## 7. Current EPS session state

`mme_session 4`, `gtp2_sessions_active 4`, `upf_sessionnbr 4`,
`enb_ue 2`. These are the four unrelated sessions observed during the UDP buffer readiness campaign.
They were treated as protected owner sessions: nothing detached them, nothing
restarted their processes, and no bearer, TEID or OCS record was touched. The
profiling run in section 15 created its own session and released it with the
supported Detach path; the count returned to four.

---

## 8. Current socket buffers

| Socket | Owner | Effective receive buffer |
|---|---|---:|
| 10.10.0.139:2152 | SGW-U | 4,194,304 (deferred rollback) |
| 127.0.0.7:2152 | PGW-U | 4,194,304 (deferred rollback) |
| 127.0.0.4:2152 | SMF/PGW-C | 212,992 |

---

## 9. Open5GS release-build provenance

| | |
|---|---|
| Workspace | `/usr/local/src/xcloud-5gs` |
| Version | 2.8.0 |
| Source SHA | `7df8ada9dcc0e232e63103f7f87186d37a472c1f` ("fix(ocs): avoid truncation warnings in release build") |
| Worktree | clean apart from the `install.debug-backup/` directory |
| buildtype | release |
| optimization | 3 |
| debug / strip / b_ndebug | false / false / false |
| Compiler | GCC 13.3.0, `-O3`, no `-g`, no `-DNDEBUG` |
| Installed binary | `install/bin/upfd`, 152,520 bytes, 15:34 |
| Running binary | md5 `75287b238e63` — identical to the installed file |

The running process is the release binary, checked by comparing
`md5sum /proc/629097/exe` with the installed file rather than by trusting the
restart claim.

---

## 10. UPF architecture (source-verified)

- `src/upf/init.c` creates exactly one worker: `ogs_thread_create(upf_main, NULL)`.
  There is no worker count, no worker array and no affinity call anywhere in
  `src/` or `lib/`.
- The worker runs an `epoll` loop (`lib/core/ogs-epoll.c`). The registration is
  **level-triggered**: `EPOLLIN|EPOLLRDHUP`, no `EPOLLET`.
- Every readiness callback consumes exactly one datagram:
  `ogs_tun_read(fd, packet_pool)` does one `read()`, and `_gtpv1_u_recv_cb` does
  one `recvfrom`.
- `OGS_USE_TALLOC` is 1 (`lib/core/ogs-core.h`), so `ogs_pkbuf_alloc` is
  `ogs_talloc_zero_size` inside a 1 MiB talloc arena created in
  `upf_gtp_init`; the compiled-out `#else` branch is a preallocated cluster pool.
- There is no receive batching and no `recvmmsg`/`sendmmsg` anywhere in the
  path.

---

## 11. Downlink packet path

```text
ogstun readable
  -> epoll_wait (ogs_epoll.c, level-triggered)
  -> _gtpv1_tun_recv_cb            src/upf/gtp-path.c:255
  -> _gtpv1_tun_recv_common_cb     src/upf/gtp-path.c:102
       ogs_tun_read()              lib/tun/tunio.c:25   (talloc pkbuf + read())
       upf_sess_find_by_ue_ip_address()  src/upf/rule-match.c:31 (hash, UE IPv4)
       walk sess->pfcp.pdr_list    (src_if CORE, FAR dst_if ACCESS, OHC present)
       ogs_pfcp_pdr_rule_find_by_packet()  only when the PDR carries SDF rules
       upf_sess_urr_acc_add()      src/upf/context.c:716 (4 counters + clock_gettime)
       ogs_pfcp_up_handle_pdr()    lib/pfcp/handler.c:178
         memset(report)
         ogs_gtp2_encapsulate_header()   lib/gtp/v2/build.c:120 (header into headroom)
         ogs_pfcp_send_gtpu()            -> sendto()
  -> SGW-U -> eNB S1-U -> UE -> TUN -> iperf3
```

Payload is not copied for encapsulation: the headroom reserved by
`ogs_tun_read` is filled with the GTP-U header.

## 12. Uplink packet path

```text
GTP-U readable on 127.0.0.7:2152
  -> epoll_wait
  -> _gtpv1_u_recv_cb             src/upf/gtp-path.c:265
       ogs_pkbuf_alloc + recvfrom
       ogs_gtpu_parse_header      lib/gtp/v1/parse.c
       ogs_pkbuf_pull(len)        (header stripped in place)
       ogs_pfcp_object_find_by_teid()  (hash by TEID)
       PDR walk + optional rule match
       hairpin check: if the inner destination belongs to another UE of this
         UPF, forward to that session instead of the TUN
       upf_sess_urr_acc_add()
       ogs_pfcp_up_handle_pdr()   -> ogs_tun_write() (upstream leg)
```

Both directions therefore have the same shape: one socket read, one hash lookup,
one short list walk, one socket write.

---

## 13. Source-level hotspot candidates (ranked before profiling)

| Rank | Candidate | Reasoning | Measured |
|---|---|---|---|
| 1 | Syscall per packet (read + sendto, plus epoll wake) | One datagram per callback, level-triggered epoll, no batching | **~75%** |
| 2 | pkbuf talloc + zeroing | `ogs_talloc_zero_size` per packet, no pool reuse | 0.5% talloc, 3.9% memset |
| 3 | Per-packet log argument formatting | `inet_ntop` runs even when the level is filtered | ~2-3% |
| 4 | PDR walk + SDF rule match | Linear walk, header parse per filter | <1% |
| 5 | URR accounting | 4 counters + `clock_gettime` per packet | ~1% (vdso) |
| 6 | Session/TEID hash lookup | One hash probe | <1% |
| 7 | Locking | Only the pkbuf pool mutex, uncontended | not visible |

---

## 14. Profiling authorization

A fresh, bounded authorization was requested and granted for this phase:

- host sysctls raised for the profile window only (`rmem_max=8388608`,
  `rmem_default=4194304`, rollback to 212,992);
- one DL4 profile, 20 s total with 5 s warm-up, four streams, about 1.8 GB of
  OCS quota;
- `perf stat` on the PGW-U PID for 8 s and `perf record -F 999 -g` for 5 s;
- artifacts confined to `/tmp/phase19-ff`, no payload recorded;
- no EPC restart was needed, because the two GTP-U sockets already carried the
  4 MiB budget from the deferred rollback.

---

## 15. Profiler results

`perf stat` (8 s, PGW-U PID 629097, ~940 Mbps downlink):

| Counter | Value | Per second |
|---|---:|---:|
| cycles | 24,929,478,637 | 3.12 G |
| instructions | 26,544,589,370 | 3.32 G |
| IPC | 1.06 | — |
| cache-references | 2,141,538,065 | 268 M |
| cache-misses | 59,343,256 (2.77%) | 7.4 M |
| branches | 4,806,025,956 | 601 M |
| branch-misses | 53,634,060 (1.12%) | 6.7 M |
| context-switches | 3,739 | 467 |
| cpu-migrations | 81 | 10 |

`perf record` (999 Hz, 5 s, 4,815 samples), self cost by DSO:

| DSO | Share |
|---|---:|
| `[kernel.kallsyms]` | 80.65% |
| `libc.so.6` | 8.66% |
| `libogscore.so` | 4.88% |
| `upfd` | 1.55% |
| `libogspfcp.so` | 1.52% |
| `libogsgtp.so` | 0.96% |
| `[vdso]` | 0.93% |
| `libtalloc.so` | 0.52% |

Syscall attribution from the call graph: `sendto` 44.73%, `write` 17.84%,
`read` 7.24%, `epoll_wait` 3.38%, `recvfrom` 1.93% — 75.1% of the thread in
five syscalls. Top self symbols: `memset_orig` 3.94%, `rep_movs_alternative`
2.17%, `__printf_buffer` 2.06%, `ipt_do_table` 1.88%,
`__raw_spin_lock_irqsave` 1.73%, `csum_partial` 1.31%.

The `__printf_buffer` share comes from `inet_ntop` called by the log macros in
both receive callbacks (`_gtpv1_u_recv_cb` and the TUN path), i.e. address
formatting is executed per packet even though the trace level filters the
output.

---

## 16. CPU bottleneck attribution

**`PGWU_CPU_BOTTLENECK_CONFIRMED`, with a syscall-bound cost model.**

At ~104k packets per second (84k downlink data plus ~20k uplink ACKs) and
3.12 GHz, the thread spends about 30,000 cycles per packet: roughly 22,500 in
the kernel syscall path and 7,500 in user space. The user-space split is log
formatting ~2-3%, allocator ~4.9%, protocol logic ~4%.

What this rules out, with measurements rather than reasoning:

- GTP-U parsing, TEID/session lookup and PDR/rule matching are each below 1% —
  the parser is not the bottleneck;
- locking is not visible beyond the uncontended pkbuf mutex;
- talloc is 0.5%; the zeroing it performs is 3.9% of the thread.

---

## 17. Memory allocation and copy analysis

| Operation | Where | Cost |
|---|---|---|
| pkbuf allocation | `ogs_talloc_zero_size` in a 1 MiB arena per packet | 0.5% talloc + 3.9% memset |
| pkbuf free | `talloc_free` per packet | included above |
| header encapsulation | `ogs_gtp2_fill_header` writes into reserved headroom | no payload copy |
| header strip | `ogs_pkbuf_pull` moves the data pointer | no copy |
| TUN read | kernel copies 1,400 B into the pkbuf | inside `read` 7.2% |
| GTP send | kernel copies 1,436 B out of the pkbuf | inside `sendto` 44.7% |

So the payload is copied exactly twice per packet, both times by the kernel, and
the user-space path copies none.

---

## 18. Multi-worker feasibility

A worker-count option does not exist in 2.8.0, so multi-worker means source
architecture:

- per-worker UDP sockets, or `SO_REUSEPORT`, so the kernel can spread flow
  affinity;
- TEID and UE-IP table partitioning with ownership, or shared tables with
  locking that the current design avoids;
- a shared TUN across workers, which serialises the uplink direction unless the
  TUN is opened per worker with `IFF_MULTI_QUEUE`;
- ordering guarantees per bearer, which per-worker sockets give naturally only
  if the flow hash is stable.

That is a redesign, not a tuning step, and it should be its own phase with its
own acceptance.

---

## 19. CPU affinity assessment

No placement problem was measured. During the 947 Mbps run every core was about
28% idle with roughly 10% softirq on each, and the PGW-U thread was already the
busiest single thread at 92%. The profile shows 81 migrations over 8 s, which is
negligible. `taskset` was not applied and is not recommended: it cannot add
capacity to a thread that is already running on its own core.

---

## 20. Optimization candidates and risks

| # | Candidate | Evidence | Expected effect | Risk | Owner |
|---|---|---|---|---|---|
| 1 | Batch the receive and send path (`recvmmsg`/`sendmmsg`, or drain until `EAGAIN` per epoll wake) | 75% of samples are syscalls, one datagram per call | Largest: attacks three of the five syscall shares | Ordering and latency must be preserved; source change in the fast path | Open5GS (F-G) |
| 2 | Remove per-packet `inet_ntop` from log arguments | `__printf_buffer` 2.06% | ~2-3% | None: logging only; no protocol effect | Open5GS (F-G) |
| 3 | Drop the netfilter rule that shows as `ipt_do_table` 1.88% | Kernel symbol on the forwarding path | ~1-2% | Host configuration, needs its own justification | Operator |
| 4 | Enable the non-talloc pkbuf pool | talloc 0.5% + memset 3.9% | ~1-3% | Allocator swap across every Open5GS daemon | Open5GS (F-G) |
| 5 | Multi-worker | No option exists | Potentially linear in cores | Architecture redesign | Separate phase |

None of these is promised to reach 1 Gbps. The measured gap is 52.76 Mbps
(5.6%), and candidate 1 is the only one whose mechanism plausibly covers it,
which is why it is the proposed scope.

---

## 21. PERF-P1 status

| Direction | Peak | Sustained 60 s | Status |
|---|---:|---:|---|
| TCP UL4 | 999.71 Mbps (historical) | 928.69 Mbps (best 941.35) | below target |
| TCP DL4 | 985.66 Mbps | 947.24 Mbps | below target |

`PERF_P1_SUSTAINED_BELOW_TARGET` in both directions. The profiling run itself
measured 939.82 Mbps on a 15 s window and is not an acceptance result.

---

## 22. PERF-P2 preservation

`REAL_512_UE_ACCEPTED`, unchanged. No registration, NAS, bearer, TEID,
handover, TUN or registry code was touched, and no campaign was run.

---

## 23. Authorization blockers

None remain for the static work. A the PGW-U batch and logging work implementation would need:

- authorization to modify Open5GS source in the packet path;
- a rebuild and a restart of the user-plane daemons;
- a fresh bounded load authorization for the acceptance profile;
- the same protected-session handling used here.

---

## 24. Complete 31-gate matrix

| Gate | Requirement | Status |
|---|---|---|
| FF-G1 | Repository and SHA verified | PASS |
| FF-G2 | Previous five-job CI baseline preserved | PASS — run `44040811404` |
| FF-G3 | F-E final Addendum incorporated | PASS — section 4 (report file absent) |
| FF-G4 | Deferred Socket rollback correctly recorded | PASS — PARTIAL/DEFERRED |
| FF-G5 | Current host state inspected read-only | PASS |
| FF-G6 | Current EPC processes identified | PASS |
| FF-G7 | Current EPS sessions protected | PASS — 4 sessions untouched |
| FF-G8 | No unauthorized process restart | PASS |
| FF-G9 | No unauthorized sysctl modification | PASS — profiling window only, reverted |
| FF-G10 | Open5GS release-build provenance verified | PASS — md5 of running exe matched |
| FF-G11 | Actual UPF worker architecture audited | PASS — one worker, source-cited |
| FF-G12 | Downlink packet path documented | PASS |
| FF-G13 | Uplink packet path documented | PASS |
| FF-G14 | TEID/session lookup path identified | PASS |
| FF-G15 | Memory allocation/copy path audited | PASS |
| FF-G16 | Synchronization and locking audited | PASS |
| FF-G17 | Static hotspot candidates ranked | PASS |
| FF-G18 | Live profiling authorization respected | PASS — granted, bounded, reverted |
| FF-G19 | Actual CPU profile collected if authorized | PASS — 4,815 samples |
| FF-G20 | CPU hotspot attributed with evidence | PASS — syscall split measured |
| FF-G21 | Packet batching feasibility evaluated | PASS — candidate 1 |
| FF-G22 | Multi-worker feasibility evaluated | PASS |
| FF-G23 | CPU affinity assessed without unauthorized changes | PASS |
| FF-G24 | Optimization candidates technically justified | PASS |
| FF-G25 | No unauthorized Open5GS modifications | PASS |
| FF-G26 | No unauthorized RANWeave modifications | PASS |
| FF-G27 | PERF-P1 remains independently classified | PASS |
| FF-G28 | PERF-P2 acceptance preserved | PASS |
| FF-G29 | No unrelated owner session disturbed | PASS |
| FF-G30 | Local Final Report completed | PASS |
| FF-G31 | the PGW-U batch and logging work NOT STARTED | PASS |

---

## 25. Recommended the PGW-U batch and logging work scope

**One change: batch the PGW-U packet path, and remove the per-packet log
formatting that rides with it.**

Scope:

1. In `_gtpv1_tun_recv_common_cb` and `_gtpv1_u_recv_cb`, drain the socket until
   `EAGAIN` (or `recvmmsg`) instead of reading one datagram per epoll wake, and
   send the encapsulated packets with `sendmmsg` where the FAR target is the
   same endpoint.
2. Remove `OGS_ADDR()` formatting from the per-packet trace calls, or make those
   calls lazy, so no `inet_ntop` runs when the level is filtered.
3. Leave the protocol, the TEID lookup, the PDR walk and the allocator alone.

Acceptance for that phase: the same DL4 profile, with per-socket drops, TCP
state and per-thread CPU, and a requirement that ordering and latency per bearer
are unchanged. Success would be measured as a fall in PGW-U cycles per packet,
not as a goodput number, and only then as goodput.

Out of scope for F-G: multi-worker, TUN multi-queue, allocator replacement, and
any host or netfilter change.

---

## 26. Final verdict

**Engineering: `ACCEPTED`.** The PGW-U ceiling is measured and attributed: 75%
of the thread is the kernel side of five syscalls, one datagram per call, and
the forwarding logic is about 4%. The parser, the lookup and the locks are
exonerated by measurement rather than by argument.

**Performance diagnosis: `PGWU_CPU_BOTTLENECK_CONFIRMED`.**
**PERF-P1: `PERF_P1_SUSTAINED_BELOW_TARGET`.** **PERF-P2:
`REAL_512_UE_ACCEPTED`.**

**the PGW-U batch and logging work: NOT STARTED.**
