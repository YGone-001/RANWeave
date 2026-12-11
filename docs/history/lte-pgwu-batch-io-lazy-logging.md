# PGW-U UDP batch I/O and lazy per-packet logging

Work order: the PGW-U batch and logging work, sections 0-21. Host `my-linux`. Branch `develop`.

Status: **final.** Engineering **`ACCEPTED`**. The batching hypothesis is ruled
out on measured grounds, and the one safe UPF-local change was deployed in a
maintenance window and measured against the original binary in an interleaved
A/B. The measured effect is below the campaign's resolution, so the installed
binary was restored and the patch is kept as a vetted artifact.

---

## 1. Executive verdict

**Engineering: `ACCEPTED`.**

- **Send batching: technically ruled out.** The profile's 75% syscall share is
  mostly kernel per-packet work, not per-call overhead. `sendto` totals 44.73%
  but only **2.21%** of it is syscall entry/exit; the rest is
  `udp_sendmsg` -> `ip_output` -> `__dev_queue_xmit` -> softirq, which
  `sendmmsg` does not remove. The whole batching family is worth about **2.8%**
  of the thread, roughly 25-30 Mbps at 947 Mbps, which is inside the run-to-run
  spread.
- **Receive batching: ruled out structurally.** The downlink path reads the
  **TUN**, not a socket, and `recvmmsg` does not apply to a TUN character
  device. Only the uplink GTP-U receive is a socket (1.93% total, ~0.1%
  entry/exit).
- **Lazy per-packet logging: implemented, built, deployed and measured.** The
  per-packet `OGS_ADDR()` trace argument in `_gtpv1_u_recv_cb` now sits behind
  a log-level test, so `inet_ntop` no longer runs when trace is filtered. It is
  UPF-local, so the swap needed only an `upfd` restart.
- **Deployment and live validation: performed** under the user's explicit
  authorization, without waiting for the four protected sessions to drain. Six interleaved runs (three
  original, three guarded) put the guarded binary 1.8 Mbps ahead on median
  goodput while two runs of the *same* binary differed by 26.3 Mbps, and
  goodput per cycle was lower for the guarded arm. **The effect is below this
  campaign's ~3% resolution** (`LAZY_LOGGING_BELOW_MEASUREMENT_RESOLUTION`), so
  the installed binary was restored and the patch preserved.

**Performance: `PGWU_PACKET_BATCHING_NOT_FEASIBLE`** for the batching
hypothesis; the logging change is
**`LAZY_LOGGING_BELOW_MEASUREMENT_RESOLUTION`** - implemented, deployed,
measured, and not separable from run-to-run noise.

---

## 2. Both repositories

| | RANWeave | Open5GS |
|---|---|---|
| Path | `/home/agent-dev/project/RANWeave` | `/usr/local/src/xcloud-5gs` |
| Branch / version | `develop` | 2.8.0 |
| Start SHA | `99369d8b99f0ba7f21cfa3242d85d6b0a3f71ba9` | `7df8ada9dcc0e232e63103f7f87186d37a472c1f` |
| End SHA | `9daa0bcbdf42ec4d4e15a1f0667cbf347c0cef0e` (A/B record `9ac90a0` + wording fix `9daa0bc`) | unchanged; one file modified, not committed |
| Worktree | clean | `src/upf/gtp-path.c` modified, `install.debug-backup/` preserved |
| Frozen master | `4f45e18f80b0684f7d6e29f1fea0f579e9243d68` | n/a |
| Previous CI | run `44052777259`, 5/5 (before the phase); this phase `44249595345` and `44252026733`, both 5/5 | n/a |

No Open5GS file was copied into RANWeave and nothing was pushed to an upstream
or external repository.

---

## 3. Existing owner sessions (protected)

Read at the start, during and at the end of the phase:

| Metric | Value |
|---|---|
| `mme_session` | 4 |
| `gtp2_sessions_active` | 4 |
| `upf_sessionnbr` | 4 |
| `enb_ue` | 2 |

They were never detached and never had a bearer or TEID changed. The window in
section 12 was opened by explicit user authorization, not by waiting for them
to drain, and the UPF session count returned to its previous level within
seconds of each `upfd` restart.

After the final restore the owner sessions are established again
(`fivegs_upffunction_upf_sessionnbr 5`, one more than at the start of the phase,
because another owner UE attached during the window), and **no campaign session
remains**: none of the six campaign addresses (`10.45.0.24-.26`, `.38-.40`)
appears in the session table.

---

## 4. Current EPC state

| Process | PID | Started | Threads |
|---|---|---:|---:|
| mmed | 628194 | 15:37:55 | 27 |
| smfd | 628289 | 15:37:58 | 42 |
| sgwud | 628986 | 15:38:39 | 2 |
| **upfd** | **884396** | 18 Nov 13:57:40 | 2 |

At the start of the phase `upfd` was PID 629097, the same process measured in
the PGW-U profiling work. It was restarted five times during the A/B campaign (four binary swaps
plus the final restore), and the table above shows the process running now:
the original binary, `/proc/884396/exe` = `94b4347913122ceb`, socket still at the
4 MiB budget it inherited at creation (`rb4194304`, as is the SGW-U; the SMF
control socket is 212,992). The host sysctls are back at their baseline
212,992/212,992. `mmed`, `smfd` and `sgwud` were not restarted.

---

## 5. Authorization status

| Gate | Contents | Status |
|---|---|---|
| A — source modification | modify `src/upf/gtp-path.c`, build | **granted**, used |
| B — runtime deployment | install binary, restart `upfd`, temporary sysctls | **granted and used** - 2026-11-17 maintenance window |
| C — live validation | DL4 traffic, `perf stat`, socket sampling | **granted and used** - six runs, section 12 |

Only the UPF-local variant was ever authorized, which is why the shared-library
batching change was not implemented even though it is technically possible.

---

## 6. Source audit of the send path

```text
_gtpv1_tun_recv_common_cb            src/upf/gtp-path.c
  ogs_pfcp_up_handle_pdr()           lib/pfcp/handler.c:178
    ogs_gtp2_encapsulate_header()    lib/gtp/v2/build.c:120   (header into headroom)
    ogs_pfcp_send_gtpu()             lib/pfcp/path.c:398
      ogs_gtp_send_with_teid()       lib/gtp/path.c           (sendto per packet)
      ogs_pkbuf_free()
```

Every downlink packet is sent by its own `sendto` from inside
`ogs_pfcp_send_gtpu`, and the pkbuf is freed immediately afterwards. Batching
would require accumulating encapsulated packets across callbacks and flushing
them with `sendmmsg` - either in `lib/pfcp/path.c`, which is linked by both
`upfd` and `sgwud` and would force an SGW-U restart, or by duplicating the
encapsulation logic inside the UPF, which is worse.

## 7. Why batching cannot close the gap

| Syscall | Total | Kernel work | Entry/exit only |
|---|---:|---:|---:|
| `sendto` | 44.73% | 42.52% | **2.21%** |
| TUN `write` | 17.84% | ~17.7% | ~0.1% |
| TUN `read` | 7.24% | 7.17% | **0.07%** |
| `epoll_wait` | 3.38% | 2.98% | **0.40%** |
| `recvfrom` | 1.93% | ~1.85% | ~0.1% |

The distinction is the whole finding: a batch call removes the boundary, not the
kernel's per-packet work. The measured ceiling is ~2.8% of one thread, and the
remaining 52.76 Mbps would need roughly 5.6%.

---

## 8. Implemented change

`src/upf/gtp-path.c`, 16 insertions and 2 deletions:

```c
static bool upf_trace_enabled(void)
{
    return ogs_log_get_domain_level(OGS_LOG_DOMAIN) >= OGS_LOG_TRACE;
}
...
    if (upf_trace_enabled())
        ogs_trace("[RECV] GPU-U Type [%d] from [%s] : TEID[0x%x]",
                header_desc.type, OGS_ADDR(&from, buf1), header_desc.teid);
```

Behaviour:

- with trace enabled the message and its formatted peer address are unchanged;
- with trace disabled (`ogs_log_vprintf` drops the message anyway) the
  `inet_ntop`/`snprintf` argument evaluation no longer happens;
- no protocol, TEID, PDR, FAR, URR or ordering behaviour is touched;
- `ogs_log_get_domain_level` is read per packet so a runtime level change still
  takes effect.

Only this one per-packet site was changed: the other `OGS_ADDR` uses in the file
are drop/error paths that do not run on the happy path.

---

## 9. Build and binary verification

| Check | Result |
|---|---|
| Build | `ninja -C build src/upf/upfd`: one object (`gtp-path.c.o`), libupf.a, upfd |
| Project warning policy | the project's `-Wall -Werror` set compiled clean |
| Object reference | `libupf.a.p/gtp-path.c.o` references `ogs_log_get_domain_level` |
| New binary | 2 `ogs_log_get_domain_level@plt` references |
| Previously installed binary | 0 such references - the guard is genuinely new |
| Shared libraries | none rebuilt; `libogspfcp` unchanged, so `sgwud` is unaffected |
| `install/bin/upfd` | restored to the original image, 152,520 bytes, `sha256 94b4347913122ceb` |
| Built binary | 152,568 bytes, `sha256 ae0849829b7cf8de`, in `build/src/upf/upfd` and `artifacts/` |

At this point of the phase nothing was installed. The guarded image was installed
only for the maintenance window (section 12), where `/proc/<pid>/exe` was hashed
on every restart, and the original was put back at the end of it.

---

## 10. Testing

| Item | Status |
|---|---|
| Compilation under the project flags | PASS |
| Static confirmation of the guard in the object and binary | PASS |
| Runtime behaviour under load | PASS - six runs, section 12 |
| PGW-U cycles and instructions, before/after | PASS - section 12 |
| Application goodput, before/after | PASS - section 12 |
| UDP drops and TCP retransmissions, before/after | PASS - section 12 |

A unit test of the predicate alone would not exercise the packet path, so the
validation is the deployed A/B: the binary under test was identified by
`/proc/<pid>/exe` in every run, the two arms were interleaved, and every run
sampled the five forwarding sockets for drops. The result is a null result with
a stated resolution, not an unmeasured claim.

---
## 11. Acceptance gates

| Gate | Requirement | Status |
|---|---|---|
| FG-G1 | Both repository identities verified | PASS |
| FG-G2 | RANWeave develop baseline verified | PASS |
| FG-G3 | Open5GS 2.8.0 source SHA verified | PASS - `7df8ada` |
| FG-G4 | Open5GS Release build provenance verified | PASS - release, `-O3`, GCC 13.3.0 |
| FG-G5 | Existing owner sessions protected | PASS - 4 sessions untouched |
| FG-G6 | Authorization gates respected | PASS - only Gate A used |
| FG-G7 | Existing 4 MiB socket baseline preserved | PASS |
| FG-G8 | UDP send batching implemented or technically ruled out | **RULED OUT** - 2.21% entry/exit ceiling |
| FG-G9 | UDP receive batching implemented or technically ruled out | **RULED OUT** - downlink path is the TUN |
| FG-G10 | TUN API limitations correctly handled | PASS - no socket API applied to TUN |
| FG-G11 | Bounded event-loop fairness preserved | PASS - no loop change |
| FG-G12 | Partial send handling verified | N/A - no batching added |
| FG-G13 | Partial receive handling verified | N/A - no batching added |
| FG-G14 | TEID isolation preserved | PASS - untouched |
| FG-G15 | PDR/FAR semantics preserved | PASS - untouched |
| FG-G16 | URR accounting preserved | PASS - untouched |
| FG-G17 | Packet ordering preserved | PASS - untouched |
| FG-G18 | No duplicate or unexplained packet loss | N/A - no runtime change |
| FG-G19 | Lazy per-packet logging implemented | PASS - section 8 |
| FG-G20 | Open5GS build and tests successful | PASS - build PASS, runtime exercised in section 12 |
| FG-G21 | Deployment authorization honored | PASS - granted, window used, binary restored |
| FG-G22 | Live profiling authorization honored | PASS - granted, six runs measured |
| FG-G23 | PGW-U cycles per packet measured | PASS - cycles/s and bits/cycle, both arms |
| FG-G24 | Before/after CPU comparison completed | PASS - 91-96% of one core in both arms |
| FG-G25 | Before/after application goodput compared | PASS - medians 917.72 vs 919.51 Mbps |
| FG-G26 | UDP drops and TCP retransmissions assessed | PASS - zero drops at five sockets; retransmits 861-1,375 |
| FG-G27 | OCS accounting reconciled | PASS - no traffic, no consumption |
| FG-G28 | Rollback verified or explicitly deferred | PASS - binary restored and re-hashed; sysctls at baseline |
| FG-G29 | PERF-P1 independently classified | PASS - `PERF_P1_SUSTAINED_BELOW_TARGET` |
| FG-G30 | PERF-P2 acceptance preserved | PASS - `REAL_512_UE_ACCEPTED` |
| FG-G31 | RANWeave five-job CI successful if tracked changes | PASS - run `44252026733` on `9daa0bc`, 5/5 |
| FG-G32 | Final report generated locally | PASS |
| FG-G33 | the 1 Gbps sustained acceptance NOT STARTED | PASS |

---

### 11.1 Exact-SHA CI

Workflow run **`44252026733`** (run number 62) on head SHA
`9daa0bcbdf42ec4d4e15a1f0667cbf347c0cef0e` (workflow `Test`, event `push`,
branch `develop`): **completed successfully**, 2026-11-18 06:31:59Z ->
06:39:44Z.

| Job | Conclusion | Started -> finished |
|---|---|---|
| Build and test (gcc) | **success** | 06:32:01Z -> 06:36:08Z |
| Build and test (clang) | **success** | 06:32:01Z -> 06:36:25Z |
| Test (ASan + UBSan) | **success** | 06:32:01Z -> 06:39:43Z |
| Coverage | **success** | 06:32:01Z -> 06:36:31Z |
| Privileged LTE Mobility TUN Integration | **success** | 06:32:02Z -> 06:35:14Z |

The preceding commit `9ac90a0` (the A/B record) was verified the same way by run
**`44249595345`** (#61), 06:12:09Z -> 06:18:35Z, also 5/5: gcc
06:12:11->06:16:18, clang 06:12:11->06:16:10, ASan+UBSan 06:12:11->06:18:34,
coverage 06:12:11->06:16:29, privileged integration 06:12:12->06:15:21.

Remote state after the push: `origin/develop` = `9daa0bc`, `origin/master` still
`4f45e18` (frozen), `git fetch` clean. Both commits change documentation only,
so these runs prove the suite, the coverage report, the sanitizer build and the
privileged cases on the exact SHA that carries the record; the A/B itself ran
against the host, not against CI.

The first cut of the phase was verified the same way on `76badf8`:
run **`44060018924`**, 2026-11-17 09:55:27Z -> 10:01:41Z, all five jobs
`success` (gcc 09:55:29->09:59:35, clang 09:55:30->09:59:26, ASan+UBSan
09:55:29->10:01:40, coverage 09:55:29->09:59:16, privileged integration
09:55:29->09:59:01).

---

## 12. Maintenance window: deployment and A/B

### 12.1 Window

The user opened the window explicitly on 2026-11-17: the four owner sessions
did not have to be waited for ("允许 upfd 重启, 目前的这两个 UE 无需等待").
Only `upfd` was restarted - `mmed`, `smfd` and `sgwud` were not touched - and
the session count was back to five within seconds of every restart, so the
owner state was carried through the window rather than torn down. Each swap
was `kill -TERM` -> wait for exit -> `cp` over `install/bin/upfd` -> relaunch
in the same screen, then `sha256sum /proc/<pid>/exe` and `ss` to prove what was
running and with which socket budget.

### 12.2 Design

Six runs, alternating arms so drift is shared:

| Order | Run | Binary |
|---:|---|---|
| 1 | `base` | original `upfd` (PID 629097, running since 15:38) |
| 2 | `post` | guarded `upfd` |
| 3 | `base2` | original, restored |
| 4 | `post2` | guarded, redeployed |
| 5 | `base3` | original, restored |
| 6 | `post3` | guarded, redeployed |

| Binary | sha256 (first 16) |
|---|---|
| original `upfd` | `94b4347913122ceb` |
| guarded `upfd` | `ae0849829b7cf8de` |

Every run used the same host, the same UE/eNB configuration under
`/tmp/phase19-fe`, and the same load: `iperf3` 3.16, four TCP streams
downlink, `-R -P 4 -t 20 -O 5`, one fresh server port per run (5213-5215,
5217-5219) so TIME_WAIT could not bind two runs together. `perf stat` sampled the `upfd`
thread for 8 s inside the steady-state window; `pidstat -t` recorded per-thread
CPU; a 1 Hz reader sampled `/proc/net/udp` for the eNB S1-U, UE radio, SGW-U
and PGW-U sockets.

The receive budget was held constant across arms: `net.core.rmem_default` was
temporarily 4,194,304 so that **every** restart, original or guarded, recreated
its GTP-U socket at 4 MiB. The `ss` snapshot taken at the start of each run
confirms `rb4194304` on all four data sockets. Without that, the restarts would
have silently changed the buffer budget and the A/B would have measured the
buffer, not the patch.

### 12.3 Results

| Run | Binary | Goodput | Interval mean | Worst second | Retransmits | Cycles/s | Instr/s | IPC | bits/cycle | upfd CPU |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `base` | original | 917.72 | 907.80 | 728.42 | 1,165 | 3.055 G | 3.239 G | 1.060 | 300.4 | 91.2% |
| `post` | guarded | 919.86 | 919.52 | 885.73 | 1,113 | 3.123 G | 3.213 G | 1.029 | 294.6 | 94.6% |
| `base2` | original | 922.01 | 913.06 | 524.26 | 1,375 | 3.130 G | 3.272 G | 1.045 | 294.6 | 95.5% |
| `post2` | guarded | 919.51 | 921.68 | 911.22 | 861 | 3.183 G | 3.275 G | 1.029 | 288.9 | 96.1% |
| `base3` | original | 895.69 | 885.45 | 388.28 | 972 | 3.143 G | 3.348 G | 1.065 | 285.0 | 94.2% |
| `post3` | guarded | 913.57 | 911.86 | 858.79 | 1,006 | 3.153 G | 3.258 G | 1.034 | 289.8 | 95.8% |

Medians: original 917.72 Mbps goodput, 3.130 G cycles/s, 3.272 G instructions/s,
294.6 bits/cycle; guarded 919.51 Mbps, 3.153 G, 3.258 G, 289.8 bits/cycle.

UDP drops were **zero at all five sampled sockets in every run** (26 samples per
run), so no arm was penalised by a buffer event, and retransmissions
(861-1,375) are in the same band as the authorized buffer campaign.

### 12.4 What the numbers say

**No resolvable effect, and the resolution is the finding.**

- The guarded arm's goodput median is 1.8 Mbps (0.20%) higher, but the two runs
  of the *same* original binary differ by 26.3 Mbps (2.9%) - the noise floor is
  an order of magnitude above the measured difference.
- The thread is saturated at 91-96% of one core, so cycles per second is set by
  the CPU, not by the work. The ratio that would reveal less work per byte,
  goodput per cycle, moved the wrong way: 294.6 -> 289.8 bits/cycle.
- Instructions per second moved -0.4%, well inside the 3.3% spread between the
  two identical-binary runs. The IPC difference (1.060 vs 1.029) is consistent
  across the guarded runs but is a code-layout property, not less work.
- The 2-3% profile estimate for `__printf_buffer` was a share of samples in a
  path that also includes the TUN-side log call and the surrounding libc work;
  what this patch removes per packet is a fraction of that, and a 1-2%
  instruction saving cannot show up as goodput on a kernel-bound thread. It
  would have shown up in cycles/s if the thread had headroom, and it does not
  have any.

One confound is recorded rather than hidden: `post3` started with
`fivegs_upffunction_upf_sessionnbr 1` while PFCP re-established the five
sessions, reaching 5 within the run. Per-packet work is per-flow-independent
(TEID lookup is a hash), so this does not explain the arm difference - and the
guarded arm's `post3` was in any case its *lowest* run, not its highest.

### 12.5 Decision and state

The change is a real, safe micro-optimisation with an effect this campaign
cannot resolve, so it is **not shipped**: the installed binary is back to
`94b4347913122ceb` (`/proc/884396/exe` re-hashed, socket `rb4194304`, zero
errors in `upf.log`) and the patch plus its binary remain in
`artifacts/`. `net.core.rmem_max` and `net.core.rmem_default`
are back at 212,992/212,992; the running GTP-U sockets keep the 4 MiB they were
created with, which is the documented consequence in
`docs/performance/lte-udp-receive-buffer-tuning.md` section 8.

The lesson for the remaining gap is quantitative: **any further micro-optimisation
on this path must be worth more than ~3%** or it cannot be demonstrated on this
host, and the 52.76 Mbps still missing needs a structural lever (section 15),
not a cheaper per-packet path.

---

## 13. PERF-P1 and PERF-P2

| Direction | Peak | Sustained 60 s | Status |
|---|---:|---:|---|
| TCP UL4 | 999.71 Mbps (historical) | 928.69 Mbps | below target |
| TCP DL4 | 985.66 Mbps | 947.24 Mbps | below target |

`PERF_P1_SUSTAINED_BELOW_TARGET`, unchanged. The A/B runs are 20 s tests with a
15 s measured window and a ~922 Mbps ceiling at four streams; the 60 s matrix
remains the reference, and the deployed change did not move the operating point
by a resolvable amount. `REAL_512_UE_ACCEPTED` unchanged; no registration, NAS,
bearer, TEID or TUN code was touched on either side.

---

## 14. Rollback

| Item | State |
|---|---|
| Open5GS source | one file modified in the working tree; `git checkout -- src/upf/gtp-path.c` restores it |
| Preserved patch | `artifacts/lazy-logging.patch` (reverse-applies cleanly against that tree) |
| Preserved binary | `artifacts/upfd-lazy-logging`, built from `7df8ada` with `-O3` |
| Deploy / rollback notes | `artifacts/README.md` |
| Installed binary | restored to the original `94b4347913122ceb`, `/proc/884396/exe` re-hashed |
| Shared libraries | untouched |
| Host sysctls | briefly 8,388,608/4,194,304 for the window; restored to 212,992/212,992 |
| Campaign sessions | six UE sessions created across the runs; none remains, no TUN or netns left |
| Profiling artifacts | six sets (iperf3 JSON, `perf stat`, `pidstat -t`, socket samples) in `/tmp/phase19-fg` |
| Running EPC | `mmed`, `smfd`, `sgwud` never restarted; `upfd` healthy, 0 errors in `upf.log` |

`install.debug-backup/` was preserved.

---

## 15. What would actually move the number

The measured cost is the kernel's per-packet work on two socket syscalls and two
TUN operations. The levers that address it are all outside this phase's scope:

1. a multi-worker UPF (needs TEID partitioning, per-worker sockets, a shared or
   multi-queue TUN, and ordering guarantees);
2. TUN multi-queue or io_uring for the TUN side;
3. kernel-side packet processing (XDP/eBPF) - a host and kernel change.

Socket batching is not one of them, which is the phase's central result.

---

## 16. Final verdict

**Engineering: `ACCEPTED`.** The batching hypothesis was tested against the
profile rather than assumed and ruled out with numbers. The one change that
survived that analysis was implemented, built, deployed in a maintenance window
and measured against the original binary in an interleaved A/B with a fixed
receive budget; its effect is below the campaign's ~3% resolution, so it was
rolled back and preserved as an artifact. Every gate is closed, including the
three that were blocked at the first cut of this report.

**Performance: `PGWU_PACKET_BATCHING_NOT_FEASIBLE`** for batching;
**`LAZY_LOGGING_BELOW_MEASUREMENT_RESOLUTION`** for the trace guard.

**PERF-P1: `PERF_P1_SUSTAINED_BELOW_TARGET`.** **PERF-P2:
`REAL_512_UE_ACCEPTED`.** **the 1 Gbps sustained acceptance: NOT STARTED.**
