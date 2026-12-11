# UE TUN scheduling runtime revalidation — plan

Quiet-host revalidation of the preserved backpressure-aware UE TUN scheduling
candidate. Follow-up to the UE TUN scheduling work; the implementation is fixed and must not be
redesigned.

## 1. Verified baseline

| Item | Value |
|---|---|
| Remote baseline | `a7c19308d377f1832faec1776502704c0f16c9bf`, CI `Test` #100 (run 46568192306), 9/9 |
| Local HEAD | `37055bb` — one unpushed documentation commit (archived-report path references) on top of `a7c1930`; no production source difference |
| Worktree | clean tracked tree |
| Candidate provenance | `docs/history/evidence/tun-scheduling-candidate/candidate/` — `candidate.patch` SHA-256 `12144b7a…`, `tun_scheduling.hpp` `72c4e72e…`, `tun_scheduling.cpp` `77f7d14f…`; applies cleanly to `a7c1930` |
| Build tree | disposable `git worktree` at `a7c1930`, GCC 13.3.0, CMake 3.28.3, Release |

## 2. Candidate (exact, unchanged)

- `TunDevice::readable()` — non-blocking `poll(fd, 0)`.
- Readiness-aware Uu pump: 0 ms wait when the TUN is readable and the UE is not
  backpressured; 1 ms active / 10 ms idle and the drain and idle-backoff work idle reduction otherwise.
- TUN budget 16 → 64 per turn.
- Exact intra-batch admission `outstanding + 1 <= 64` before every read; one
  SDU is one RLC PDU (compile-time assertion), zero overshoot, no read packet
  discarded for admission; 64/16 hysteresis unchanged.
- Nothing else changes (RLC 512, timers, PDCP, TFT, ordering, lifecycle).

## 3. Build isolation

Baseline `lte-enb`/`lte-ue` and candidate `lte-ue` are built from the same
worktree and configure directory with the same compiler and flags; the baseline
binary is copied before the patch is applied. Production `build/` is never
touched. Every run records the executable path and SHA-256 actually executed.

## 4. Deterministic gate (before any runtime work)

- Five TUN scheduling policy cases (constants, one-SDU/one-PDU, admission 0–64,
  no overshoot, bounded turn).
- One real `DrbRuntime` case over real Uu sockets (64 submissions, +1 per SDU,
  rejection at the watermark, reopening after ACK).
- Full existing suite (1031 cases on the reverted baseline).
A failure stops the runtime campaign and is reported exactly.

## 5. Quiet-host gate (critical, defined before measurements)

30 s preflight plus per-pair sampling with the same foreign-CPU accounting as
the UE TUN scheduling work (exclude RANWeave, iperf3, tcpdump, the isolated mongod and this
harness).

A pair is valid only if all hold: foreign CPU **< 12 % of one core throughout
both arms**; each arm's pre/post difference ≤ 10 points; the two arms within
10 points; CPU and memory PSI < 5; no newly started unrelated agent; no material
resource transition; MemAvailable ≥ 512 MiB; shared EPC identities intact.

No process is killed, suspended, reniced, pinned or cpuset-isolated, and no
quota is changed. If the host is not naturally quiet, no benchmark starts; after
the 6-attempt budget the phase reports `BLOCKED_HOST_CO_TENANCY` with the
evidence. No indefinite polling.

## 6. A/B design

- Isolated private Open5GS (fresh namespaces, own mongod, own subscribers,
  `10.97/10.98/10.80` per-namespace plan), one production UE, fresh EPS attach
  per arm, path proof, no host-local shortcut.
- UL4 `iperf3 -P 4 -b 225M -t 10 -O 2 -J`, 2 s warm-up, same endpoint, MTU,
  TCP settings, buffers, watermark, RLC configuration, EPC and harness.
- Order: A→B, B→A, A→B; three valid pairs required; at most six attempts; every
  invalidated attempt retained; no cherry-picking.
- RLC forensics disabled; identical low-overhead capture/sampling for both arms
  (iperf3 JSON, per-flow `ss -tinm`, per-thread CPU, foreign CPU, TUN stats,
  socket drops, memory/swap, binary hashes).

## 7. Acceptance gates (registered now)

- Three valid pairs; all candidate runs improve in the same direction; **median
  paired gain ≥ 10 %**; gain exceeds observed uncertainty; reproducible under
  the strict quiet gate. +3.3 % does not pass.
- Only if the primary gate passes: equal-load latency control (rate chosen and
  documented before results), UL1, DL4, 8–16 UE regression, and full 512-UE
  revalidation (or an explicitly resolved `BLOCKED_RESOURCE_LIMIT`).
- Protocol safety: no RLC FAILED, no systematic NACK/out-of-window rate change,
  PDCP/COUNT intact, ordering/bearer selection intact, no hidden discard.
- If the primary gate fails: no regression campaign, revert experiment-only
  source, preserve the patch and every run, recommend one next action.

## 8. Budget and rollback

Six pair attempts (12 arms) maximum; one retry per arm only for a failed attach.
Experiment source lives in `/tmp`; the production worktree stays at the verified
baseline unless the candidate passes every gate. If retained: full suite,
sanitizer and privileged TUN/DRB runs, AGENTS/benchmark updates, one factual
commit on `develop`, owner push, exact-SHA CI 9/9.
