# UE TUN scheduling runtime revalidation

Quiet-host revalidation of the preserved backpressure-aware UE TUN scheduling
candidate. Baseline `a7c1930` (CI #100, 9/9). The exact candidate was recovered,
rebuilt and deterministically re-tested; the runtime A/B **did not start**
because the host failed the mandatory quiet gate.

```text
REPOSITORY_BASELINE_VERIFIED     ACCEPTED
CANDIDATE_PATCH_PROVENANCE       ACCEPTED
CANDIDATE_DETERMINISTIC_TESTS    ACCEPTED (6 cases, 280 assertions; full suite 1037/1037)
HOST_QUIET_GATE                  BLOCKED_HOST_CO_TENANCY (39.9 / 39.5 / 61.8 % vs < 12 %)
HOST_CO_TENANCY_COMPARABILITY    BLOCKED_HOST_CO_TENANCY (no pair attempted)
VALID_AB_PAIR_COUNT              0
UL4_MEDIAN_PAIRED_GAIN           NOT_ESTABLISHED
UL4_GOODPUT_ACCEPTANCE           BLOCKED_HOST_CO_TENANCY
EQUAL_LOAD_LATENCY_ACCEPTANCE    NOT_MEASURED (not triggered)
UL1_REGRESSION                   NOT_MEASURED (not triggered)
DL4_REGRESSION                   NOT_MEASURED (not triggered)
BACKPRESSURE_ADMISSION_SAFETY    ACCEPTED (deterministic)
RLC_AM_CORRECTNESS               ACCEPTED (deterministic suites)
PDCP_SECURITY_INTEGRITY          ACCEPTED (deterministic suites)
CONTROL_PLANE_RESPONSIVENESS     ACCEPTED (deterministic suites)
MULTI_UE_REGRESSION              NOT_MEASURED (live 8-16 UE not run; no retained change)
FULL_512_UE_REVALIDATION         NOT_MEASURED (not triggered; no production change)
SHARED_EPC_INTEGRITY             PASS
PERF_P1_SUSTAINED_STATUS         NOT_MEASURED (historical 60 s remains below target)
EXACT_SHA_CI                     ACCEPTED (Test #102, run 46594000973, 9/9 on 766b6602; baseline #100 on a7c1930)
ENGINEERING_ACCEPTANCE           PARTIALLY_ACCEPTED
```

## 1. Baseline and repository delta

| Item | Value |
|---|---|
| Remote baseline | `a7c19308d377f1832faec1776502704c0f16c9bf`; CI `Test` #100, run 46568192306, 9/9 |
| Final HEAD / `origin/develop` | `766b6602e64d43843700e0ac1602ac99a1eb9585` (documentation commits, pushed) |
| CI run 46594000973 | `Test` #102 on `766b660`, **success, 9/9 jobs** (public API, exact SHA) |
| Local HEAD | `37055bb5ce37d07c2138178b3d1fc38754302708` — one **unpushed documentation commit** (archived-report path references) on top of `a7c1930`; no production source difference (only `AGENTS.md`, `docs/*`, and one capability message string) |
| Tracked worktree | clean |
| Production binaries | `build/lte-enb` `4fa57481…`, `build/lte-ue` `6ab9ec94…` — never overwritten |

The delta was reconciled, not overwritten: the experiment used a disposable
`git worktree` at exactly `a7c1930`, so the local docs commit could not influence
either arm.

## 2. Candidate provenance

Recovered from `docs/history/evidence/tun-scheduling-candidate/candidate/`, not reconstructed:

| File | SHA-256 |
|---|---|
| `candidate.patch` | `12144b7abe77141507ee6a23f93f0c389c5a8c89972cd3c81008e40a3e70abea` |
| `tun_scheduling.hpp` | `72c4e72e980ff83ccea975d8347b879ae3b581da92e0fe257316f29595e196cc` |
| `tun_scheduling.cpp` | `77f7d14f8de00e2949c86b36276e143e387808e6c037fa38124f875e01702aa2` |

The patch touches exactly `src/lte/ue/app.cpp`, `src/lte/ue/tun.cpp`,
`src/lte/ue/tun.hpp` and `test/lte/drb_user_plane.cpp`; the two new files are
copied alongside. `git apply --check` succeeded on `a7c1930`, and the copied
files matched the preserved hashes byte for byte.

## 3. Build isolation

One worktree, one configure directory (`Release`, GCC 13.3.0, CMake 3.28.3,
`CodeBlocks - Unix Makefiles`), identical flags:

| Binary | SHA-256 |
|---|---|
| baseline `lte-enb` (`base-lte-enb`) | `171d90871cf99d22de60741c82ffdba2b907689d9b8305a3507662a3a7c5cf53` |
| baseline `lte-ue` (`base-lte-ue`) | `3f09665a08248a9d451aeacf8ef41d9fe8849e9be103bd84560a70fcb2fbb5fa` |
| candidate `lte-ue` (`cand-lte-ue`) | `2a0ef641688dbd645a1c38b2eb486c40f0379b00459f9ba9d75a5a9e001a4cc1` |

The baseline binary was copied before the patch was applied; the candidate was
an incremental rebuild of the same directory. The worktree path is embedded in
`__FILE__`, which is why these hashes differ from the production build built
elsewhere — both arms were built identically, which is what the comparison
requires.

## 4. Deterministic gate (passed before any runtime work)

- `lte/tun/scheduling:*` — 5 cases, **79/79** assertions (constants, one-SDU/one-
  PDU invariant, admission at 0–64, no overshoot, bounded turn).
- `lte/drb/scheduling:*` — 1 case, **201/201** assertions on a real `DrbRuntime`
  over real Uu sockets (64 submissions increment exactly one PDU each, rejection
  at the watermark, reopening after the peer acknowledges).
- Full suite on the patched tree: **1037/1037 passed** (40.2 s).

## 5. Quiet-host gate (the phase's critical requirement)

30 s continuous observation, three 10 s sub-windows, same foreign-CPU accounting
as the UE TUN scheduling work (RANWeave, iperf3, tcpdump, isolated mongod and the harness
excluded):

| Sub-window | Foreign CPU | Dominant processes |
|---|---:|---|
| 1 | **39.9 %** | qoderclicn 17.8 %, node 17.4 %, plymouthd 4.7 % |
| 2 | **39.5 %** | node 20.7 %, qoderclicn 13.5 % |
| 3 | **61.8 %** | node 43.1 %, qoderclicn 13.8 % |

CPU PSI 0.04, memory PSI 0.00, I/O PSI 1.23, load 1.93, MemAvailable 4.18 GB,
SwapFree 1.51 GB; a third agent (`claude`) is also resident.

The gate requires foreign CPU **below 12 % throughout**; the host was 3–5× over
in every sub-window. Per the work order, **no benchmark was started**, no
isolated EPC was launched, and no process was killed, suspended, reniced,
pinned or cpuset-isolated. The failure is recorded, not worked around; no
indefinite waiting was attempted.

## 6. A/B, follow-ups and scale

Because the quiet gate failed before the first pair:

- No pair was attempted; `VALID_AB_PAIR_COUNT = 0`; no throughput, latency or
  regression number exists for this phase, and none is inferred from the UE TUN scheduling work's
  invalidated campaign or from its single valid pair (+3.3 %).
- `UL4_MEDIAN_PAIRED_GAIN` and `UL4_GOODPUT_ACCEPTANCE` are blocked, not failed.
- Equal-load latency, UL1, DL4, the 8–16 UE live regression and 512-UE
  revalidation are not triggered; nothing was retained, so no scale claim
  changes. The historical `LTE_512_UE_SCALE_ACCEPTED` result still applies only
  to its original tested SHA.

## 7. Shared EPC integrity and cleanup

Read-only fingerprints before and after: identical on every identity field —
six NF PIDs and executable hashes, socket inodes and zero drops, OCS balance and
gap, subscriber state unchanged; only the owner's own volatile counters move.
No shared attach, iperf3, OCS traffic, subscriber change, NF restart, sysctl,
socket buffer, qdisc or affinity change; `rmem_max/default` remain 212,992.

The disposable worktree and its build directory were removed after the binaries
and test logs were preserved; no simulator, iperf3 or tcpdump process remains;
only the pre-existing `d10ue` namespace exists; the prepared `epc-e` scripts
were never started. No tracked change was produced, so there is nothing to
commit and no artificial commit was created.

## 8. Remaining bottleneck and next action

The quiet-regime limiter is unchanged: the UE TUN service cadence at 150 Mbit/s
(16 packets per ~1.2 ms turn). The exact candidate that should remove it is
recovered, rebuilt and deterministically proven, and its binaries are preserved
(`/tmp/iapa/dr/bin`, hashes above), but its runtime effect remains unmeasured.

**Next action (evidence-backed):** repeat exactly this campaign in a window
where total foreign CPU stays below 12 % of a core for at least the 30 s
preflight and all six arms — for example when the other coding agents are idle.
No code change is needed; the worktree recipe, patch, binaries and gates are
ready, and the phase should start with the same 30 s gate.

## 9. Engineering conclusion

`ENGINEERING_ACCEPTANCE = PARTIALLY_ACCEPTED`: the candidate's provenance, exact
rebuild, deterministic safety and the host gate were all established with
reproducible evidence; the runtime acceptance is **BLOCKED_HOST_CO_TENANCY** by
the work order's own definition, and no optimization was pushed. `PERF-P1`
remains below target.

## 10. Evidence, report archive and the optimisation modification

- **The optimisation is not in the production tree.** The preserved candidate
  (readiness-aware Uu pump, 64-packet TUN budget, exact intra-batch admission)
  was rebuilt from its exact patch and passed the deterministic gate — 6 cases,
  280 assertions, and the full 1037-case suite — but it was reverted because the
  runtime gate could not be met. The accepted binaries are unchanged
  (`build/lte-enb` `4fa57481…`, `build/lte-ue` `6ab9ec94…`).
- **Local experiment artifacts** stay under `docs/history/evidence/tun-scheduling-revalidation/`:
  the patch, both rebuilt binaries with SHA-256, the 30 s host-gate samples, the
  candidate and full-suite logs, and the shared-EPC fingerprints. Raw binaries
  and captures remain local by policy.
- **Text evidence and both reports are archived in the repository** under
  `docs/history/evidence/tun-scheduling-revalidation/`,
  `docs/history/tun-scheduling-revalidation.md` and
  `docs/history/tun-scheduling-revalidation-plan.md`, with neutral names and no
  development-stage identifiers. Each evidence topic carries a `manifest.md`
  that lists what was archived and what stayed local.
- **Documentation rules** were added to `AGENTS.md`: records go into topic
  subdirectories, the committed archive is text-only, and committed file names
  and contents carry no development-stage identifiers.
- None of this changes the verdict: the runtime acceptance remains
  `BLOCKED_HOST_CO_TENANCY`, no optimisation is active, and the next action is
  the same quiet-host repetition of the prepared patch.

## 11. Developer-added work outside the work order

The work order covers the revalidation only. Three additional documentation
commits were made afterwards and pushed; they change no source code, no test and
no measurement, and they leave every status above unchanged.

- **`ac3bcfbc docs: archive engineering reports and group design records`** —
  the 46 design records moved into `docs/architecture/`, `docs/protocols/`,
  `docs/user-plane/`, `docs/performance/` and `docs/operations/`, with all 83
  cross-references rewritten (54 document links verified to resolve); the 59
  engineering reports were renamed to topic names under `docs/history/`
  (`lte-…`, `single-ue-…`, `tcp-rtt-attribution…`, `tun-scheduling-…`) with
  development-stage identifiers removed from file names and bodies (only the
  code-matched `RANWEAVE-PHASE18D-*` sentinels and quoted local run paths
  remain); text evidence up to 512 KB per file was archived per topic under
  `docs/history/evidence/<topic>/` with a `manifest.md` each, while raw
  captures, experiment binaries and subscriber material stay local. 4113 files,
  44 MB of text, no non-text artifact, 1031/1031 tests passed.
- **`c54ef2ab docs: record the documentation layout and naming rules`** — a
  permanent `AGENTS.md` rule: new records go into the topic subdirectories, the
  committed archive is text-only, and committed file names and contents carry
  no development-stage identifiers.
- **`766b6602 docs: record the revalidation evidence and archive status`** —
  the §10 evidence/archive section of this report.

**Why it is labelled developer-added:** the UE TUN scheduling work-R authorises the candidate
revalidation only. The archive and naming policy were requested separately by
the owner so the repository can be carried between development devices; they
are not part of the phase's engineering scope and do not change its verdict.
The runtime acceptance remains `BLOCKED_HOST_CO_TENANCY` and no optimisation is
in the production tree.
