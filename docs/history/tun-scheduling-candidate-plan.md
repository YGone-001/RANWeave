# UE TUN scheduling candidate — plan

Backpressure-aware UE TUN service scheduling and controlled A/B validation.
Baseline `4f97124` (CI #99, 9/9, local suite 1031/1031). Implementation plus
isolated validation; no broad diagnostic phase.

## 1. Verified baseline

| Item | Value |
|---|---|
| HEAD / `origin/develop` | `4f971247ed6534e985aaf312e60f14538e0cd77b`, clean |
| `origin/master` | `4f45e18` frozen |
| `build/lte-enb` / `build/lte-ue` | `4fa57481…` / `6ab9ec94…` |
| Inherited facts | 150.9/151.2/149.2 Mbit/s UL4; RTT 34.5–35.6 ms closed as 31.3 ms TUN→S1-U, 0.15 ms EPC+server, 2.7 ms ACK return; forensics costs ~37 %; 128/32 and S1-U 192 rejected; 4 MiB buffers blocked by the sandbox sysctl |

## 2. Source-backed hypothesis

`src/lte/ue/app.cpp`: the TUN is read **after** `UuNasTransport::Pump(timeout)`
in the same turn, with `timeout = uuBusy ? 1 : 10` ms and at most 16 packets per
turn. When the Uu socket has no frame at the moment of the pump, a busy UE
blocks for 1 ms before it can read the TUN, so a continuously readable TUN is
served at 16 packets per ~1.2 ms turn = 13.4k pps = 150 Mbit/s at 1400 B.

Admission cost of one SDU is exactly **one** RLC PDU: `MaxDrbSduBytes` 1600 plus
a 2-octet PDCP header is below `maxPduBytes - 2` (1698), so `SubmitSdu` never
segments an accepted IP packet in production. `MaxOutstandingPdus()` is the
largest per-bearer AM transmit-window occupancy.

## 3. Candidate implementation (Candidate B)

1. **Readiness-aware pump:** when the TUN is readable and the UE is not already
   backpressured, the Uu pump waits 0 ms instead of 1 ms; otherwise the existing
   1 ms busy / 10 ms idle policy and the drain and idle-backoff work idle backoff are unchanged.
2. **Bounded budget 64** per turn (was 16).
3. **Intra-batch admission:** before every TUN read, read `MaxOutstandingPdus()`
   and stop when `outstanding + 1 > 64`. The check runs before the read, so no
   read packet is ever dropped for admission and the overshoot is exactly zero
   (one SDU is one PDU). The 64/16 watermark constants and hysteresis are
   unchanged; the turn-start pause check is untouched.
4. Everything else — RLC window 512, timers, PDCP security, bearer TFT
   selection, control-plane order — is unchanged.

Candidate C (conditional): the same admission policy at budget 16, to separate
the admission cost from the budget increase.

## 4. A/B matrix (registered before results)

| Arm | Binary | Budget | Admission | Pump |
|---|---|---|---|---|
| A | baseline | 16 | turn-start only | 1/10 ms |
| B | candidate | 64 | per packet | readiness-aware |
| C (if needed) | candidate | 16 | per packet | readiness-aware |

- UL4 `-P 4 -b 225M -t 10 -O 2`, fresh EPS attach per run, interleaved A/B/B/A/A/B,
  three valid pairs, identical capture/sampling, forensics disabled.
- Equal-load control: a common offered rate both arms sustain (chosen and
  recorded before the comparison).
- UL1 and DL4 regression only after B shows a reproducible UL4 gain.

## 5. Quantitative gates (engineering targets, registered now)

- UL4: **≥10 % median goodput improvement** over the valid paired baseline, in a
  consistent direction, larger than baseline uncertainty.
- Equal-load latency: **≥25 % reduction** in TUN queue delay or TCP RTT at the
  same offered rate, with no new queue growth.
- Protocol safety: no RLC FAILED, no new systematic NACK/out-of-window rate, no
  PDCP or admission failure rate regression, no unexplained loss; per-volume
  rates are compared, not cumulative counters.
- Resource safety: memory bounded, no idle busy polling, no idle CPU regression,
  MemAvailable ≥ 512 MiB, full cleanup.
- If no valid pair can be completed because the host regime changes, report
  `BLOCKED_HOST_CO_TENANCY`; never stop foreign processes, never mix regimes.

## 6. Experiment budget

30 s host preflight plus continuous monitoring; at most 6 UL4 runs (3 pairs),
2 equal-load runs, 2 UL1 and 2 DL4 regressions; one retry per arm only for a
failed attach. No 60 s run and no 512-UE campaign.

## 7. Deterministic tests

New policy tests plus production-path checks: admission boundary (0–64), the
one-SDU-one-PDU static invariant, budget bound, ordering, bounded turn, and the
existing DRB/RLC/PDCP/lifecycle suites for protocol and security regressions.
The complete Release suite must pass before delivery.

## 8. Rollback

Candidate binaries live under `/tmp`; the working tree is reverted if the gates
fail. Only the smallest successful change is retained, then committed with the
full suite and exact-SHA CI (owner pushes).

## 9. Amended host gate (declared before the second campaign)

The first six attempts were refused by an *idle-host* threshold (foreign CPU
< 12 %), which is stricter than the work order requires. The requirement is
comparable conditions, not an empty machine, so the bound gate is restated here
**before** the comparison runs:

- A pair is valid when the foreign (non-RANWeave) CPU sampled over 3 s before
  and after each arm stays inside 10 percentage points of both its own pre-run
  value and the partner arm's, CPU PSI stays below 5, and no new agent process
  appears during either run.
- Each invalid pair is kept as evidence. At most three pairs (six runs) are
  attempted; fewer than three valid pairs ends the phase as
  `BLOCKED_HOST_CO_TENANCY`.
- No foreign process is ever stopped, and no run is discarded for being slow.
