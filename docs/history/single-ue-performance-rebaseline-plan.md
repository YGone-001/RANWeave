# Single-UE performance rebaseline — plan

Post-the first-loss work single-UE performance rebaseline and radio-path loss attribution.
Diagnostic and measurement only; no optimisation before a bottleneck is
identified. Owner-confirmed baseline `5fe0334` on `develop`; Gate S0 granted.

## 1. Questions this phase answers

| Q | Evidence that answers it |
|---|---|
| What is the single-UE user-plane baseline on the first-loss work code? | One isolated-EPC production UE, the A-3 profile (4 × 225 Mbit/s, 2 s pre-test, 10 s measured, iperf3 JSON), UL and DL |
| Does the 1.07 % radio-ingress discrepancy reproduce? | Per-hop, per-direction packet counts at all seven boundaries, time aligned, plus a single-UE paced-UDP run whose seq/hash/tag space the first-loss classifier can read |
| Did the first-loss work receive-path changes move it? | The same measurements on `5fe0334` (S1-U-first, 64-packet budget, batched echo drain, activity-aware RLC) |
| Where is the current bottleneck? | Per-thread CPU, PSI, run-queue wait, socket queues/drops, TCP `cwnd`/`rwnd`/retransmits, all time aligned to the traffic window |

## 2. Stages

| Stage | Scope | Artefact |
|---|---|---|
| A | Repository/binary verification | `baseline` lines in the final report |
| B | Audit existing the first-loss work instruments, map seven boundaries | `evidence/stage-b-instrument-audit.md` |
| C | Read-only S0 revalidation of the shared core; new post-the first-loss work fingerprint | `evidence/baseline_s0_post_r1c.txt`, `evidence/stage-c-s0.md` |
| D | Isolated-EPC single-UE diagnostic (A-3 profile, UL and DL) with simultaneous sampling | `docs/history/evidence/d-*` |
| E | Radio-path attribution across boundaries; classifications kept separate | final report §root cause |

## 3. Safety gates (non-negotiable)

- **No shared-EPC load.** the read-only stage is read-only. No attach, iperf3, SGW-U sampler
  or traffic against the xCloud EPC. A future shared run needs a fresh
  authorization (IMSI, APN, superseded Gy id, profile, OCS balance, 120 GB
  reserve proof, max expected charge, 200 Hz scope, first-new-drop abort,
  rollback and reconciliation); `;272`/`;298` are never silently reused.
- **Shared core is under owner activity** (real subscribers attaching at
  16:14Z; binaries rebuilt on disk but daemons running the previous build).
  Nothing is restarted, reconfigured or "fixed".
- **Prohibited everywhere:** NF restarts, Open5GS source/binary changes, HSS
  edits, OCS balance writes, `rmem_*`/`wmem_*` changes, qdisc/CPU/IRQ/scheduler
  changes, new traffic campaigns, deleting unrelated owner sessions, reusing
  stale PIDs/inodes/session ids.
- Do not subtract kernel socket-drop counters from application packet counts;
  do not attribute loss to the radio path from endpoint-counter differences
  alone.

## 4. Test topology

```
iperf3 client in dpdn ns ── UE TUN ── production lte-ue
   ── simulated radio (Uu UDP, loopback in the UE namespace)
   ── production lte-enb ── real GTP-U S1-U (veth to the isolated EPC)
   ── isolated SGW-U ── isolated PGW-U ── d10tun ── iperf3 server
```

Both endpoints are separate network identities inside private namespaces; the
only route from client to server is through the TUN and the EPC. The shared
xCloud EPC is never a hop. Evidence that the path is real: PCAP on every hop,
socket inode→PID/FD maps, GTP-U TEIDs at S1-U, and an ICMP pilot through the
full path before bulk traffic.

## 5. Measurement plan

- 1 Hz sampler per boundary (queues, drops, `rb`, owner pid/fd) + 200 Hz on the
  busiest forwarding thread where it matters.
- Bounded `tcpdump` per hop (`-s` snaplen, per-hop file, disk checked first),
  one file per direction where the link carries both.
- iperf3 JSON retained whole; `start.test_start` read back to prove `-P 4`,
  `-b 225M`, `-t 10`, `-O 2`, `-R` as intended.
- After each run: `ss -tinm` per flow, `nstat` retransmit deltas, per-thread CPU
  (`pidstat -t` or `/proc/<tid>/stat`), PSI and memory.
- 1 s resolution timeline built from iperf3 intervals + counter deltas.

## 6. Acceptance

The nine report lines are independent; a 900 Mbit/s 10 s diagnostic can never
establish sustained 1 Gbps. `PERF_P1_SUSTAINED_STATUS` stays a 60 s measured
window with warm-up excluded and real forwarding verified. Shared-EPC run is
expected `BLOCKED_AUTHORIZATION`/`NOT_EXECUTED`; OCS reconciliation is
`NOT_APPLICABLE` if no shared traffic is charged (isolated EPC is its own
charging domain).

## 7. Git

Reports and evidence are local-only (`docs/history/` is git-excluded). Tracked code
or docs change only if the diagnostic proves a permanent measurement rule or a
documented finding; then one lowercase `type: summary` commit on `develop`,
tests run first, exact-SHA CI checked. No artificial commit otherwise.
