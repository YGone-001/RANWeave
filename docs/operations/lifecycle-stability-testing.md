# Lifecycle stability testing

Bounded, isolated lifecycle coverage for the production LTE and NR nodes. The
harnesses run real `lte-enb`/`lte-ue` and `nr-gnb`/`nr-ue` binaries against
synthetic isolated peers in fresh network/pid namespaces; they never touch the
shared EPC/5GC.

## Ownership model

| Resource | Owner | Normal release | Failure/restart | Isolation |
|---|---|---|---|---|
| UE identity / NAS context | UE NAS task | Detach / deregistration | process exit | per process |
| RAN UE context | eNB/gNB control task | UE Context Release | SCTP loss / recovery | UE id + S1AP/N2 ids |
| SCTP association | RAN transport | shutdown | reconnect/epoch | association generation |
| AS security context | RRC/PDCP owner | context release | re-establishment | bearer generation/epoch |
| RRC state | RRC task | RRC Release | reestablishment | UE id |
| RLC/PDCP bearer | bearer owner | bearer/session release | regeneration | bearer generation |
| EBI/PSI/QFI/DRB | RAN bearer registry | E-RAB/session release | reconstruction | identity + generation |
| GTP-U TEID | allocator/registry | retire on release | fail-closed allocator | local/remote pair |
| TUN | UE/app owner | bearer/session release | recreate | per PSI/PDN, namespace |
| QoS bucket | RAT owner | session/UE release | policy generation | (UE, PSI, direction) |
| Timers | owning task | cancel on release | fenced by generation | per bearer/UE |
| Pending message | owning task | cleared on release | rejected if stale | transaction/epoch |
| Worker/socket/fd | process | shutdown | process restart | process lifetime |

## LTE harness

`tools/lte-dual-stack-integration.py` runs one isolated lifecycle per `run-N`:
S1 Setup, Attach with EPS AKA/NAS security, default bearer, bidirectional
production-Uu PDCP/RLC DRB traffic, detach, stale-TEID rejection, process and
TUN cleanup. `--repeat N` runs independent cycles in fresh namespaces.
`--soak-seconds S --soak-interval I` keeps the same lifecycle alive, probes
both directions every interval, and samples `VmRSS`, `VmHWM`, threads, fds and
sockets into `<run>/lte-soak.json`. The UE detach trigger is extended so the
soak does not race the lifecycle timer.

## NR harness

`tools/nr-deterministic-integration.py --full-bearer --scenario ipv4v6` uses
Profile 2: NG Setup, registration with 5G-AKA, individual NAS security, two
PDU sessions, protected RA/TUN acquisition, IPv4+IPv6 bidirectional traffic,
session release and recreation, deregistration and cleanup. `--repeat N` runs
independent cycles. `--soak-seconds/--soak-interval` add periodic probes and
the same process/TUN samples in `<run>/nr-soak.json`.

## Evidence boundaries

- Cycles restart the production processes; they prove process-lifetime,
  resource release and stale-context isolation, not in-process reuse beyond
  what each scenario itself exercises (NR releases and recreates a session).
- A soak record reports raw samples; RSS reaching a plateau is retained
  working set, not automatically a leak. Only sustained, monotonic growth with
  live-context growth is treated as a leak candidate.
- Exit code alone is not lifecycle proof: the harness asserts detached/
  deregistered states, payload delivery, TUN removal, stale-TEID rejection and
  fixture completion markers.
- Fault injection stays in these private namespaces. The shared core is not
  disconnected, restarted or reconfigured.

## Commands

```bash
# LTE: 20 independent full lifecycles, IPv4v6 production Uu
python3 tools/lte-dual-stack-integration.py cmake-build-release OUT --scenario ipv4v6 --repeat 20

# NR: 20 independent Profile 2 lifecycles with session recreation
python3 tools/nr-deterministic-integration.py cmake-build-release OUT \
  --full-bearer --scenario ipv4v6 --repeat 20

# Bounded soak (30 min, probe every 20 s; each run has its own namespace)
python3 tools/lte-dual-stack-integration.py cmake-build-release OUT \
  --scenario ipv4v6 --repeat 1 --soak-seconds 1800 --soak-interval 20
python3 tools/nr-deterministic-integration.py cmake-build-release OUT \
  --full-bearer --scenario ipv4v6 --repeat 1 --soak-seconds 1800 --soak-interval 20
```

Evidence per cycle includes production logs plus `mme-result.txt`/peer release
markers; soak runs add `lte-soak.json` or `nr-soak.json`.
