# Multi-UE architecture baseline audit

- Date: 2026-11-25
- Branch: `develop`
- HEAD / origin/develop: `3ac2b88ad855464d360333fc006f2be778452234`
- origin/master: `4f45e18f80b0684f7d6e29f1fea0f579e9243d68` (frozen)
- Worktree: clean (docs/history/evidence git-ignored)
- the real-EPC work final: run `45555233958`, 8/8 success

## 1. Current architecture (source-based)

| Layer | Current mechanism | Multi-UE status |
|---|---|---|
| UE process | One `lte-ue` process per UE (`src/lte/ue/app.cpp`), one Uu socket, one TUN, one NAS/ESM context | Independent by construction; 512 fleet already measured in the LTE performance and scalability work |
| eNB registry | `UeRegistry` keyed by radio UE id; maps by eNB-UE-S1AP-ID, MME-UE-S1AP-ID, peer, local TEID; `maxUes` bound 1..512 | Multi-UE capable |
| eNB S1AP | One SCTP association, 10/10 streams, `EnbMultiplexer::handleS1ap` routes by UE IDs | Multi-UE capable; one association is shared |
| eNB Uu | One Uu UDP socket; frame carries association, direction and channel; `EnbRrcBridge`/`EnbSrb1Runtime` context per association; peer address is `uu.address` + source port | Multi-UE capable on loopback with unique UE source ports; no per-UE namespace |
| eNB DRB | `m_drbs` keyed by radio UE id; per-UE `DrbRuntime` with DRB/PDCP/RLC maps; S1-U TEIDs from the registry allocator | Multi-UE capable; not yet exercised at scale |
| S1-U | One shared `S1uEndpoint` socket; bearer lookup by local TEID; peer validated per bearer | Shared socket, per-bearer state |
| UE TUN | One TUN per UE process; name from `tun.namePrefix`; address adopted from Attach Accept; routes from a static per-UE list | No per-UE routing isolation when many UEs share one namespace |
| 512 fleet | `ProcessFleet` starts real `lte-ue` children; `registration_campaign` verifies inventory, manifests and protected configs | Attach-only, legacy `enbLink`, no production Uu/DRB/data |
| Open5GS | the real-EPC work used the shared xCloud EPC at 10.10.0.139; the earlier 512 campaign used the same shared EPC attach-only | the multi-UE programme requires an isolated EPC and 512 independent test subscribers |

## 2. A1 answers

1. Yes, the eNB supports multiple UE contexts; the 512 attach-only campaign already held 512 MME/eNB contexts.
2. No global unique UE context; per-UE state is in `UeRegistry`, `m_drbs` and the bridge contexts.
3. eNB-UE-S1AP-ID allocation is per eNB association/registry, not a single fixed ID.
4. MME-UE-S1AP-ID is learned from S1AP and stored per UE.
5. One SCTP association serves all UEs; this is the standard S1 deployment model.
6. Streams: 10 inbound/outbound from the live MME; UE-associated signaling may share streams and is identified by UE IDs. No 512-stream requirement.
7. Initial UE Message is handled per association and registry entry; the historical 512 attach proves concurrency.
8. NAS security is inside each UE process; the eNB treats NAS as opaque.
9. RRC state is per `EnbSrb1Runtime::contexts_` association and per UE process.
10. SRB RLC is per association context on the eNB and per process on the UE.
11. DRB is per radio UE id in `EnbMultiplexer::m_drbs`; per EBI inside it.
12. PDCP SN/COUNT is per DrbBearer PDCP entity, per UE.
13. RLC AM window is per entity, per UE.
14. RLC timers are per entity; the user-plane reliability work's elapsed-millisecond tick is implemented for DRBs and the UE SRB, while the eNB bridge SRB still ticks per poll.
15. EBI is per UE/Bearer context; the same EBI 5 is legitimately reused by every UE.
16. E-RAB is per UE context.
17. Local and SGW TEIDs are per bearer; the registry allocator is per eNB process.
18. UE IP is dynamic from the Open5GS pool; the real-EPC work saw 10.45.0.168-.176.
19. UE TUNs are one per process with unique prefixes; the historical fleet's prefixes were unique. Routing isolation for data is **not** implemented for many UEs in one namespace.
20. The Uu UDP socket is shared by the eNB; association routing exists.
21. Counters are per UE in `UserPlaneCounters`/`DrbCounters`; metrics exist per UE and aggregate.
22. The historical 512 attach showed independent releases; an abnormal UE exit leaves its eNB SRB context (the real-EPC work finding) and no reset on a new RRC connection.
23. Context lifetimes are managed by the registry/multiplexer; the abnormal-exit path can leave a stale SRB context; no dangling pointer is known, but the SRB reset gap is a lifecycle defect.
24. The eNB multiplexer is not single-UE; its Uu socket/transport is one shared loopback endpoint, and the TUN routing model is still single-UE.
25. Existing tests include single-UE production acceptance, 512 attach-only campaign, fleet capacity; **no** production-Uu 512 DRB/data test.

## 3. Historical capability reuse

- The earlier `REAL_512_UE_ACCEPTED` result proves 512 real Open5GS Attach, AKA, default bearer, unique IP and TUN registration with the production binaries and the shared EPC. It used the legacy radio link and did not exercise the production Uu/DRB data plane.
- `registration_campaign` and `process_fleet` are reusable for inventory, manifest, protected configs, start/stop, memory/FD observation, staged starts and cleanup.
- the TUN end-to-end work's `DrbRuntime`/`EnbMultiplexer` Uu integration is the production user-plane path; it is per UE but has only been accepted at single-UE scale.
- the real-EPC work's real EPC integration supplies the isolated-EPC requirements, subscriber/secrets rules and the live acceptance pattern.

## 4. Multi-UE gaps and risks

1. **Per-UE TUN routing.** In one namespace, a static route to a test endpoint per UE cannot be unique; 512 UEs need per-UE policy rules/routes (source IP -> UE TUN) or per-UE namespaces. Per-UE namespaces also require the eNB Uu to bind a concrete address (today loopback-only) and add 512 veths; one namespace with policy routing is the lower-memory design.
2. **Abnormal SRB reset.** `EnbSrb1Runtime::OnRequestFrame` returns the Setup answer for an existing association without recreating the SRB context. A new RRC connection after an abnormal UE exit reuses the old RLC state and the new Attach times out. A fresh context is needed on a genuinely new RRC request.
3. **GUTI Reallocation.** The production UE ignores EMM message type 97. A real MME sends it after Attach; the UE context/S-TMSI can become stale for paging/TAU.
4. **Uu endpoint is loopback-only.** The eNB binds `127.0.0.1` and uses `uu.address` as the peer address; the test eNB/UEs must share one namespace.
5. **Live 512 isolation.** The shared Open5GS EPC may not be stressed with 512; an isolated instance with its own configs/DB/addresses/pool and 512 dedicated subscribers is required. This host has 6 CPU cores and 7 GiB RAM (3 GiB available at audit); the earlier attach-only fleet used 2.7 GiB RSS, and production DRB/TUN/data adds memory. A 512 DRB/data/stability run may exceed the host budget; resource limits must be measured, not assumed.
6. **No multi-UE production CI.** The deterministic matrix and the TUN end-to-end work single-UE jobs exist; a multi-UE production smoke (2/4/8/16) and the 512 isolated live run are new.
7. **The eNB SRB tick cadence** remains per poll; the user-plane reliability work elapsed-ms fix covers DRBs and the UE SRB. Under a fast eNB loop the eNB SRB timer may still be wrong; multi-UE should gate it too.

## 5. Implementation plan

1. Fix the eNB SRB context reset on a new RRC request; add a deterministic reattach test.
2. Handle GUTI Reallocation in the UE NAS with a protected completion and S-TMSI update; add codec/unit tests.
3. Build the isolated Open5GS 4G instance on loopback addresses with a separate DB, `d10tun`, pool and 512 generated test subscribers; no shared-EPC restart/modification.
4. Extend the UE config generator/fleet to emit Uu + DRB + `user-plane`/`attach-only` configs with unique UE id, Uu port, TUN prefix and subscriber; add per-UE policy routing after TUN creation.
5. Add a multi-UE data-plane probe (one process, one UDP socket per UE IP) for 64/1372-byte UL/DL hash tests.
6. Run stages 1/2/4/8/16/32/64; record attach/bearer/DRB/IP/smoke and resources; then 128/256/512 if the measured budget allows; otherwise report `BLOCKED_RESOURCE_LIMIT` with measurements.
7. Add deterministic multi-UE CI (2/4/8/16 production Uu/DRB), docs/AGENTS/capabilities and the final report.

## 6. Resource estimate

| Item | Estimate |
|---|---|
| UE process (attach-only) | ~5.3 MiB RSS (the LTE performance and scalability work) |
| UE process with DRB/TUN | to be measured; add PDCP/RLC/TUN buffers |
| eNB with 512 contexts/DRBs | to be measured; registry + per-UE DRB/RLC |
| Isolated Open5GS 6 daemons | to be measured; ~100-300 MiB |
| 512 TUNs + policy rules | 512 fds in the UE processes; one netns; rules in the shared netns |
| Host | 6 cores / 7 GiB RAM; measure and stop at the declared reserve |

The 512 live acceptance is not claimed until all of attach, bearer, DRB, unique
IP, per-UE bidirectional smoke, 10-minute stability, failure isolation and
cleanup are actually measured in one window.
