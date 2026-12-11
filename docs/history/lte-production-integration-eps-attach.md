# Production integration and EPS Attach closure

Work order: the production integration. Host morun. Branch develop.
Starting SHA 3aec68b9b9f1acfe9a5431b4e31d8048ce5c208a.
Commits for this phase: 7620f08f8d05d4cbb8d41de0d6bae164941201e9 (the Uu
configuration and the bridge identity seam) and 3b1712841f1e077d72fcd04e386cddaaf2ccd30e
(the fixture-path fix that made the suite pass under ctest).

## Verdicts

```text
ENGINEERING_CODE_DELIVERY          = PARTIALLY_ACCEPTED
PRODUCTION_LTE_ATTACH_ACCEPTANCE   = NOT_EXECUTED
REAL_OPEN5GS_ATTACH_ACCEPTANCE     = NOT_EXECUTED
```

This phase delivered the explicit Uu endpoint configuration that both
applications need, with validation and tests. It did **not** complete the
production integration: `src/lte/ue/app.cpp` still sends NAS over the legacy
link, and `EnbMultiplexer` is still not connected to `EnbRrcBridge`. The reason
is stated plainly in section 31: the integration could not be carried to a
verifiable end-to-end Attach within this session, and shipping an unverified
rewrite of the production UE event loop and the eNB S1AP transaction would have
violated the work order's own rule against claiming untested behaviour.

## 1. Starting and final SHA

| Item | Value |
|---|---|
| Starting HEAD = origin/develop | 3aec68b |
| origin/master | 4f45e18 (frozen) |
| Previous CI | run 45123570148, 5/5 on 3aec68b |
| Baseline | 982 cases / 144350 assertions |
| Final | 987 cases / 144394 assertions |

## 2. Production UE integration

**NOT DONE.** `UeSrb1Runtime` is not owned by `src/lte/ue/app.cpp`. The seams
were inspected and are named in section 31: the `SendNas` free function and its
call sites, the `NAS_DOWNLINK` branch of the event loop, and the startup
sequence that currently sends the Attach Request before any RRC connection.

## 3. Production eNB integration

**NOT DONE for the multiplexer itself.** The bridge gained the seam that
integration needs: a constructor that takes the owner's own identity allocator,
an "identified sink" that also receives the allocated eNB-UE-S1AP-ID (so the
owner can select its existing SCTP stream), and a setup callback that reports
the association, the identifier, the radio endpoint and the NAS before any S1AP
answer can arrive. A test drives that path with an external allocator and
asserts all four values. `EnbMultiplexer` still does not construct the bridge;
the remaining work is in section 31.

## 4. Uu configuration

Implemented and tested (the only new production code of this phase).

- `EnbConfig::uuAddress` / `uuPort`, optional `uu` block.
- `lte::ue::UuConfig`, optional `uu` block, `enabled` implied by presence.
- Validation: concrete IPv4 only, port 1..65535, no reuse of `ueLink`, `s1u`
  or the UE's `enbLink` local endpoint, and the UE peer may not be its own
  endpoint.
- Absence keeps the previous behaviour exactly: no Uu socket, legacy transport
  only.
- `docs/architecture/lte-uu-endpoint-configuration.md` documents both blocks.

`test/lte/uu_config.cpp` (4 cases, 29 assertions) loads the shipped sample
configuration with and without a `uu` block, so the real loader is exercised.

## 5. Connected-mode NAS transport

**NOT EXECUTED** in production. The EPS attach programme-C slice remains the only evidence that
NAS crosses SRB1.

## 6. Legacy transport preservation

The legacy `lte::ue::link` transport is untouched: no call site changed, and the
existing user-plane, paging, TAU, Service Request and mobility tests all pass.

## 7. Initial UE Message evidence

the EPS attach programme-C evidence stands (bridge-built Initial UE Message with the real Attach
Request). This phase adds no new evidence and does not claim production
integration.

## 8. Uplink/Downlink NAS Transport evidence

the EPS attach programme-C evidence stands. Not re-executed against the multiplexer.

## 9. Initial Context Setup integration

**NOT DONE.** The multiplexer's E-RAB and GTP-U transaction is untouched.

## 10. Optional NAS-PDU handling

**NOT DONE.** The multiplexer still does not retain an Initial Context Setup
Request NAS-PDU for delivery over SRB1.

## 11. E-RAB allocation

**NOT DONE** for the SRB1 path. The existing allocator is untouched and its
tests pass.

## 12. GTP-U endpoint evidence

Unchanged from the accepted baseline; the existing tests pass.

## 13. KeNB-only eNB context

Preserved from the EPS attach programme-C; unchanged and still tested.

## 14. AS Security activation

Preserved from the EPS attach programme-C at the component level. Not re-exercised through the
production applications.

## 15. PDCP COUNT continuity

Preserved from the EPS attach programme-C; no code changed.

## 16. NAS state-machine transitions

**NOT EXECUTED.** The production NAS state machine does not drive SRB1.

## 17. Attach Accept/Complete

**NOT EXECUTED** through the production applications. the EPS attach programme-C's fixture-driven
slice is unchanged.

## 18. Default bearer establishment

**NOT EXECUTED** over SRB1. The existing default-bearer paths and tests pass
unchanged.

## 19. Multi-UE same-eNB evidence

**NOT EXECUTED.** the EPS attach programme-C's two-eNB case remains the only multi-UE evidence.

## 20. Separate-process evidence

**NOT EXECUTED** for Attach. the RLC AM and SRB1 work2's separate-process RRC establishment still
passes.

## 21. RLC AM loss recovery

Preserved from the EPS attach programme-C (component level). Not re-executed through the production
path.

## 22. Open5GS actual result

`REAL_OPEN5GS_ATTACH_ACCEPTANCE = NOT_EXECUTED`. No live MME was contacted,
no service was restarted, no subscriber data was read or changed, and no
packet capture was taken. A synthetic MME is not described as Open5GS anywhere
in this report.

## 23. S1AP and Uu packet-capture evidence

None. No live or production-path run occurred in this phase, so there is nothing
to capture.

## 24. Existing LTE regressions

The full suite passes: 987/987 cases. That includes the EPS attach programme-A, the RLC AM and SRB1 work1, the RLC AM and SRB1 work2, the EPS attach programme-C,
NAS, S1AP, default and dedicated bearer, GTP-U UL/DL, TUN forwarding, paging,
Service Request, TAU, handover, mobility restoration and capacity.

## 25. Existing NR regressions

Pass, unchanged.

## 26. GCC/Clang/Sanitizer/Coverage results

| Configuration | Result |
|---|---|
| GCC Release | **987/987 cases, 144394/144394 assertions**, 4 skipped |
| Clang 17 Release | **987/987 cases, 144394/144394 assertions** |
| ASan + UBSan | **987/987 cases, 144394/144394 assertions**, no finding |
| Coverage (gcov, clean run) | **987/987 cases, 144394/144394 assertions** |

## 27. Four privileged LTE cases

| Case | Result |
|---|---|
| connected-mode handover between two real eNBs | 1/1 |
| MME-controlled core path migration and source release | 1/1 |
| real TUN mobility restoration and user-plane round trip | 1/1 |
| dedicated bearer surviving three paging restorations | 1/1 |

## 28. Exact-SHA CI

First attempt, commit 7620f08, workflow run **45130200968**: **failure**. GCC,
Clang, ASan+UBSan and Coverage failed; the privileged job passed. The cause was
in the new test, not in the product code: `test/lte/uu_config.cpp` loaded
`config/open5gs-lte-*.yaml` relative to the working directory, which is the
repository root when the binary is run by hand but the build directory under
`ctest`. The privileged job passed because it runs none of those cases.

Fixed in commit 3b17128, which defines `RANWEAVE_SOURCE_DIR` for the test
target and resolves the fixtures through it. Re-verified locally from the build
directory, both with the test binary and with a serial `ctest` (987/987, 52 s;
a parallel `ctest -j8` additionally collides on shared UDP ports in unrelated
handover cases, which the makefile and CI do not do).

Second attempt, commit 3b17128, workflow run **45133076235**: **completed,
conclusion success**, created 2026-11-23T07:42:39Z, updated 07:49:11Z. All five
jobs are success:

| Job | Conclusion | Window (UTC) |
|---|---|---|
| Build and test (gcc) | success | 07:42:42 - 07:46:58 |
| Build and test (clang) | success | 07:42:42 - 07:46:28 |
| Test (ASan + UBSan) | success | 07:42:41 - 07:49:10 |
| Coverage | success | 07:42:42 - 07:47:14 |
| Privileged LTE Mobility TUN Integration | success | 07:42:42 - 07:45:34 |

Remote state after the push: origin/develop = 3b17128, origin/master still
4f45e18 (frozen), worktree clean.

CI closes the build and test evidence. It does not change any gate marked
NOT_EXECUTED or PARTIAL in section 30: the production UE application and the
multiplexer are still not wired to the SRB1 path, and no live Open5GS Attach was
run.

## 29. Capability states

No capability changed in this phase.

| Capability | Value |
|---|---|
| `RRC_INFORMATION_TRANSFER_READY`, `NAS_S1AP_OVER_SRB1_READY`, `ENB_KE_NB_SECURITY_CONTEXT_READY`, `AS_SMC_RUNTIME_READY`, `AS_INITIAL_SECURITY_ACTIVATION_READY` | true (the EPS attach programme-C evidence, unchanged) |
| `LTE_EPS_ATTACH_OVER_SRB1_READY` | **false** |
| `LTE_OPEN5GS_ATTACH_ACCEPTED` | **false** |
| `SRB2_READY`, `DRB_PDCP_READY`, `USER_PLANE_PDCP_SECURITY_READY`, `RRC_REESTABLISHMENT_READY`, `UE_RADIO_EXECUTION_READY`, `PHYSICAL_RF_READY`, `LIVE_HANDOVER_SECURITY_READY` | false |

The production capability names the work order lists
(`LTE_PRODUCTION_UE_SRB1_READY`, `LTE_PRODUCTION_ENB_SRB1_READY`,
`LTE_PRODUCTION_MULTIPLEXER_BRIDGE_READY`, `LTE_DEFAULT_BEARER_OVER_SRB1_READY`)
are deliberately **not declared** in the assessment: nothing in this build can
satisfy them, and `LiveHandoverReadiness::missing()` is the live-handover
prerequisite set, which they do not belong to. They are reported false here, and
declaring them without evidence would be the misleading capability name the
work order forbids.

## 30. Acceptance gate matrix

| Gate | Status |
|---|---|
| D-G1 Exact the EPS attach programme-C baseline verified | PASS |
| D-G2 Production UE app owns UeSrb1Runtime | NOT_EXECUTED |
| D-G3 Explicit Uu configuration | **PASS** - eNB and UE, validated, tested |
| D-G4 Real SetupComplete from production UE | NOT_EXECUTED |
| D-G5 Existing UE NAS state machine drives SRB1 | NOT_EXECUTED |
| D-G6 Connected NAS no longer uses legacy link | NOT_EXECUTED |
| D-G7 Idle/mobility legacy paths preserved | PASS - untouched, tests pass |
| D-G8 EnbRrcBridge integrated with EnbMultiplexer | NOT_EXECUTED |
| D-G9 Existing SCTP/S1AP sender reused | NOT_EXECUTED |
| D-G10 Per-UE identity binding correct | NOT_EXECUTED - bridge seam and test exist, multiplexer binding does not |
| D-G11 Initial UE Message from production path | NOT_EXECUTED |
| D-G12 Uplink NAS Transport from production path | NOT_EXECUTED |
| D-G13 Downlink NAS Transport through SRB1 | NOT_EXECUTED |
| D-G14 No duplicate NAS delivery | NOT_EXECUTED |
| D-G15 Initial Context Setup integrated | NOT_EXECUTED |
| D-G16 Optional Initial Context Setup NAS-PDU handled | NOT_EXECUTED |
| D-G17 Existing E-RAB allocator reused | NOT_EXECUTED |
| D-G18 Existing GTP-U endpoints reused | NOT_EXECUTED |
| D-G19 Initial Context Setup response reflects actual outcomes | NOT_EXECUTED |
| D-G20 KeNB-only eNB security preserved | PASS - unchanged, tests pass |
| D-G21 AS SMC over production SRB1 | NOT_EXECUTED |
| D-G22 AS SMC Complete verified | NOT_EXECUTED |
| D-G23 MAC-I and PDCP COUNT correct | NOT_EXECUTED |
| D-G24 Ciphering activated correctly | NOT_EXECUTED |
| D-G25 Existing NAS state machine processes Attach Accept | NOT_EXECUTED |
| D-G26 Existing NAS state machine generates Attach Complete | NOT_EXECUTED |
| D-G27 Default E-RAB established | NOT_EXECUTED |
| D-G28 Existing GTP-U UL/DL operational | PASS - unchanged, tests pass |
| D-G29 Two UEs on one eNB | NOT_EXECUTED |
| D-G30 Multi-UE security isolation | NOT_EXECUTED |
| D-G31 Separate-process Attach | NOT_EXECUTED |
| D-G32 RLC AM loss recovery | PASS - the EPS attach programme-C component evidence unchanged |
| D-G33 S1 association loss handling | PASS - existing behaviour, tests pass |
| D-G34 Stale UE context rejection | PASS - existing behaviour, tests pass |
| D-G35 Existing LTE regression | PASS |
| D-G36 Existing NR regression | PASS |
| D-G37 GCC Release | PASS |
| D-G38 Clang Release | PASS |
| D-G39 ASan + UBSan | PASS |
| D-G40 Coverage | PASS |
| D-G41 Four privileged LTE integration cases | PASS |
| D-G42 No live EPC modification | PASS - no EPC contact |
| D-G43 AGENTS.md and documentation updated | PARTIAL - new configuration record and AGENTS section; the runtime documents still describe the EPS attach programme-C |
| D-G44 Capability governance correct | PASS - nothing promoted |
| D-G45 Exact-SHA GitHub CI 5/5 | PASS - run 45133076235 on 3b17128 |
| D-G46 Final report completed | PASS |

## 31. Remaining limitations and the precise blockers

1. **UE application integration.** `src/lte/ue/app.cpp` is a single 1489-line
   event loop. The work needs: an RRC-establishment phase before the Attach
   Request; routing every `SendNas` call site through SRB1 once connected; and
   factoring the `NAS_DOWNLINK` branch so SRB1-delivered NAS reaches the same
   handler. Each of those touches the code that today serves every existing
   attach, paging, TAU and mobility test. Doing it without an executable
   end-to-end Attach to validate against would have produced unverified changes
   in the most regression-sensitive code in the repository.
2. **Multiplexer integration.** The identity-allocator and setup-callback seam
   now exists and is tested. What remains is the part that is not a seam but a
   state-machine change: `EnbUeEntry.peer` is the legacy radio endpoint and
   `sendRadio` writes to it, so a Uu-backed UE needs an explicit transport
   discriminator and a suppressed legacy send; and `onInitialContextSetupRequest`
   encodes and commits the Initial Context Setup Response synchronously, while
   the SRB1 path may only answer after the AS security procedure completes. That
   turns the handler into a deferred-commit transaction, which is why it was not
   done in this session: it is the same code the handover and restoration suites
   depend on, and there was no way left to validate an end-to-end Attach against
   it.
3. **No MME-side NAS encoder** exists in the repository, and no live MME was
   contacted, so a production Attach would still need the deterministic fixture
   to be driven through the S1AP transport boundary.
4. Separate-process Attach and same-eNB multi-UE remain unexecuted.

## 32. Next development recommendation

Do the integration in two reviewable commits, each with its own end-to-end test:

1. **eNB first**: give `EnbRrcBridge` an ID allocator supplied by
   `EnbMultiplexer`, create the pending S1 context from its setup callback, and
   route `InitialContextSetupRequest`/response through it while the existing
   E-RAB and GTP-U code stays authoritative. Test it by running two
   `UeSrb1Runtime` peers against one multiplexer through the real Uu socket.
2. **UE second**: add the RRC-establishment phase and the `SendNas` switch in
   `app.cpp`, gated by the `uu` block added here, then run the deterministic
   MME and the separate-process case.

Only after both should `LTE_EPS_ATTACH_OVER_SRB1_READY` be promoted, and only a
live Open5GS Attach may promote `LTE_OPEN5GS_ATTACH_ACCEPTED`.
