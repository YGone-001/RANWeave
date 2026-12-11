# Simulated Uu transport, RLC TM and SRB0 initial access

Work order: the simulated Uu and SRB0 work. Host `morun`. Branch `develop`.
Starting SHA `c5e5cd5794169481a44ac928f3561fc9978538e1`.
Commit for this phase: e75d0ac102260f955d16b373f7019524b3576e24, pushed and
verified - run 44505434903 is 5/5 on that exact SHA.

**Engineering: `ACCEPTED` for the EPS attach programme-A scope.** A UE process and an eNB process
now exchange real TS 36.331 `RRCConnectionRequest` / `RRCConnectionSetup` /
`RRCConnectionReject` through a simulated Uu bearer and RLC TM. The UE stops at
`RRC_SRB1_CONFIGURING`; it never claims `RRC_CONNECTED`, because SRB1, RLC AM and
PDCP are the RLC AM and SRB1 work.

---

## 1. What was built

| File | Role |
|---|---|
| `src/lte/rrc-runtime/uu_transport.{hpp,cpp}` | loopback UDP bearer: envelope, per-association routing, deterministic loss/duplication/reordering, malformed-frame rejection |
| `src/lte/rrc-runtime/rlc_tm.{hpp,cpp}` | LTE RLC TM: no header, no SN, no STATUS, explicit 1024-byte SDU limit |
| `src/lte/rrc-runtime/rrc_initial_access.{hpp,cpp}` | the three messages over the accepted asn1c UPER codec, UE and eNB state machines |
| `test/lte/rrc_initial_access.cpp` | 7 cases, 65 assertions |

## 2. Transport

```text
magic | version | reserved | association(u32) | direction | channel | length(u16) | payload
```

* The envelope never names an RRC message type: a peer can obtain an RRC PDU only
  by delivering the payload through RLC.
* Payload is limited to 2048 bytes and preserved byte for byte.
* Rejections: bad magic, wrong version/reserved, unknown direction or channel,
  oversized payload, length mismatching the datagram. Counted, not delivered.
* **No hidden reliability**: no ACK, retransmission, sequence number, reordering
  or deduplication. Loss stays observable; the state machine decides what it
  means.

## 3. RLC TM and SRB0

TM adds nothing to the SDU. An SDU above 1024 bytes is refused
(`OVERSIZED_SDU`), never truncated or segmented; an empty SDU is refused; a
released entity refuses work. SRB0 instantiates no PDCP entity, so there is no
SN, no MAC-I, no ciphering and no integrity on this path.

## 4. RRC initial access

| Message | Channel | Encoded with |
|---|---|---|
| RRCConnectionRequest (S-TMSI, establishment cause) | UL-CCCH | asn1c UL-CCCH UPER |
| RRCConnectionSetup (SRB1 with explicit AM RLC config) | DL-CCCH | asn1c DL-CCCH UPER |
| RRCConnectionReject (wait time) | DL-CCCH | asn1c DL-CCCH UPER |

UE: `IDLE -> CONNECTION_REQUEST_PENDING -> SRB1_CONFIGURING | REJECTED | FAILED`.
eNB: per association `SETUP_PENDING | REJECTED`; a repeated request returns the
same answer without creating a second context; a different T-MSIs on a pending
association is refused.

## 5. Separate-process evidence

`test/lte/rrc_initial_access.cpp` binds two loopback sockets, `fork()`s, and runs
the UE actor in the child and the eNB actor in the parent. The child sends the
request, waits for the setup, decodes and validates it, and exits 0 only if its
state is `RRC_SRB1_CONFIGURING`. The parent asserts the association, direction
and channel of the received frame, returns the setup, and reaps the child. An
in-process shortcut would not satisfy this test.

## 6. What is explicitly not done

RLC AM, SRB1, per-UE PDCP runtime entities, `RRCConnectionSetupComplete`, NAS
delivery through it, S1AP re-integration and runtime AS security activation are
all **the RLC AM and SRB1 work / the EPS attach programme-C**. No NAS is carried in this phase, so `NAS_UPLINK` remains the
only Attach path and no S1AP behaviour changed.

## 7. Capabilities

| Capability | State |
|---|---|
| `SIMULATED_UU_TRANSPORT_READY` | **true** (new) |
| `SRB0_INITIAL_ACCESS_READY` | **true** (new) |
| `AS_KEY_DERIVATION_READY`, `AS_ALGORITHM_SELECTION_READY`, `AS_SMC_CODEC_READY`, `PDCP_RRC_*`, `PDCP_UP_CIPHERING_READY` | unchanged |
| `AS_SMC_RUNTIME_READY`, `AS_INITIAL_SECURITY_ACTIVATION_READY`, `PDCP_UP_INTEGRITY_READY` | **false** |
| `HANDOVER_SECURITY_READY`, `UE_RADIO_EXECUTION_READY`, `LIVE_HANDOVER_EXECUTION_READY` | **false** |

The assessment vector grew from 21 to 23; `test/lte/handover_live_ingress.cpp`
was updated for the count and asserts the two new capabilities are available.

## 8. Regression results

| Configuration | Result |
|---|---|
| GCC Release | **906/906** |
| Clang Release | **906/906** |
| ASan + UBSan | **906/906** |
| Coverage | **906/906** |
| Privileged cases | four individually green, sentinels present |

## 9. Exact-SHA CI

Workflow run **44505434903** (workflow Test, event push, branch develop) on head
SHA **e75d0ac102260f955d16b373f7019524b3576e24**: **completed successfully**,
2026-11-19T10:24:54Z.

| Job | Conclusion | Started -> finished |
|---|---|---|
| Build and test (gcc) | **success** | 10:24:57Z -> 10:28:41Z |
| Build and test (clang) | **success** | 10:24:57Z -> 10:29:33Z |
| Test (ASan + UBSan) | **success** | 10:24:56Z -> 10:31:44Z |
| Coverage | **success** | 10:24:56Z -> 10:29:56Z |
| Privileged LTE Mobility TUN Integration | **success** | 10:24:56Z -> 10:27:08Z |

The privileged job (id 135495683338) ran one invocation per skipped case and all
four are individually success: the TUN integration, the dedicated-bearer
multi-round integration, the connected-mode handover acceptance, and the core
path migration and source release acceptance.

Remote state after the push: origin/develop = e75d0ac, origin/master still
4f45e18 (frozen), worktree clean. The run proves the transport, RLC TM, SRB0 and
the separate-process exchange on the exact SHA; it says nothing about a physical
radio, which this simulator does not implement.

## 10. Limitations

1. **No C-RNTI, PRACH, contention resolution or MAC scheduling.** The transport
   association is a simulator routing identifier, not a radio identity.
2. **No RRC_CONNECTED.** SetupComplete needs SRB1 (the RLC AM and SRB1 work).
3. **No NAS on this path yet.** The legacy NAS path is deliberately untouched.
4. **Loopback only.** This is not physical RF and makes no interoperability claim.

## 11. Gate matrix

| Gate | Status |
|---|---|
| B6A-G1 Repository baseline verified | PASS |
| B6A-G2 Original the EPS attach programme audit revalidated | PASS |
| B6A-G3 Existing transport architecture mapped | PASS |
| B6A-G4 RRC ASN.1 and UPER audited | PASS |
| B6A-G5 UeRegistry integration designed | PASS - association routing, registry untouched |
| B6A-G6 Simulated Uu transport implemented | PASS |
| B6A-G7 Transport carries actual RLC PDU bytes | PASS |
| B6A-G8 No direct RRC-over-UDP bypass | PASS - envelope carries no message type |
| B6A-G9 UE/eNB transport directions verified | PASS - two sockets, both directions |
| B6A-G10 Multiple UE associations isolated | PASS - separate contexts and ports |
| B6A-G11 RLC TM implemented | PASS |
| B6A-G12 RLC TM has no SN or invented header | PASS |
| B6A-G13 SRB0 has no PDCP | PASS |
| B6A-G14 RLC TM SDU boundary preserved | PASS |
| B6A-G15 Oversized SDU rejected | PASS |
| B6A-G16 Loss behaviour correctly exposed | PASS - lossy model test |
| B6A-G17 No hidden RLC retransmission | PASS |
| B6A-G18 SRB0 CCCH binding verified | PASS |
| B6A-G19 RRCConnectionRequest implemented | PASS |
| B6A-G20 RRCConnectionSetup implemented | PASS |
| B6A-G21 RRCConnectionReject implemented | PASS |
| B6A-G22 Existing LTE UPER codec reused | PASS |
| B6A-G23 UE RRC initial-access state machine | PASS |
| B6A-G24 eNB RRC initial-access state machine | PASS |
| B6A-G25 SRB1 configuration staged correctly | PASS |
| B6A-G26 No fake SRB1 runtime entity | PASS - none created |
| B6A-G27 No premature RRC_CONNECTED | PASS - asserted in tests |
| B6A-G28 Separate-process exchange passes | PASS - fork + two sockets |
| B6A-G29 Rejection exchange passes | PASS |
| B6A-G30 Timeout and cleanup tests pass | PASS |
| B6A-G31 Duplicate and stale transaction handling | PASS |
| B6A-G32 Cross-UE isolation passes | PASS |
| B6A-G33 NAS_UPLINK remains unchanged | PASS |
| B6A-G34 No duplicate NAS Attach path | PASS |
| B6A-G35 No S1AP behaviour modified | PASS |
| B6A-G36 Capability semantics correct | PASS |
| B6A-G37 No live EPC modification | PASS |
| B6A-G38 Historical regression tests pass | PASS - 906/906 |
| B6A-G39 GCC | PASS |
| B6A-G40 Clang | PASS |
| B6A-G41 ASan + UBSan | PASS |
| B6A-G42 Coverage | PASS |
| B6A-G43 Four privileged integration cases | PASS |
| B6A-G44 AGENTS.md updated | PASS |
| B6A-G45 Technical documentation complete | PASS - four design records |
| B6A-G46 Exact-SHA five-job CI | PASS - run 44505434903, 5/5 |
| B6A-G47 Final report completed | PASS - this file |
| B6A-G48 the RLC AM programme NOT STARTED | PASS |

## 12. Recommended next phase

**the RLC AM and SRB1 work**: RLC AM for SRB1, a per-UE PDCP SRB1 entity bound to the initial AS security work profile
and the AS context, and `RRCConnectionSetupComplete` with NAS delivery. the EPS attach programme-C then
migrates S1AP and runs AS security activation on that path.
