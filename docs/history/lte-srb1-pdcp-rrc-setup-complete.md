# SRB1 PDCP runtime and RRCConnectionSetupComplete

Work order: the SRB1 PDCP runtime work. Host morun. Branch develop.
Starting SHA 4bfc025d8f908889e9f7e3a8c18345dd790c83c5.
Commit for this phase: 57af18e46edfd8bb90fbdcf9359759d71b623839.

**Engineering: `ACCEPTED`.** The first LTE SRB1 control-plane
runtime exists and completes the procedure the work order names: a real
RRCConnectionRequest and RRCConnectionSetup on SRB0, SRB1 AM and PDCP
construction from the received configuration, a real RRCConnectionSetupComplete
through PDCP -> RLC AM -> simulated Uu -> RLC AM -> PDCP -> RRC decoder, and the
exact NAS payload delivered once at the upper-layer boundary. Workflow run
**45106436875** is 5/5 on the exact SHA of this commit.

## 1. Starting and final SHA

| Item | Value |
|---|---|
| Repository | https://github.com/YGone-001/RANWeave.git |
| Branch | `develop` |
| Starting HEAD = origin/develop | 4bfc025 |
| origin/master | 4f45e18 (frozen) |
| Previous exact-SHA CI | run 45099632280, 5/5 on 4bfc025 |
| Worktree at start | clean |

## 2. Transport correctness corrections

### 2.1 Endpoint role

`LteAmBearer` now carries an explicit `EndpointRole`. A UE transmits UPLINK and
accepts only DOWNLINK; an eNB the reverse; AMD and STATUS both use the
originating endpoint's direction. The role is a constructor argument, never
inferred from an incoming frame. On receive the bearer validates, in order:
association, direction, logical channel (DCCH), non-empty payload, and that the
payload decodes as AMD or STATUS by the D/C bit. A refused frame changes no RLC
state, delivers nothing, and increments the matching counter in `Refused()`.

The test relay no longer rewrites a frame's direction. It forwards what the
endpoint emitted, so a mislabelled frame must be refused by the receiver - and
three tests pin exactly that.

### 2.2 Socket pending frame

The previous `uu::Socket` kept a reordered outgoing frame in `pending_`, and
`Receive()` returned that slot as locally received traffic; the swap path also
sent the held frame to the *current* destination instead of its own. The
lifecycle is now:

- the held frame carries its own destination and is never returned by
  `Receive()`;
- the next send to the same destination swaps the pair (the newer frame first);
- a send to a different destination flushes the held frame to its own port first;
- `FlushPending()` releases it explicitly;
- `Close()` drops it and counts it in `PendingDropped()`.

Five direct `LinkModel` regressions cover local non-delivery, release by a later
frame, two destinations, duplicate/drop counts and close-with-pending.

## 3. SRB1 AM configuration mapping

`MapSrb1Configuration` resolves the six TS 36.331 fields through tables and a
tick ratio, never by casting:

| Field | Example | Runtime |
|---|---|---|
| t-PollRetransmit | `ms15` (enumerator 2) | `pollTicks = 15` |
| t-Reordering | `ms5` (1) / `ms0` (0) | `reorderingTicks = 5` / 0 = not started |
| t-StatusProhibit | `ms5` (1) | `prohibitTicks = 5` |
| pollPDU | `p8` (1) / `pInfinity` (7) | `pollPdu = 8` / 0 = disabled |
| pollByte | `kB50` (1) / `kBinfinity` (14) | `pollByte = 50` bytes / 0 |
| maxRetxThreshold | `t8` (5) | `maxRetx = 9` transmissions |

One tick is one millisecond of simulated time, expressed as
`Srb1DefaultTickMilliseconds` and applied as `ceil(ms / tick)`; a test with a
5 ms tick proves the conversion is not the enumerator. Spare enumerators, an SRB
identity other than 1, a zero tick and every table overflow raise
`Srb1ConfigException` naming the field. The eNB maps the exact message it offers
(`EnbInitialAccess::SetSetup`), so the two endpoints cannot disagree, and a test
compares all six resolved values at both ends.

The entity gained the two counter-based poll triggers this needs
(`pollPdu`, `pollByte`); both default to 0, so the accepted the RLC AM and SRB1 work1 behaviour is
unchanged.

## 4. PDCP PDU format and evidence

Pre-security SRB1, TS 36.323 6.2.2:

```text
octet 1   R | R | R | SN(5)      three reserved bits, zero on both sides
octet 2.. Data                   no MAC-I, no ciphering
```

A test pins `pdu.size() == 1 + sdu.size()`, `pdu[0] == 0x00` for SN 0 and exact
payload bytes including 0x00 and 0xFF. On the wire the SetupComplete PDCP PDU is
16 octets: one header octet and the 15-octet UPER message (12-octet NAS plus
3 octets of RRC framing). The eNB's RLC delivers a PDCP PDU byte-identical to the
one the UE's PDCP produced (`enb.PdcpPdusOf(assoc)[0] == ue.Evidence().lastPdcpPdu`).

The initial AS security work `PdcpSecurityEntity` is untouched and deliberately not called:
before SecurityModeCommand there is no algorithm and no key, so a protected PDU
would be unverifiable by the peer.

## 5. PDCP SN and COUNT

- SN is 5 bits, modulus 32; COUNT = `HFN << 5 | SN`.
- 40 successive transmissions carry SN 0..31 then 0..7, reach COUNT 40, HFN 1 and
  next SN 8; the receiver reaches the same state in order.
- Reception accepts exactly the expected SN and advances COUNT, incrementing the
  HFN at the wrap.
- Refusals: `MALFORMED_PDU` (shorter than the header), `RESERVED_BITS_SET`,
  `DUPLICATE` (SN behind), `OUT_OF_SEQUENCE` (SN ahead), `COUNT_EXHAUSTED`,
  `RELEASED`.
- TX and RX counters are separate members, and each eNB context keeps its own RX
  count with an untouched TX count, which the multi-UE test asserts.

## 6. RRCConnectionSetupComplete UPER evidence

Encoded and decoded with the generated `UL-DCCH-Message` /
`RRCConnectionSetupComplete` / `RRCConnectionSetupComplete-r8-IEs` /
`DedicatedInfoNAS` types. The codec refuses a transaction id outside 0..3, a
selected PLMN outside 1..6, an empty NAS and a NAS above 1500 octets, and refuses
to decode a different UL-DCCH message. The round trip is asserted byte-for-byte
on the NAS payload, and the decoded transaction identifier is compared with the
one the setup carried.

## 7. Exact end-to-end message sequence

Observed by the link node in the passing run:

```text
r1 ue->enb sent ul CCCH len=6     RRCConnectionRequest  (SRB0 / RLC TM)
r2 enb->ue sent dl CCCH len=7     RRCConnectionSetup    (SRB0 / RLC TM)
r3 ue->enb sent ul AMD sn=0 len=18   SetupComplete      (SRB1 / RLC AM, DCCH)
r4 enb->ue sent dl STATUS ack=1 nacks=0 len=2
```

18 octets is the two-octet AMD header plus the 16-octet PDCP PDU. The data path
is exactly `RRC -> PDCP -> RLC AM -> Uu -> RLC AM -> PDCP -> RRC`; no layer is
bypassed and no endpoint calls the other's entity.

With the first SRB1 PDU lost:

```text
r3  ue->enb lost ul AMD sn=0 len=18
r18 ue->enb sent ul AMD sn=0 poll len=18   (t-PollRetransmit = ms15)
r19 enb->ue sent dl STATUS ack=1 nacks=0 len=2
```

With the first acknowledgement lost:

```text
r3  ue->enb sent ul AMD sn=0 len=18
r4  enb->ue lost dl STATUS ack=1 nacks=0 len=2
r18 ue->enb sent ul AMD sn=0 poll len=18
r19 enb->ue sent dl STATUS ack=1 nacks=0 len=2
```

## 8. UE and eNB state transitions

UE: `RRC_IDLE` -> `RRC_CONNECTION_REQUEST_PENDING` -> `RRC_SRB1_CONFIGURING`
(SRB1 AM and PDCP built from the received configuration) ->
`RRC_CONNECTION_COMPLETE_PENDING` after the SetupComplete submission ->
`RRC_CONNECTED` only when RLC acknowledges that PDU.

eNB: `RRC_SETUP_PENDING` after the setup, then `RRC_CONNECTED` only after a
decoded SetupComplete with the expected transaction id and PLMN. A second
SetupComplete, or any message before the setup, is refused and does not change
the state.

## 9. NAS payload evidence

The 12-octet test NAS `07 41 71 08 09 10 11 12 13 14 15 16` is delivered to the
eNB callback exactly once, byte-for-byte, with transaction id 0 and selected PLMN
1. The bytes are opaque to this phase: the callback is the boundary and nothing
routes them into S1AP.

## 10. Loss recovery

A lost SetupComplete is recovered by RLC AM, not by an application retry: the UE
produced exactly one PDCP PDU and one RRC message (`evidence.pdcpPdus == 1`,
`rrcMessages == 1`), the entity recorded exactly one RLC retransmission, and the
eNB's NAS callback fired once. A duplicated PDU, a delayed PDU overtaken by its
retransmission, and a lost STATUS all finish with one delivery and one PDCP SN
consumed.

## 11. Separate-process evidence

The UE runs in its own process with its own RRC state, PDCP entity, RLC AM entity
and socket; the supervisor owns the eNB endpoint only. The child reports its own
final state, PDCP SN, PDCP PDU count, RLC VT(A)/VT(S) and NAS length, and exits 0
only when it reached `RRC_CONNECTED`. The supervisor asserts the same NAS bytes,
transaction id 0, one delivery, and `VT(A) == VT(S) == 1` from the child's report.
The supervisor never reads or modifies the child's entities, and the loop is
bounded on both sides.

## 12. Multi-UE isolation

Two UE contexts on one eNB radio, associations 0x6201 and 0x6202. UE A's first
SRB1 PDU is lost while UE B is undisturbed: B reaches `RRC_CONNECTED` and
delivers its NAS first, A still in `RRC_SETUP_PENDING`; A then recovers on its own
retransmission. The callback records `(0x6202, nasB)` before `(0x6201, nasA)`.
Each context keeps its own PDCP RX count (1) and TX count (0), and both UEs
started at SN 0.

## 13. Four validation configurations

| Configuration | Result |
|---|---|
| GCC Release | **968/968 cases, 144192/144192 assertions**, 4 skipped |
| Clang 17 Release | **968/968 cases, 144192/144192 assertions**, 4 skipped |
| ASan + UBSan (Debug) | **968/968 cases, 144192/144192 assertions**, no sanitizer finding |
| Coverage (Debug, gcov) | **968/968 cases, 144192/144192 assertions** |

The baseline was 942 cases and 143757 assertions. The 26 new cases are
`test/lte/uu_socket.cpp` (5 cases, 58 assertions), `test/lte/srb1_runtime.cpp`
(18 cases, 337 assertions) and three additions to `test/lte/lte_am_uu.cpp`
(17 -> 20 cases, 224 -> 255 assertions); the capability test gained three
assertions. Nothing is counted twice.

## 14. Four privileged LTE cases

Run under `unshare --net` with `RANWEAVE_RUN_PRIVILEGED_TUN_TESTS=1` and
`--no-skip`, one invocation per case:

| Case | Result |
|---|---|
| connected-mode handover between two real eNBs | 1/1, 135 assertions |
| MME-controlled core path migration and source release | 1/1, 142 assertions |
| real TUN mobility restoration and user-plane round trip | 1/1, 49 assertions |
| dedicated bearer surviving three paging restorations | 1/1, 101 assertions |

## 15. Exact-SHA CI

Workflow run **45106436875** (workflow Test, event push, branch develop) on head
SHA **57af18e46edfd8bb90fbdcf9359759d71b623839**: **completed, conclusion
success**, created 2026-11-23T03:30:59Z, updated 2026-11-23T03:38:11Z. All five
jobs are success:

| Job | Conclusion | Window (UTC) |
|---|---|---|
| Build and test (gcc) | success | 03:31:01 - 03:35:17 |
| Build and test (clang) | success | 03:31:01 - 03:35:40 |
| Test (ASan + UBSan) | success | 03:31:02 - 03:38:10 |
| Coverage | success | 03:31:02 - 03:34:53 |
| Privileged LTE Mobility TUN Integration | success | 03:31:02 - 03:33:53 |

Remote state after the push: origin/develop = 57af18e, origin/master still
4f45e18 (frozen), worktree clean.

CI closes the build and test evidence for this commit. It does not change
section 18: no downlink SRB1 messages, no AS security, no NAS/S1AP migration and
no radio execution remain as stated.

## 16. Capability state

| Capability | Value | Evidence |
|---|---|---|
| `SRB1_RLC_AM_READY` | **true** | bearer role, validation and Uu acceptance |
| `SRB1_PDCP_RUNTIME_READY` | **true** | pre-security SRB PDCP entity and its tests |
| `RRC_CONNECTION_RUNTIME_READY` | **true** | the complete procedure, in-process and across two processes |
| `AS_SMC_RUNTIME_READY` | false | no SecurityMode message is carried over SRB1 yet |
| `AS_INITIAL_SECURITY_ACTIVATION_READY` | false | depends on the above |
| `HANDOVER_SECURITY_READY` | false | unchanged |
| `UE_RADIO_EXECUTION_READY` | false | no radio execution |
| `LIVE_HANDOVER_EXECUTION_READY` | false | derived, and its prerequisites are missing |

The three new entries are part of the existing capability assessment, each with
the fact it rests on; no caller can set them.

## 17. Acceptance gate matrix

| Gate | Status |
|---|---|
| B2-G1 Baseline and exact SHA verified | PASS |
| B2-G2 UE/eNB Bearer role implemented | PASS |
| B2-G3 Correct UL/DL direction for AMD and STATUS | PASS - trace labels asserted |
| B2-G4 Incoming direction validation | PASS |
| B2-G5 Association and DCCH validation | PASS |
| B2-G6 Socket pending-frame lifecycle corrected | PASS |
| B2-G7 No local delivery of outgoing delayed frames | PASS |
| B2-G8 Direct Socket reordering regressions pass | PASS - 5 cases |
| B2-G9 SRB1 AM configuration mapping correct | PASS |
| B2-G10 Initial-security PDCP semantics verified | PASS - no MAC-I, no ciphering, documented and pinned |
| B2-G11 SRB1 PDCP runtime implemented | PASS |
| B2-G12 PDCP SN and COUNT progression correct | PASS |
| B2-G13 PDCP SN wraparound | PASS - SN 0..39, HFN 1 |
| B2-G14 Malformed PDCP PDU rejected | PASS |
| B2-G15 RRCConnectionSetupComplete UPER codec | PASS |
| B2-G16 Transaction identifier validation | PASS |
| B2-G17 Dedicated NAS payload preservation | PASS |
| B2-G18 UE SRB1 establishment | PASS |
| B2-G19 eNB SRB1 establishment | PASS |
| B2-G20 Actual PDCP-to-RLC AM binding | PASS |
| B2-G21 Actual RLC AM-to-PDCP binding | PASS |
| B2-G22 SetupComplete traverses simulated Uu | PASS |
| B2-G23 RLC AM loss recovery | PASS |
| B2-G24 Duplicate SetupComplete cannot duplicate NAS delivery | PASS |
| B2-G25 Separate-process complete RRC establishment | PASS |
| B2-G26 Multi-UE isolation | PASS |
| B2-G27 Context release and stale-event handling | PASS |
| B2-G28 Existing the EPS attach programme-A/the EPS attach programme-B1 regression | PASS |
| B2-G29 Existing PDCP security and AS security regression | PASS |
| B2-G30 Existing NR regression | PASS |
| B2-G31 GCC Release | PASS |
| B2-G32 Clang Release | PASS |
| B2-G33 ASan + UBSan | PASS |
| B2-G34 Coverage | PASS |
| B2-G35 Four privileged LTE integration cases | PASS |
| B2-G36 No live EPC modification | PASS - no EPC contact |
| B2-G37 AGENTS.md and technical documentation updated | PASS |
| B2-G38 Capability governance correct | PASS |
| B2-G39 Exact-SHA GitHub CI 5/5 | PASS - run 45106436875 on 57af18e |
| B2-G40 Final report completed | PASS |

## 18. Remaining limitations

- Downlink SRB1 messages do not exist: the eNB sends only RLC STATUS on SRB1, so
  there is no RRCConnectionReconfiguration, no SecurityModeCommand and no second
  uplink message. The PDCP SN therefore only reaches 0 on the wire; the
  wraparound is pinned directly on the PDCP entity.
- No AS security: no MAC-I, no ciphering, no key material anywhere on this path.
- No SRB2, no DRB PDCP, no re-establishment, no PDCP status report, no PDCP
  discard.
- Reordering across different SNs is an RLC-level behaviour covered by the RLC AM and SRB1 work1
  suite; at the RRC level one data PDU exists per connection, so the SRB1 test
  exercises a delayed original overtaken by its retransmission instead.
- The NAS payload stops at a callback. Nothing maps it to S1AP, and the legacy
  NAS path is untouched.
- No real radio: no PRACH, no MAC scheduling, no C-RNTI. `RRC_CONNECTED` means
  this simulated procedure completed.

## 19. the EPS attach programme-C handoff

the EPS attach programme-C is the next workstream and no documentation-only phase sits between it and
this one. It must: carry SecurityModeCommand/Complete over this SRB1 bearer, put
an activated `PdcpSecurityEntity` on the path without weakening its guarantees,
move NAS into RRCConnectionSetupComplete's `dedicatedInfoNAS` caller and
S1AP, and keep the pre-security profile for the messages that precede activation.
