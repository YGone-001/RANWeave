# LTE RLC AM over the simulated Uu

Work order: the RLC AM over Uu work. Host morun. Branch develop.
Starting SHA fee59a3d0b0782b195489c024e921f6ff09e3636.
Commit for the first delivery of this phase: c0909fc5def5a76278009674a4824bd180d79cb5
(`PARTIALLY_ACCEPTED`: bearer over the socket, in-process harness and NR trace
still open).
Commit for this continuation: 4bfc025d8f908889e9f7e3a8c18345dd790c83c5.

**Engineering: `ACCEPTED`.** The AM entity completes every scenario the work
order names over the real the EPS attach programme-A socket transport, in one process and across two,
and the three gaps of the first delivery are closed: the in-process socket
harness now exists, the deterministic loss matrix runs over Uu, and the NR
encoder/decoder call paths are traced. Workflow run **45099632280** is 5/5 on the
exact SHA of this commit.

## 1. Repository baseline

| Item | Value |
|---|---|
| Repository | https://github.com/YGone-001/RANWeave.git |
| Branch | `develop` |
| Work order expected HEAD | fee59a3 (this phase's start) |
| HEAD at the start of this continuation | c0909fc = origin/develop |
| origin/master | 4f45e18 (frozen) |
| Worktree | clean |

The work order's expected HEAD was already advanced by c0909fc, which is this
same phase's first commit and is `PARTIALLY_ACCEPTED` by its own report. The
baseline check therefore compared the two commits rather than stopping: c0909fc
changes only the bearer, two tests and the C3 report, and its report names
exactly the gaps this continuation closes. Nothing before it was rewritten.

## 2. NR encoder/decoder audit (read-only)

`src/lib/rlc/entity_am.cpp` (937 lines) and its helpers were read, not changed.

| Step | Function and location |
|---|---|
| Entity construction | `AmEntity::AmEntity` entity_am.cpp:24 - `snModulus = 1 << snLength`, `windowSize = snModulus / 2`, asserts 12 or 18 bit SN |
| Factory, only caller | `rlc::NewAmEntity` rlc.cpp:27; the only construction site is the NTS test harness `RlcTask` test.cpp:86 (12-bit SN, 32 KB buffers, 400 ms timers) |
| State reset | `clearEntity` entity_am.cpp:43 |
| SN arithmetic | :79-109 - `modulusRx/Tx` relative to RX_Next / TX_Next_Ack, `snCompareRx/Tx`, `isInReceiveWindow`, `windowStalling` |
| PDU construction | `createPdu` :513 - STATUS first, then retransmission buffer, then new data |
| New AMD | `createTxPdu` :689 - assigns `sn = txNext`, segments via `func::AmPerformSegmentation` func.hpp:140, advances `txNext` only on `si::hasLast`, moves the segment to the wait buffer, decides P from pollPDU / pollByte / window stalling |
| AMD serialization | `generateAmdForSdu` :752 - sets P, resets the poll counters, `POLL_SN = txNext - 1`, starts t-PollRetransmit, then `RlcEncoder::EncodeAmd` encoder.cpp:137 |
| Header size | `func::AmdPduHeaderSize` func.hpp:119 - 2 octets, +1 for 18-bit SN, +2 when the SO field is present |
| Reception dispatch | `receivePdu` :159 - D/C selects `DecodeAmd` encoder.cpp:93 or, after the CPT check, `DecodeStatus` encoder.cpp:166 |
| AMD receive checks | `receiveAmdPdu` :184 - rejects a bad SO for the SI, empty data, a full RX buffer, an out-of-window SN and an already received byte range (`func::IsAlreadyReceived` func.hpp:397), then inserts with `func::InsertToRxBuffer` func.hpp:522 |
| Delivery | `actionsOnReception` :258 - advances RX_Next_Highest, reassembles with `func::Reassemble` func.hpp:541 when all segments are in, delivers, advances RX_Highest_Status and RX_Next, starts/stops t-Reassembly |
| STATUS construction | `createStatusPdu` :540 - `func::FindMissingBlock` func.hpp:275 produces the NACK blocks, 0xFFFF means "to the end", ACK_SN is computed separately, t-StatusProhibit starts |
| STATUS reception | `receiveStatusPdu` :340 - stops t-PollRetransmit when the report covers POLL_SN, `ackReceived` :386 moves wait-buffer segments below ACK_SN to the ack buffer, `nackReceived` :426 uses `func::SoOverlap` func.hpp:212, `considerRetransmission` :480 counts and raises `maxRetransmissionReached`, `checkForSuccessIndication` :491 releases acked SDUs |
| Segmentation | `func::AmPerformSegmentation` func.hpp:140 - the input segment becomes the transmitted part, the remainder is returned with `si::asNotFirst/asNotLast` and `so = so + size` |
| Timers | `timerCycle` :783 over `RlcTimer::cycle` utils.hpp:174 (`currentTime > startedAt + period`); `actionsOnReassemblyTimerExpired` :793; `actionsOnPollRetransmitTimerExpired` :828 (highest SN, then any, all its segments to the retransmission buffer, `forcePoll`) |
| Data volume | `calculateDataVolume` :875, `estimateStatusSize` :892 (encodes a STATUS into a scratch buffer with no side effects) |

NR-specific assumptions that would be wrong for LTE, and why the two stay apart:
12/18-bit SN with a 2-bit SI, a 16-bit SO field with `0xFFFF` as the "to the
end" sentinel, an 8-bit NACK range capped at 255, `windowSize = modulus / 2`,
and absolute-time timers in milliseconds. The LTE codec uses 10-bit SN, 11-bit LI,
RF/LSF and `0x7FFF`; `src/lte` links `lte-rrc-runtime` and never includes
`entity_am.hpp`. `src/lib/rlc` was not modified.

One finding worth recording: in this repository the NR AM entity has no
production bearer. Its only construction site is the NTS test task in
`src/lib/rlc/test.cpp`, so "existing NR regression" here means that harness and
the codec unit tests, not a live NR data path.

## 3. Single-process Uu architecture

```text
UuSession
  ue  : LteAmBearer(entity_ue , socket_ue , peer = relay.uePort)   association A
  enb : LteAmBearer(entity_enb, socket_enb, peer = relay.enbPort)  association A
  relay : UuRelay(ueSide, enbSide)  -- the link, not an entity
```

`LteAmBearer` (src/lte/rrc-runtime/lte_am_bearer.{hpp,cpp}) moves one
`uu::Socket` in, owns one `LteAmEntity`, and binds the entity's sender and
deliverer to it. `Pump(timeoutMs)` receives at most one frame, checks the
association and dispatches on the D/C bit; `Tick()` drives the three timers.
Neither endpoint's entity is reachable from the test except through its own
bearer.

The relay is a test-owned node with two sockets, one facing each endpoint. It
decodes every frame with the LTE codec, applies the configured impairment, and
re-emits it on the other socket: every byte therefore crosses a real loopback
datagram twice, and the transport itself is unchanged. It never repairs a loss
and never fabricates an ACK.

A round is: relay pump, both endpoints drain what is queued, then both tick once.

## 4. Independent process architecture

```text
supervisor (test process)                UE process
  UuRelay(ueSide, enbSide)  <-- pipe --  its own LteAmBearer
  LteAmBearer(entity_enb)                socket bound to port P_ue
  frame log + delivered SDUs             its own VtS/VtA/retransmission report
```

The UE child builds its entity and socket itself and writes its port through a
pipe; the supervisor reads that port, sets the relay peers, and only then starts
pumping. When the child has acknowledged everything it writes a `ChildReport`
(`vtS`, `vtA`, transmissions, retransmissions) and exits 0. Reconciliation is a
comparison of the supervisor's own decoded frame log with that report; the
supervisor never inspects or modifies the child's entity state, and the child
holds no handle on the eNB endpoint or the relay (it closes the inherited
descriptors before binding).

## 5. Actual serialized PDU evidence

From `lte/rlc-am-uu/an sdu crosses the uu socket and the status releases the buffer`:

```text
r1 ue->enb sent AMD sn=0 len=5
r2 enb->ue sent STATUS ack=1 nacks=0 len=2
```

Five octets is the two-octet AMD header plus three data bytes; two octets is
`D/C|CPT|ACK_SN(10)|E1` plus one padding bit. From
`lte/rlc-am-uu/a lost amd pdu is nacked and retransmitted with a poll`:

```text
r1  ue->enb lost AMD sn=0 len=4
r11 ue->enb sent AMD sn=0 poll len=4
r12 enb->ue sent STATUS ack=1 nacks=0 len=2
```

From `lte/rlc-am-uu/a lost status is recovered by the poll timer without a false ack`:

```text
r1  ue->enb sent AMD sn=0 len=3
r2  enb->ue lost STATUS ack=1 nacks=0 len=2
r11 ue->enb sent AMD sn=0 poll len=3
r12 enb->ue sent STATUS ack=1 nacks=0 len=2
```

`VT(A)` is still 0 at r10 - the lost report is not treated as an
acknowledgement - and the buffer is released only after the r12 report.

## 6. Deterministic impairment

`UuRelay` applies one rule per direction, counted per PDU type, so every run is
reproducible without a sleep and without a random seed.

| Rule | Effect |
|---|---|
| `dropAmdAt` | the Nth AMD PDU is not delivered |
| `dropStatusAt` / `dropAllStatus` | the Nth or every STATUS PDU is not delivered |
| `splitAmdAt` + `splitSo` | the Nth AMD PDU is re-encoded as two AMD segments; one is delivered and the other is lost (`splitKeepTail` chooses which) |
| `duplicateAmdAt` | the Nth AMD PDU is delivered twice |
| `reorderAmdAt` | the Nth AMD PDU is held until the next one has been delivered |
| `delayAmdAt` + `delayRounds` | the Nth AMD PDU is held for a fixed number of rounds |

Scenario mapping:

| Scenario | Test |
|---|---|
| A normal | `an sdu crosses the uu socket and the status releases the buffer` |
| B whole-PDU loss | `a lost amd pdu is nacked and retransmitted with a poll` |
| C partial loss | `a missing byte range is nacked and re-segmented over the uu` |
| D STATUS loss | `a lost status is recovered by the poll timer without a false ack` |
| E duplication | `a duplicated pdu that arrives before its gap is delivered once` |
| F reordering | `reordering is buffered and delivered in sequence` |
| G LI preservation | `concatenated sdus keep their li chain across a retransmission`, `a lost head segment is replaced with its li chain intact` |

## 7. Partial NACK recovery

Observed on the wire (`a missing byte range ...`):

```text
r1 ue->enb sent AMD sn=0 so=0 len=10
r1 ue->enb lost AMD sn=0 so=6 lsf len=10
r2 enb->ue sent STATUS ack=0 nacks=1 so=6..32767 len=8
r3 ue->enb sent AMD sn=0 so=6 lsf len=10
r7 enb->ue sent STATUS ack=1 nacks=0 len=2
```

The receiver names exactly `[6, 0x7FFF)`; the transmitter slices the stored Data
field at 6, marks LSF because the slice reaches the end, and keeps SN 0. The
receiver reassembles 12 bytes and delivers one SDU, then acknowledges
cumulatively.

## 8. LI preservation

Two separate rules were missing and are now implemented:

1. **Whole-PDU retransmission** already re-sent the stored LI chain. Pinned by
   `concatenated sdus keep their li chain across a retransmission`: the lost PDU
   and its retransmission both carry two LIs and have identical length.
2. **A replacement segment starting at offset zero** now carries the chain, and
   only when the prefix the chain describes fits inside the slice. Pinned by
   `a lost head segment is replaced with its li chain intact`:

```text
r1 ue->enb lost AMD sn=0 so=0 li=2 len=15
r1 ue->enb sent AMD sn=0 so=8 lsf len=8
r2 enb->ue sent STATUS ack=0 nacks=1 so=0..7 len=8
r3 ue->enb sent AMD sn=0 so=0 li=2 len=15
r7 enb->ue sent STATUS ack=1 nacks=0 len=2
```

Three SDUs of 2, 3 and 7 bytes are delivered once each, in order.

## 9. Separate-process results

| Test | UE process report | Supervisor log |
|---|---|---|
| `separate ue process recovers a lost amd pdu` | VT(S)=1, VT(A)=1, retransmissions=1, exit 0 | lost AMD, polled AMD, STATUS ack=1, 9-byte SDU delivered |
| `separate ue process recovers a partial loss with a segment nack` | VT(S)=1, VT(A)=1, retransmissions=1, exit 0 | head delivered, tail lost, STATUS `5..0x7FFF`, replacement `so=5` of 11 octets, ACK, 12-byte SDU delivered |
| `separate ue process preserves an li chain across a lost pdu` | VT(S)=1, VT(A)=1, exit 0 | 2 LIs on both transmissions, three SDUs of 2/4/3 bytes delivered |

The normal separate-process exchange is covered by
`lte/rlc-am-bearer/an independent process receives over the uu transport`
(test/lte/lte_am.cpp), which still passes.

## 10. Multi-UE isolation

`two ue contexts keep independent state and associations` runs two sessions with
associations 0x41 and 0x42. With the first context's PDU dropped, the second
delivers and acknowledges within 20 rounds while the first still has VT(A)=0 and
an empty receive side; the first then recovers on its own and the second's
retransmission count stays 0. A frame carrying association 0x49 sent directly to
the first eNB's port is consumed and changes neither VR(R) nor the delivered
list.

Lifecycle: after `Release()` the entity is `RELEASED`, rejects `SubmitSdu` with
`std::logic_error`, and consumes the next PDU without delivering it. A
replacement session binds new ports, so a datagram queued for the old generation
cannot reach the new one.

## 11. Timer results

| Timer | Evidence |
|---|---|
| t-PollRetransmit | polled retransmission at round 11 with the peer silent; the frame carries P=1 and the same SN |
| t-Reordering | expiry re-reports the gap; VR(R) stays at the missing SN and the SDU is still delivered when the held PDU arrives |
| t-StatusProhibit | two reports six rounds apart while no delivery can reset the timer |
| maxRetx | unchanged; the existing failure test still passes |
| stale callbacks | a released entity ignores `Tick()` |

The reordering case is a behaviour change, recorded here rather than hidden: the
previous expiry moved `VR(R)` to `VR(H)`. Because the report is computed over
`[VR(R), VR(H))`, that made the missing SN unreportable and the SDU silently
lost. TS 36.322 5.2.2.4 updates RX_Highest_Status, not RX_Next, so the expiry now
keeps VR(R) and marks the report due.

## 12. Four validation configurations

| Configuration | Result |
|---|---|
| GCC Release | **942/942 cases, 143757/143757 assertions**, 4 skipped |
| Clang 17 Release | **942/942 cases, 143757/143757 assertions**, 4 skipped |
| ASan + UBSan (Debug) | **942/942 cases, 143757/143757 assertions**, no sanitizer finding |
| Coverage (Debug, gcov) | **942/942 cases, 143757/143757 assertions** |

The first coverage run hit one pre-existing flake in
`restoration/setup: bounded eight bearer capacity reports excess identities`
(`RegistryError: This radio endpoint already carries another active UE identity`);
the case and the whole suite pass on rerun, and the other three configurations
passed on the first attempt. Nothing in this phase touches the eNB UE registry.

New tests are not double counted: the baseline suite was 925 cases, the 17 new
`lte/rlc-am-uu/*` cases carry 224 assertions, and the 942 above includes them
once.

## 13. Privileged LTE cases

Run under `unshare --net` with `RANWEAVE_RUN_PRIVILEGED_TUN_TESTS=1` and
`--no-skip`, one invocation per case, against the tree of 4bfc025:

| Case | Result |
|---|---|
| `lte/handover/acceptance: a connected-mode handover executes end to end between two real eNBs` | 1/1 cases, 135 assertions |
| `lte/handover/acceptance: mme-controlled core path migration and source release complete an isolated s1 handover` | 1/1 cases, 142 assertions |
| `lte/ue_mobility_target: real TUN mobility restoration and user-plane round trip` | 1/1 cases, 49 assertions |
| `lte/ue_mobility_target: a dedicated bearer with a non-empty TFT survives three paging restorations on a real TUN` | 1/1 cases, 101 assertions |

## 14. Exact-SHA CI

Workflow run **45099632280** (workflow Test, event push, branch develop) on head
SHA **4bfc025d8f908889e9f7e3a8c18345dd790c83c5**: **completed, conclusion
success**, started 2026-11-23T02:20:23Z, updated 2026-11-23T02:27:07Z. All five
jobs are success:

| Job | Conclusion | Window (UTC) |
|---|---|---|
| Build and test (gcc) | success | 02:20:25 - 02:25:36 |
| Build and test (clang) | success | 02:20:25 - 02:26:32 |
| Test (ASan + UBSan) | success | 02:20:25 - 02:27:06 |
| Coverage | success | 02:20:25 - 02:24:14 |
| Privileged LTE Mobility TUN Integration | success | 02:20:26 - 02:23:23 |

Remote state after the push: origin/develop = 4bfc025, origin/master still
4f45e18 (frozen), worktree clean.

CI closes the build and test evidence for this commit. It does not change
section 17: the link-node re-segmentation, the generation limitation and the
absence of PDCP, SRB1 and RRC_CONNECTED remain as stated.

## 15. Gate matrix

| Gate | Status |
|---|---|
| C3-G1 Baseline verified | PASS |
| C3-G2 NR encoder/decoder call paths traced | PASS - section 2 |
| C3-G3 Existing LTE AM entity reused | PASS - same class, no rewrite |
| C3-G4 Existing the EPS attach programme-A Uu transport reused | PASS - `uu_transport` unchanged |
| C3-G5 Single-process UE/eNB socket integration | PASS |
| C3-G6 Actual serialized AMD PDU crosses Uu | PASS |
| C3-G7 Actual serialized STATUS crosses Uu | PASS |
| C3-G8 Normal bidirectional exchange | PASS |
| C3-G9 Whole-PDU loss recovery | PASS |
| C3-G10 Partial segment loss recovery | PASS |
| C3-G11 Receiver partial NACK over Uu | PASS |
| C3-G12 Sender partial retransmission over Uu | PASS |
| C3-G13 Segment reassembly over Uu | PASS |
| C3-G14 LI chain preservation under retransmission | PASS |
| C3-G15 Multiple SDU delivery exactly once | PASS |
| C3-G16 STATUS loss recovery | PASS |
| C3-G17 Duplicate handling | PASS - duplicate bytes merged, not concatenated |
| C3-G18 Reordering recovery | PASS |
| C3-G19 Deterministic impairment | PASS - table in section 6 |
| C3-G20 Independent UE/eNB processes | PASS |
| C3-G21 Separate-process normal exchange | PASS |
| C3-G22 Separate-process loss recovery | PASS |
| C3-G23 Separate-process partial NACK | PASS |
| C3-G24 Separate-process partial retransmission | PASS |
| C3-G25 Separate-process LI preservation | PASS |
| C3-G26 Independent process event evidence | PASS - pipe report reconciled with the frame log |
| C3-G27 Multi-UE isolation | PASS |
| C3-G28 Timer behavior preserved | PASS - one expiry action corrected, section 11 |
| C3-G29 Entity lifecycle and stale-event safety | PASS - with the generation limitation in section 17 |
| C3-G30 Existing LTE codec regression | PASS |
| C3-G31 Existing LTE AM regression | PASS |
| C3-G32 Existing C1 partial-NACK regression | PASS |
| C3-G33 Existing C2 LI regression | PASS |
| C3-G34 Existing NR regression | PASS |
| C3-G35 Existing RLC TM/SRB0 regression | PASS |
| C3-G36 No fake SRB1 activation | PASS - no capability changed |
| C3-G37 No live EPC modification | PASS - no EPC contact this phase |
| C3-G38 GCC Release passes | PASS |
| C3-G39 Clang Release passes | PASS |
| C3-G40 ASan + UBSan passes | PASS |
| C3-G41 Coverage passes | PASS - see the flake note in section 12 |
| C3-G42 Four privileged LTE cases pass | PASS |
| C3-G43 AGENTS.md updated | PASS |
| C3-G44 Technical documentation complete | PASS - four new records plus the entity record |
| C3-G45 Exact-SHA CI 5/5 passes | PASS - run 45099632280 on 4bfc025 |
| C3-G46 Original R2/C1/C2 gate matrices reconciled | PASS - table below |
| C3-G47 Final report completed | PASS |
| C3-G48 the EPS attach programme-B2 remains NOT STARTED | PASS |

Reconciliation of the earlier matrices:

| Earlier gate | Then | Now |
|---|---|---|
| R2-G2 NR encoder/decoder trace | NOT DONE | PASS - section 2 |
| R2-G12 FI/LI processing | PARTIAL | PASS - C2 and the replacement-segment LI rule |
| R2-G22 Partial NACK | PARTIAL | PASS - C1 generation, C3 over Uu |
| R2-G28-G30 Uu / separate process | NOT DONE | PASS - sections 3, 4, 9 |
| C1 "Uu end-to-end / separate process" | NOT IMPLEMENTED | PASS |
| C2 "Uu end-to-end acceptance" | NOT IMPLEMENTED | PASS |
| C2 "Separate-process exchange" | NOT IMPLEMENTED | PASS |
| C3 first delivery "in-process bearer harness" | NOT TESTED | PASS - 14 single-process cases |
| C3 first delivery "deterministic loss over Uu" | NOT TESTED | PASS - scenario matrix |
| C3 first delivery "NR trace" | NOT DONE | PASS |

## 16. Capability state

Unchanged. `SRB1_RLC_AM_READY`, `SRB1_PDCP_RUNTIME_READY`,
`RRC_CONNECTION_RUNTIME_READY`, `AS_SMC_RUNTIME_READY`,
`AS_INITIAL_SECURITY_ACTIVATION_READY`, `HANDOVER_SECURITY_READY`,
`UE_RADIO_EXECUTION_READY` and `LIVE_HANDOVER_EXECUTION_READY` are all false.
A validated AM bearer over the simulated Uu is not SRB1, not PDCP and not
RRC_CONNECTED.

## 17. Remaining limitations

- The link node re-encodes one AMD PDU into two segments to emulate a lost byte
  range. It is test code; the transport and the bearer contain no impairment
  logic, and the segments it emits are ordinary LTE AMD segments.
- There is no generation counter in the entity. A released entity ignores what
  arrives and a replacement binds new ports, but an in-window frame addressed to
  a live entity is accepted; only socket identity separates two generations.
- The receive path is in-order with a single reassembly buffer: a
  middle-segment-first arrival for one SDU is buffered per SN, but a second SDU
  spanning PDUs cannot be assembled concurrently.
- Reordering expiry re-reports the gap but does not retransmit; recovery depends
  on the peer's STATUS or poll.
- 10-bit SN and 11-bit LI only; no SDU discard, no re-establishment, no
  upper-layer status polling.
- No PDCP, no SRB1 binding, no RRC_CONNECTED, and no AS security on this path.
- the RLC AM and SRB1 work2 has not been started.
