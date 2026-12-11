# LTE RLC AM wire codec

Work order: the RLC AM codec. Host morun. Branch develop.
Starting SHA e75d0ac102260f955d16b373f7019524b3576e24.
Commit for this phase: 241947e959893218517959e89bff26fadda23894.

**Engineering: `PARTIALLY_ACCEPTED`.** The LTE AMD, AMD-segment and STATUS wire
codecs are implemented from the field tables in the addendum and covered by
hand-derived golden vectors. The protocol engine is **not** wired to them, so no
RLC AM readiness is claimed and every RLC capability stays false.

## 1. What was built

`src/lte/rrc-runtime/rlc_am.{hpp,cpp}`:

| Element | Implementation |
|---|---|
| AMD fixed header | D/C(1) RF(1) P(1) FI(2) E(1) SN[9:8](2) + SN[7:0](8) |
| E/LI extension | element E(1)+LI(11), four-bit padding after an odd count |
| AMD segment | adds LSF(1) + SO[14:8](7) + SO[7:0](8) |
| STATUS | D/C(1) CPT(3), ACK_SN(10), E1(1), NACK_SN(10)+E1+E2 with optional SOstart/SOend(15) |
| Bit handling | explicit MSB-first BitWriter/BitReader, no compiler bitfields |

Validation refuses: wrong D/C, wrong RF, LI=0, LI sum larger than the Data field,
non-zero LI padding, non-zero STATUS padding, SN above 1024, SO above 0x7FFF, and
truncation at any field boundary.

## 2. Golden vectors

Hand-derived from the addendum's tables, not from the encoder:

| Vector | Bytes |
|---|---|
| AMD, no LI (SN 0, FI 00, no poll, data 2A2B) | `80 00 2A 2B` |
| AMD, one LI (SN 1, FI 01, E/LI + padding) | `8C 01 00 30 01 02 03 04 05` |
| AMD segment (SN 0x2AB, P, FI 11, SO 0x123, LSF) | `FA AB 81 23 AA` |
| STATUS, no NACK (ACK_SN 5) | `00 14` |
| STATUS with NACK / with SO range | round-tripped |

Two of my hand computations were wrong on the first pass and the encoder was
right: the segment octet 1 (`0xFA`, not `0xDE`) and the LI chain element order.
The second exposed a real defect in my decoder, which is now fixed.

## 3. What is not done

* The `src/lib/rlc/entity_am` engine is **not** integrated: it still consumes NR
  PDUs. The LTE/NR separation audit (work order section 8) is not finished.
* No timers, polling, retransmission, segmentation/reassembly engine, window or
  multi-UE runtime tests (G14-G33).
* No separate-process AM exchange.
* Documentation files and AGENTS.md were not updated in this phase.

## 4. Gate matrix

| Gate | Status |
|---|---|
| B6B1-G1 Repository baseline verified | PASS |
| B6B1-G2 the EPS attach programme-A architecture revalidated | PASS |
| B6B1-G3 Specification audit | PASS - addendum field tables applied |
| B6B1-G4 RRC AM configuration mapping | PASS - the EPS attach programme-A encodes it |
| B6B1-G5 Entity architecture | NOT IMPLEMENTED |
| B6B1-G6 Per-UE entity isolation | NOT IMPLEMENTED |
| B6B1-G7 AMD PDU encoder | PASS |
| B6B1-G8 AMD PDU decoder | PASS |
| B6B1-G9 10-bit SN handling | PASS - modulus 1024 enforced |
| B6B1-G10 SN wraparound | NOT IMPLEMENTED - needs the engine |
| B6B1-G11 STATUS encoder | PASS |
| B6B1-G12 STATUS decoder | PASS |
| B6B1-G13 ACK/NACK processing | PARTIAL - codec only |
| B6B1-G14 .. G26 | NOT IMPLEMENTED - engine, state machines, timers |
| B6B1-G27 Uu integration | NOT IMPLEMENTED |
| B6B1-G28 No hidden transport reliability | PASS - transport unchanged |
| B6B1-G29 .. G33 | NOT IMPLEMENTED |
| B6B1-G34 No fake PDCP or SRB1 activation | PASS |
| B6B1-G35 No live EPC modification | PASS |
| B6B1-G36 .. G40 | PASS - 911/911 in all four configurations, four privileged cases green (run 44689090469) |
| B6B1-G41 AGENTS.md | NOT DONE |
| B6B1-G42 Documentation | NOT DONE |
| B6B1-G43 Exact-SHA CI | PASS - run 44689090469, 5/5 |
| B6B1-G44 Final report | PASS - this file |
| B6B1-G45 the EPS attach programme-B2 NOT STARTED | PASS |

## 7. Exact-SHA CI

Workflow run **44689090469** (workflow Test, event push, branch develop) on head
SHA **241947e959893218517959e89bff26fadda23894**: **completed successfully**,
2026-11-20T06:37:17Z. All five jobs are success: GCC, Clang, ASan + UBSan,
Coverage and the Privileged LTE Mobility TUN Integration job (which runs the four
historical privileged cases individually).

Remote state after the push: origin/develop = 241947e, origin/master still
4f45e18 (frozen), worktree clean.

This changes the build/test status of the gates in section 4, not their
implementation status: the codec is now proven green on the exact SHA, and every
gate that was NOT IMPLEMENTED stays NOT IMPLEMENTED.

## 5. Capabilities

Unchanged: `SRB1_RLC_AM_READY`, `SRB1_PDCP_RUNTIME_READY`,
`RRC_CONNECTION_RUNTIME_READY`, `AS_SMC_RUNTIME_READY`,
`AS_INITIAL_SECURITY_ACTIVATION_READY`, `HANDOVER_SECURITY_READY`,
`UE_RADIO_EXECUTION_READY`, `LIVE_HANDOVER_EXECUTION_READY` all stay false.

## 6. Recommended next step

Finish the LTE/NR separation audit, add the engine on top of this codec (TX/RX
state, segmentation, polling, timers, retransmission), then the Uu integration and
the deterministic-loss and separate-process tests - the remainder of the RLC AM and SRB1 work1 - in a
follow-on phase. The wire format is now settled, so that work no longer depends on
reconstructing the specification.
