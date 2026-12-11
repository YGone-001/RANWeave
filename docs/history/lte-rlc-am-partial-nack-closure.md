# RLC AM partial NACK closure

Work order: the partial NACK closure. Host morun. Branch develop.
Starting SHA a4ae987b56891a302fb1e81ca19ef4fe71d16c8a.
Commit for this phase: a6146ad0b7e725833fc1cc3194457f22f98d5232.

**Engineering: `PARTIALLY_ACCEPTED`.** The highest-priority gap of the work
order - receiver-side partial NACK generation - is implemented and tested. The
LI work, the Uu end-to-end acceptance and the separate-process exchange are not.

## 1. What was implemented

`LteAmEntity::SendStatus` now walks the receive buffer per SN:

| Case | Report |
|---|---|
| Nothing received for an SN in the window | whole-PDU NACK (no SO range) |
| Bytes [covered, next segment start) missing | NACK_SN + E2 + SOstart..SOend for that gap |
| Tail of the original PDU missing (no LSF yet) | SOend = 0x7FFF |
| PDU fully reconstructed | never nacked, only acknowledged by ACK_SN |

## 2. Two real defects found by the tests

1. **VR(H) ignored a partially received PDU.** A half-received PDU at VR(R) fell
   outside [VR(R), VR(H)) and was reported by nothing. VR(H) now advances past
   any received SN, including VR(R) itself.
2. **SDU boundaries came from the wrong segment.** `entry.fi` was overwritten by
   whichever segment arrived last, so a reassembled SDU whose middle segment
   arrived last was assembled as "middle" and never delivered. The entity now
   records the FI of the first segment (SO=0) and of the last one (LSF) and uses
   those two to decide the SDU boundary.

## 3. Tests

12 cases, 68 assertions in `test/lte/lte_am.cpp` (3 new):

* a first segment only -> NACK 4..0x7FFF;
* segments [0..3] and [8..11] -> NACK 4..7, then completion after [4..7] arrives,
  delivering the whole SDU and acknowledging SN 0;
* an untouched SN -> whole-PDU NACK.

Full GCC Release suite: **923/923**.

## 4. What is not done

* **LI processing** (a work-order item): the entity still sends one SDU per PDU
  segment and never emits an E/LI chain. G12 stays PARTIAL.
* **NR encoder/decoder trace** (the audit): not done.
* **Uu end-to-end acceptance and the separate-process exchange** (the Uu end-to-end acceptance):
  not done.
* No capability changed; `SRB1_RLC_AM_READY` and the security capabilities remain
  false.

## 5. Gate status

| Gate | Status |
|---|---|
| Baseline verified | PASS |
| Receiver-side partial NACK generation | PASS |
| SOstart/SOend and 0x7FFF semantics | PASS |
| Never nack a complete PDU | PASS |
| ACK_SN stays cumulative | PASS |
| Whole-PDU and partial NACK coexist | PASS |
| Segment reassembly after recovery | PASS - one completion test |
| Transmitter partial retransmission | PASS - previously implemented, exercised indirectly |
| LI generation and parsing | NOT IMPLEMENTED |
| NR audit trace | NOT DONE |
| Uu end-to-end / separate process | NOT IMPLEMENTED |
| Exact-SHA CI | PASS - run 44704178255, 5/5 |

## 7. Exact-SHA CI

Workflow run **44704178255** (workflow Test, event push, branch develop) on head
SHA **a6146ad0b7e725833fc1cc3194457f22f98d5232**: **completed successfully**.
All five jobs are success: GCC, Clang, ASan + UBSan, Coverage and the Privileged
LTE Mobility TUN Integration job.

Remote state after the push: origin/develop = a6146ad, origin/master still
4f45e18 (frozen), worktree clean.

CI closes the build/test evidence; it does not change section 4: LI processing,
the NR trace and the Uu/separate-process acceptance remain not done.

## 6. Recommended next step

LI processing on TX and RX (the last codec-level gap), then the Uu end-to-end and
separate-process acceptance, which will also give the transmitter's partial
retransmission the direct tests the work order asks for.
