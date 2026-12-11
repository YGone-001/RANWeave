# LTE RLC AM entity

Work order: the RLC AM entity work. Host morun. Branch develop.
Starting SHA 241947e959893218517959e89bff26fadda23894.
Commit for this phase: a4ae987b56891a302fb1e81ca19ef4fe71d16c8a, pushed and
verified - run 44700663196 is 5/5 on that exact SHA.

**Engineering: `PARTIALLY_ACCEPTED`.** The LTE AM entity exists and is exercised
against the LTE codec: segmentation, retransmission, polling, max-retx failure,
in-order delivery, duplicate rejection, SDU reassembly, status reporting and all
three timers. Two things are deliberately missing and named below: partial-NACK
*generation* and the simulated-Uu / separate-process integration.

## 1. What was built

`src/lte/rrc-runtime/lte_am.{hpp,cpp}` (new), on top of the RLC AM and SRB1 work1 codec.

| Area | Behaviour | Tests |
|---|---|---|
| SN arithmetic | modulus 1024, one `Distance()` helper | window test |
| TX state | VT(A), VT(S), 512 window, submission refused beyond it | window test |
| Segmentation | `maxPduBytes - 2` chunks, FI first/middle/last | segmentation test |
| Retransmission | per-SN stored Data+FI; whole-PDU NACK re-sends | loss test |
| Partial NACK | transmitter re-segments to SOstart..SOend | implemented, not unit-tested |
| Polling | t-PollRetransmit re-sends oldest with P=1 | poll test |
| Max retransmission | reaching `maxRetx` fails the entity | maxRetx test |
| RX state | VR(R), VR(H), in-order delivery, out-of-order buffering | out-of-order test |
| Duplicate | rejected by SN, never delivered twice | duplicate test |
| SDU reassembly | spans PDUs by FI, never delivered piece by piece | segmentation test |
| t-Reordering | expiry advances to VR(H) and reports the gap | loss test |
| t-StatusProhibit | gates STATUS transmission | loss test |
| STATUS | ACK_SN = VR(R), whole-PDU NACKs for missing SNs | loss test |
| Cumulative ACK | VT(A) advances, buffer released | ack test |
| Lifecycle | `Release()` stops all processing | release test |

9 test cases, 39 assertions. Full GCC Release suite: **920/920**.

## 2. What is not done

1. **Partial-NACK generation** on the receiver: it reports whole-PDU gaps only.
   The transmitter does honour a partial NACK it receives (re-segmentation), but
   the receiver never produces one, so the two halves are not yet symmetric.
2. **Simulated-Uu integration and the separate-process exchange** (gates G28-G30):
   the entity is driven by a test harness in one process.
3. **Clang / ASan / Coverage / privileged runs** were not executed locally this
   phase; the exact-SHA CI is the evidence.
4. The NR engine is untouched, and no RLC capability was turned on:
   `SRB1_RLC_AM_READY`, `SRB1_PDCP_RUNTIME_READY` and the security capabilities
   remain false.

## 5. Exact-SHA CI

Workflow run **44700663196** (workflow Test, event push, branch develop) on head
SHA **a4ae987b56891a302fb1e81ca19ef4fe71d16c8a**: **completed successfully**,
2026-11-20T08:12:11Z. All five jobs are success: GCC, Clang, ASan + UBSan,
Coverage and the Privileged LTE Mobility TUN Integration job.

Remote state after the push: origin/develop = a4ae987, origin/master still
4f45e18 (frozen), worktree clean.

This closes the build/test gaps listed in section 2 item 3. It does not change
section 2 items 1 and 2: the receiver still does not generate partial NACKs, and
the simulated-Uu and separate-process integration is still not done.

## 3. Gate matrix

| Gate | Status |
|---|---|
| B6B1R2-G1 Baseline verified | PASS |
| B6B1R2-G2 NR encoder/decoder call paths traced | NOT DONE - remains PARTIAL from R1 |
| B6B1R2-G3 Reusable helper semantics audited | PASS - R1, unchanged |
| B6B1R2-G4 LTE/NR separation preserved | PASS - NR sources untouched |
| B6B1R2-G5 LTE AM entity implemented | PASS |
| B6B1R2-G6 10-bit SN arithmetic | PASS |
| B6B1R2-G7 512-window TX | PASS |
| B6B1R2-G8 512-window RX | PASS - out-of-window PDUs dropped |
| B6B1R2-G9 TX state | PASS |
| B6B1R2-G10 RX state | PASS |
| B6B1R2-G11 AMD PDU construction | PASS - via the codec |
| B6B1R2-G12 FI/LI processing | PARTIAL - FI yes, LI not used by the entity |
| B6B1R2-G13 Segmentation | PASS |
| B6B1R2-G14 AMD segment construction | PASS - used for partial-NACK retransmission |
| B6B1R2-G15 Segment reassembly | PASS - contiguous SO run with LSF |
| B6B1R2-G16 Duplicate detection | PASS |
| B6B1R2-G17 Out-of-order handling | PASS |
| B6B1R2-G18 STATUS generation | PASS - whole-PDU NACKs |
| B6B1R2-G19 STATUS decoding and validation | PASS - via the codec |
| B6B1R2-G20 Cumulative ACK | PASS |
| B6B1R2-G21 Whole-PDU NACK | PASS |
| B6B1R2-G22 Partial NACK | PARTIAL - transmitter honours, receiver does not generate |
| B6B1R2-G23 Retransmission | PASS |
| B6B1R2-G24 Re-segmentation | PASS - transmitter side |
| B6B1R2-G25 Polling | PASS |
| B6B1R2-G26 t-PollRetransmit | PASS |
| B6B1R2-G27 t-Reordering | PASS |
| B6B1R2-G28 t-StatusProhibit | PASS |
| B6B1R2-G29 Maximum retransmission | PASS |
| B6B1R2-G30 Entity lifecycle | PASS |
| B6B1R2-G31+ | see section 2 |

## 4. Recommended next step

Close the two gaps in this order: receiver-side partial NACK (SO range detection
in the receive buffer), then the Uu integration and the separate-process
exchange, then the four local configurations.
