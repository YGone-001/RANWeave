# RLC AM LI completion

Work order: the LI completion. Host morun. Branch develop.
Starting SHA a6146ad0b7e725833fc1cc3194457f22f98d5232.
Commit for this phase: fee59a3d0b0782b195489c024e921f6ff09e3636.

**Engineering: `PARTIALLY_ACCEPTED`.** The LI half of the work order is done: the
entity now packs several SDUs into one AMD PDU with an E/LI chain and splits them
back on reception. The simulated-Uu end-to-end acceptance and the separate-process
exchange are not done.

## 1. What was implemented

`LteAmEntity::SubmitSdus`:

* several whole SDUs are packed into one PDU;
* every element but the last carries an 11-bit LI, the last carries none;
* a set that does not fit `maxPduBytes` (header + LI chain + padding + data) is
  refused - never split silently and never concatenated without LI;
* the chain is stored with the PDU, so retransmission and partial-NACK
  re-segmentation reproduce it unchanged.

Reception splits the Data field by the LI chain, so three SDUs submitted together
are delivered as three separate SDUs, in order, and a single SDU still travels
with no LI at all.

## 2. Tests

13 cases, 80 assertions in `test/lte/lte_am.cpp`. The new case decodes the wire
PDU and checks the chain itself (`li == {1, 2}`, FI = COMPLETE) before checking
that three SDUs come out the other side. Full GCC Release suite: **924/924**.

## 3. What is not done

* **Simulated Uu end-to-end acceptance**: the entity is still driven by the
  in-process harness, not by `lte::uu` sockets.
* **Separate-process exchange**: not implemented.
* **NR encoder/decoder trace**: still not done (G2 of the original phase).
* No capability changed; `SRB1_RLC_AM_READY` and the security capabilities remain
  false.

## 4. Gate status

| Gate | Status |
|---|---|
| Baseline verified | PASS |
| TX LI generation (multiple elements, chain termination) | PASS |
| Refuse a set that does not fit | PASS |
| RX LI parsing and SDU splitting | PASS |
| One SDU without LI | PASS |
| Retransmission preserves the chain | PASS - stored with the PDU |
| Odd/even LI alignment | PASS - codec vectors cover both; entity path uses the codec |
| Uu end-to-end acceptance | NOT IMPLEMENTED |
| Separate-process exchange | NOT IMPLEMENTED |
| Exact-SHA CI | PASS - run 44708727316, 5/5 |

## 6. Exact-SHA CI

Workflow run **44708727316** (workflow Test, event push, branch develop) on head
SHA **fee59a3d0b0782b195489c024e921f6ff09e3636**: **completed successfully**.
All five jobs are success: GCC, Clang, ASan + UBSan, Coverage and the Privileged
LTE Mobility TUN Integration job.

Remote state after the push: origin/develop = fee59a3, origin/master still
4f45e18 (frozen), worktree clean.

CI closes the build/test evidence only. Section 3 still stands: the Uu
end-to-end acceptance and the separate-process exchange are not implemented.

## 5. Recommended next step

The remaining work is the acceptance half: drive the entity through `lte::uu`
sockets in one process and then across two processes, with deterministic loss,
duplication and reordering, and assert delivery on both sides.
