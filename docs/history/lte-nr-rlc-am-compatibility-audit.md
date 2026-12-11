# LTE/NR RLC AM compatibility audit

Work order: the RLC AM compatibility audit. Host morun. Branch develop.
Baseline 241947e959893218517959e89bff26fadda23894. **Worktree unchanged; no
commit, no push, no CI** - this phase is read-only by construction.

**Verdict: audit delivered. Architecture decision: Option C (separate LTE AM
engine) reusing the protocol-neutral algorithms, with Option B as the long-term
target. Option A (pure codec adapter) is not safe on the current evidence.**

Honesty note: the NR engine trace below is a *partial* audit. I traced the state
structure, SN arithmetic, timers and the segmentation helpers, but I did not
finish tracing every encoder call path in `entity_am.cpp`. Gates that depend on
that trace are marked PARTIAL, not PASS.

## 1. LTE codec audit

`src/lte/rrc-runtime/rlc_am.{hpp,cpp}`, 5 test cases / 44 assertions,
`test/lte/rlc_am.cpp`.

| Field | Verified |
|---|---|
| AMD fixed header D/C RF P FI E SN[9:8] + SN[7:0] | source + golden `80 00 2A 2B` |
| E/LI chain, 11-bit LI, four-bit padding on odd counts | source + golden `8C 01 00 30 ...` |
| AMD segment RF/LSF/SO15 | source + golden `FA AB 81 23 AA` |
| STATUS D/C CPT ACK_SN10 E1, NACK_SN10 E1 E2, SOstart/SOend15 | source + golden `00 14` + round trips |
| Malformed rejection (D/C, RF, LI 0, LI sum, padding, SN, SO, truncation) | source + negative tests |

Codec limitations, recorded rather than hidden:
1. 10-bit SN only; no 16-bit profile and no 15-bit LI (refused, not silently
   accepted).
2. The LI sum check allows `sum < data length` (the last element has no LI);
   `sum > length` is refused. This is the rule I had to correct during the RLC AM and SRB1 work1,
   and it is the one a reviewer should re-check first.
3. The E-bit semantics of the extension chain follow the addendum's "E + LI"
   element order. The standard's octet-level framing is described as "LI + E" in
   some editions; this is the single most likely place for a residual mismatch
   and must be re-verified against the PDF figure before the engine consumes it.
4. `EncodeAmd` refuses more than 15 LIs; the standard's practical limit is lower.

## 2. NR engine audit (G4, G5)

Evidence from `src/lib/rlc/entity_am.{hpp,cpp}`, `func.hpp`:

| Property | Finding | Location |
|---|---|---|
| SN length configurable | yes, constructor parameter `snLength` | entity_am.hpp:26, 72 |
| SN arithmetic | `modulusRx/Tx` are **window-relative**, not plain modulo: `r = a - rxNext; r<0 ? r+snModulus : r` | entity_am.cpp:79-95 |
| Header size | `AmdPduHeaderSize(int snLength, ESegmentInfo si)` - **takes the NR segment-info enum** | func.hpp:119 |
| Segmentation | `AmPerformSegmentation(sdu, maxSize, snLength)` uses `sdu->si` and the AM header size | func.hpp:140 |
| Timers | `RlcTimer pollRetransmitTimer, reassemblyTimer, statusProhibitTimer` - protocol-neutral objects, LTE-named semantics already | entity_am.hpp:67-69 |
| STATUS entry points | `receiveStatusPdu(StatusPdu*)`, `createStatusPdu(buffer, maxSize, noSideEffect)` - take/serialize an NR `StatusPdu` object | entity_am.hpp:97, 104 |
| PDU objects | `AmdPdu` carries NR `SI`/segment fields, not LTE RF/FI/LSF | rlc.hpp |
| Encoder coupling | not fully traced; the entity serializes through the RLC encoder module rather than a normalized interface | PARTIAL |

**Codec coupling is real at three points**: the header-size helper takes
`ESegmentInfo`, the segmentation helper consumes `sdu->si`, and the STATUS path
takes an NR `StatusPdu`. A pure codec adapter would have to fabricate NR SI/segment
values from LTE RF/FI/LSF - information lossy and semantically wrong.

## 3. LTE vs NR differences that matter

| Aspect | LTE | NR engine today |
|---|---|---|
| AMD header | D/C RF P FI E SN10 | D/C P SI SN(12/18) |
| Segment flag | RF + LSF + SO | SI + SO |
| Extension | E+LI (11-bit) | NR LI |
| STATUS | 4-bit D/C+CPT, ACK_SN, NACK_SN, E1/E2, SOstart/SOend | NR STATUS structure |
| Window | 512 at SN 10 | derived from SN length |

The AM state variables (VT(A), VT(S), VR(R), VR(H), VR(X), VR(MS), VR(MR)),
polling, retransmission and reassembly are conceptually identical in both
specifications; the differences are the wire format and the segment/SI encoding.

## 4. Decision (G10..G14)

**Option C now, Option B later.**

- **Why not A**: the engine's public surface is NR-typed (`AmdPdu`, `StatusPdu`,
  `ESegmentInfo`). Adapting would require an NR-object shim that encodes LTE
  RF/FI/LSF into NR SI - the exact "universal PDU that loses information" the
  work order forbids.
- **Why not B immediately**: extracting a protocol-neutral core touches the
  working NR path and its tests; the risk is not justified in a phase whose value
  is the LTE engine.
- **Why C**: an LTE AM entity can reuse, unchanged, the genuinely protocol-neutral
  helpers - `SnCompareRaw`, `SoOverlap`, `InsertSduToTransmissionBuffer`,
  `IsAlreadyReceived`, `FindMissingBlock`, `SduListContainsSn`, and `RlcTimer` -
  while owning its own PDU structs (RF/LSF/FI/SO) and its own codec (already
  written).

## 5. Proposed interfaces

```text
LteAmEntity(timer tick, lower-layer submit, window=512, snBits=10, liBits=11, soBits=15)

  SubmitSdu(bytes)                       -> segments into LTE AMD PDUs
  ReceivePdu(bytes)                      -> LTEDecode -> RX state, may emit STATUS
  Poll / OnPollRetransmitExpired()
  OnReorderingExpired() / OnStatusProhibitExpired()
  ReceiveStatus(StatusPdu)               -> ACK/NACK -> retransmission queue
  CreateStatus() -> bytes                -> LTE STATUS encoder
```

Normalized types: `LteSegment { sn, so, lsf, fi, bytes }` for retransmission
storage, so a segment can be reconstructed to the exact LTE wire PDU. Reception
uses `{ sn, so, size, fi }`. Timers are tick-driven, no wall clock in the engine.

## 6. Test strategy for the next phase

Unit: SN wraparound at 10 bits, 512-window boundaries, AMD/segment/STATUS codec
golden vectors, LI edge cases, partial NACK, duplicate and out-of-order reception,
reassembly, max retransmission, stale timer events, entity release.
Integration: LTE AM over the simulated Uu transport with deterministic loss,
duplication and reordering; multiple UE isolation.
Process separation: the same exchange across two processes, with both sides
verifying local state.
Regression: the existing NR RLC tests must stay untouched and green.

## 7. Risk ranking

| Risk | Severity | Difficulty |
|---|---|---|
| E/LI element order interpreted differently from the standard | **high** | low |
| NR SI/FI confusion when adapting segmentation | high | medium |
| Window arithmetic with window-relative modulus | high | medium |
| Partial NACK / SOstart-SOend retransmission semantics | high | high |
| LI padding edge cases | medium | low |
| Timer lifecycle on entity release | medium | low |
| Cross-UE buffer contamination | medium | medium |
| Breaking the NR path | high | low (if Option C is followed) |

## 8. Gate matrix

| Gate | Status |
|---|---|
| B6B1R1-G1 Repository baseline verified | PASS - worktree unchanged |
| B6B1R1-G2 LTE codec source audited | PASS |
| B6B1R1-G3 LTE golden vectors audited | PASS |
| B6B1R1-G4 NR AM engine source audited | PARTIAL - call paths not fully traced |
| B6B1R1-G5 NR codec coupling identified | PASS - three coupling points named |
| B6B1R1-G6 TX state compatibility assessed | PARTIAL |
| B6B1R1-G7 RX state compatibility assessed | PARTIAL |
| B6B1R1-G8 10-bit SN arithmetic audited | PASS - window-relative modulus identified as the risk |
| B6B1R1-G9 512-window behaviour assessed | PARTIAL - needs an engine to prove |
| B6B1R1-G10 .. G14 | PASS - decision and interfaces documented |
| B6B1R1-G15+ | see sections 6-7 |

## 9. What the next phase should do first

1. Re-verify the E/LI element order against the TS 36.322 6.2.1.4 figure (the
   highest-severity, lowest-cost check).
2. Finish tracing `entity_am.cpp`'s encoder call path so G4/G6/G7 move from
   PARTIAL to PASS.
3. Implement the LTE AM entity on the protocol-neutral helpers listed in
   section 4, then the loss/duplicate/reorder and separate-process tests.
