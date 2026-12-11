# NR PDCP and RLC bearer integration contract

The isolated suites compose `nr-pdcp`, `nr-security` and `nr-rlc` in two
endpoints. They use TS 38.323 V18.4.0 PDCP, the pinned
[TS 38.322 V18.2.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138322/18.02.00_60/ts_138322v180200p.pdf)
RLC formats and actions, and the existing [RLC contract](nr-rlc-bearer-integration-contract.md).
The composition table covers fixed homogeneous endpoint pairs and both UL
and DL. The fixture uses logical time and synthetic AS keys.

| PDCP / RLC | Covered behavior |
|---|---|
| SRB12 / AM12 | Bidirectional payload, sealed PDUs, out-of-order RLC completions, PDCP wrap and ordered delivery |
| DRB12 / AM12 | Same wrap and delivery with UP keys and configured DRB integrity; a real RLC STATUS NACK recovers a missing middle segment of the original sealed PDU |
| DRB18 / AM18 | 18-bit PDCP SN wrap and configured DRB integrity through AM frames |
| DRB12 / UM6 | Loss of an entire RLC SDU, PDCP gap expiry and stale replay; real lower admission saturation, retry and replacement; captured UM reassembly deadline fenced on release |

The AM retransmission test compares reassembled bytes with the originally
submitted protected PDU, checks the NACK offsets, and observes a single PDCP
admission and exact upper delivery. The UM fixture compares the surviving SDU
and proves a subsequent bearer can independently receive new data while
delayed frames, callbacks and deadlines from the previous generation are
rejected. An interleaved SRB/DRB test shows independent state and delivery.
Use `nr-tests --test-case="nr/pdcp/composition:*"` for traces and assertions.

## Bearer owner responsibilities

- Serialize calls per bearer in one owner. Inputs and synchronous callback
  byte views are borrowed for the call; copy them before scheduling other work.
  Callbacks must complete without reentry, throwing or retaining references.
  The upper owner retains the source SDU until `submit()` returns `Submitted`
  or `Pending`. `Busy` leaves the new SDU with its caller.
- PDCP owns the sealed PDU through `Pending`. A lower-layer acceptance through
  `tryReceiveSdu()` means RLC holds a copy. The owner retries after RLC capacity
  changes. An RLC retransmission operates on those copied bytes with no new
  PDCP COUNT or sealing. Stop the producer or propagate backpressure instead
  of growing a queue.
- Drive event deadlines jointly. Schedule the earliest finite PDCP deadline
  and `nextTimerDeadline()` from RLC, supply monotonic time, and pass writable
  extents to `createPdu()`. Validate grant output before forwarding. Dispatch
  timers only with the current bearer and deadline. The owner orders events
  at the same tick and correlates received status, delivery or RLC failure.
- Stage a replacement first and fence old events before disconnecting or
  freeing state. A bearer generation identifies lower-layer scheduled
  frames, deferred callbacks and timer events; a security generation belongs
  to security ownership. Neither is carried in PDCP SN. The fixture uses
  fresh key material at replacement and rejects old events before protocol
  entry. Simply changing an epoch does not make reusing the same key and
  resetting COUNT safe. RLC `reestablishment()` is not PDCP reestablishment.
- Handle integrity failure, resource rejection, reordering expiry,
  retransmission failure and COUNT exhaustion as separate outcomes. A
  future control plane determines recovery and notification. Release cancels
  old scheduled work, resolves pending application ownership and invalidates
  the security context.

## Integration contract

1. Define a compatible peer/RLS transport profile with logical-channel
   identity, epoch, grants and failure handling. Map CCCH/SRB0 to RLC TM
   directly. Bind DCCH SRB1/SRB2 to their own PDCP12 and configured RLC AM
   endpoints on UE and gNB. DRBs need explicit radio bearer/logical channel
   IDs, configured PDCP SN sizes per direction, RLC mode and independently
   configured RLC SN size; the numbers describe different layers.
2. Map TS 38.331 V18.4.0 §6.3.2 RadioBearerConfig, PDCP-Config, RLC-BearerConfig
   and RLC-Config. Validate t-Reordering, supported integrity and ciphering
   configuration, and reject configured features beyond the selected engine
   profile. Bind keys and activate via the [RRC security boundary](nr-as-security-foundation.md).
3. Assign SDAP/QFI ownership at the DRB/session boundary before using
   production UP traffic. TS 38.323 §5.8 excludes SDAP headers and SDAP Control
   PDUs from ciphering. The isolated payload scope has neither; production
   integration must preserve those byte ranges.
4. Define bilateral setup, transactional replacement, session release and
   mode-specific RLC/PDCP reestablishment, validated against exact security
   state. Add production acceptance for both endpoints through actual
   RRC configuration and delivery.

The independent two-endpoint fixture covers the engine contract.
[Production DRB12/AM12](nr-drb-runtime.md) applies it with protected RRC
configuration and an explicit default SDAP QFI. The production acceptance
uses real TUN/N3 and simulated RLS, with NR MAC scheduling, RF and
real-network interoperability outside the exercised scope.
