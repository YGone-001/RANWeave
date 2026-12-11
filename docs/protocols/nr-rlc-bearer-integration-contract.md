# NR RLC bearer integration contract

The integration boundary is `IRlcEntity`, `IRlcConsumer` and `RlcDataVolume`
in `src/lib/rlc/rlc.hpp`. One owner serializes operations on each entity and
keeps its consumer alive. A factory returns a caller-owned entity. Deleting it
releases engine state. The owner supplies the bearer identity, generation,
mode and negotiated SN width.

| Operation | Contract |
| --- | --- |
| Create | `NewTmEntity` takes a TX payload limit. `NewUmEntity` accepts 6/12-bit SN. `NewAmEntity` accepts 12/18-bit SN. Null consumer, unsupported widths, and invalid timer or buffer parameters throw `std::invalid_argument`. |
| Submit | `tryReceiveSdu(data, size, id)` immediately copies a valid SDU of 1 through `rlc::MaxSduSize` bytes and returns true. False covers invalid lengths, null input and payload backpressure. Queue mutation follows admission. Keep each outstanding ID unique per bearer. `receiveSdu` is the legacy wrapper for callers that discard the admission result. |
| Grant | `createPdu(buffer, maxSize)` treats `maxSize` as both the grant and writable extent. It writes at most one complete wire PDU and returns its byte length, or zero when no PDU fits. The caller owns the buffer. TM needs a full grant. UM and AM can segment. AM uses the grant for STATUS, retransmission and then new data as applicable. |
| Receive | `receivePdu(data, size)` borrows one complete lower-layer PDU for the call. Codec validation, receive windows and buffer admission determine which bytes enter state. Empty or malformed input terminates the receive call without a delivery. |
| Clock | Drive `timerCycle(nowMs)` with nonnegative monotonic milliseconds. Regressing time does not rewind the entity. `nextTimerDeadline()` returns the earliest active absolute deadline or an empty optional. Advance time even if there are no packets. An expiry processes each active timer once per call and may schedule a new event. |
| Volume | `receptionSize` counts retained RX payload. `transmissionSize` and `retransmissionSize` estimate the bytes needed for pending work using one appropriate header per pending SDU or range. Future grant-driven fragmentation can add headers. `statusSize` reports currently eligible STATUS size after local caps. These estimates are separate from the admission limits. |
| Deliver | `deliverSdu` runs synchronously. Copy its data if needed after the callback. Callbacks run under the owner's serialization and must not reenter, throw or destroy their entity. TM may lend the inbound storage directly. |
| Confirm or fail | AM signals an accepted SDU ID once on positive acknowledgement. The failure callback signals the configured retry threshold crossing once for the affected SDU. Its existing signature identifies the bearer, so the owner decides recovery and cannot infer a specific failed SDU from that callback. TM and UM provide delivery without AM acknowledgement. |
| Discard or reset | UM and AM remove only an unsubmitted SDU identified by the caller. TM discard has no effect. `reestablishment()` clears queues, SN state and timers, and preserves the current clock. Reset does not emit successful-delivery indications for discarded work. |

A future adapter must fence old-generation grants and inbound PDUs before it
resets or replaces an entity. The wire SN wraps within a generation and cannot
identify an old transport generation. Drain or invalidate queued sends,
callbacks and timer wakeups through the bearer owner's generation checks.

Future PDCP/SRB/DRB work must choose the RRC/MAC configuration mapping,
logical-channel identities, peer capability profile and integrity or ciphering
rules. It must propagate submission backpressure, validate direction and
bearer generation at the transport boundary, and test release and
reestablishment with the production ownership path. The existing production NR
RLS path runs independently of this contract.

The [engine record](nr-rlc-engine.md) lists the verified wire profiles and
standards edition.
