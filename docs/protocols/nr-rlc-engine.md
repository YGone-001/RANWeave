# NR RLC engine

`nr-rlc` implements an isolated NR RLC engine. Combined `nr-tests` links the
archive. The production NR UE and gNB continue to exchange IPv4 traffic over
UDP RLS and N3. NR PDCP and production NR RLC bearer integration are
`NOT_IMPLEMENTED`.

## Reference profile

The reference is [3GPP TS 38.322 V18.2.0, ETSI TS 138 322 (2025-01)](https://www.etsi.org/deliver/etsi_ts/138300_138399/138322/18.02.00_60/ts_138322v180200p.pdf),
publication reference `RTS/TSGR-0238322vi20`. The scope is the NR Uu
TM/UM/AM engine exercised by the tests. Sidelink and implementation options
outside this profile have no verification claim.

| Scope | TS 38.322 reference | Engine behavior |
| --- | --- | --- |
| Entity establishment, reset and release | 5.1 | Initializes and clears per-bearer state, buffers and running timers. |
| TMD | 5.2.1 and Figure 6.2.2.2-1 | Copies a single complete SDU without a header or sequence number. A short grant leaves the SDU queued. |
| UMD | 5.2.2 and Figures 6.2.2.3-1 through -5 | Uses the 6- or 12-bit SN on segmented SDUs. Complete SDUs carry SI and reserved bits. FIRST omits SO, MIDDLE and LAST carry SO. |
| AMD | 5.2.3 and Figures 6.2.2.4-1 through -4 | Uses a 12- or 18-bit SN for every SDU. D/C, poll and SI occupy the first octet. A segment carries the parent SDU's SN. |
| STATUS | 5.3.4 and Figures 6.2.2.5-1 and -2 | Parses a fixed three-octet header followed by bounded E1 extensions, including SO pairs and NACK ranges. |
| Fields and SN arithmetic | 6.2.3 and 7.1–7.3 | Transmits reserved bits as zero and ignores them on reception. Uses modulo SN distances and a half-modulus window. |
| Retransmission and polling | 5.3.2–5.3.3 | Uses real STATUS feedback or poll timeout, prioritizes previously sent bytes and resegments them into the offered grant. |
| Discard and volume | 5.4–5.5 | UM/AM discard only SDUs whose bytes have never been submitted. Pending volumes include estimated wire headers. |

## Receive, retry and bounds

- UM merges unseen byte ranges. A completed segmented SDU is delivered once,
  and t-Reassembly discards incomplete older SDUs while preserving forward
  progress. An unsegmented UMD PDU has no SN for RLC duplicate detection.
- AM tracks the submitted SDU and its outstanding and pending byte ranges.
  The transmitter validates feedback before applying it. ACK_SN covers only
  preceding SNs, with the indicated holes excluded. STATUS cannot complete
  an untransmitted suffix or resurrect a released SDU. A repeated NACK for a
  range already pending does not increment the retry count.
- AM STATUS lists missing data in receive-window order. Full consecutive
  losses can share an 8-bit NACK range. With a small grant, a single NACK can
  fit when a range cannot. When a complete description of an SN's holes
  will not fit, ACK_SN stops at that SN. The encoder writes only inside its
  supplied extent.
- Poll thresholds count new PDUs or bytes. A poll on a discarded AMD can
  trigger STATUS immediately. A newer in-window poll can wait for the
  receive state to advance. t-PollRetransmit drives another poll when needed.
  t-Reassembly exposes holes for STATUS. t-StatusProhibit coalesces reports.
- TX and RX payload charges are separate. AM retains a submitted SDU until
  successful acknowledgement. UM retains its current SDU until its last
  segment is emitted. RX stores only unique bytes and releases payload on
  delivery or discard. Delivered markers are bounded by the receive window.
- The local SDU cap is 65,536 bytes, the extent addressable by 16-bit segment
  offsets. This engine cap does not set a PDCP or MAC PDU limit. The local
  STATUS cap is 1 MiB. A base NACK costs two or three octets, with four more
  for SO and one more for a range. The number of extension blocks depends
  on the receive window, holes, and available grant. Size calculation uses
  checked addition over those blocks with no temporary encoding buffer.

The independent hex vectors cover high SN bits, SI, offsets, poll and STATUS
extensions. Baseline reproduction showed UM's six-bit SN mask and header
read were wrong, the STATUS decoder ignored the supplied extent, and timers
started at zero expired incorrectly. The capacity-aware codec, guarded
sequence widths and owned state also address unchecked data headers,
18-bit AMD reserved-bit handling for out-of-range inputs, and the legacy
fixed-stack STATUS size calculation.

The deterministic harness covers grants, both directions, controlled delay,
reordering, duplication, loss and generation reset. It is a logical transport
fixture. The engine does not provide UE/gNB bearer setup, radio scheduling
or RLS framing. See the [bearer integration contract](nr-rlc-bearer-integration-contract.md).
