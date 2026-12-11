# NR PDCP engine

`nr-pdcp` implements an isolated, ordered NR Uu data-PDU profile. One logical
direction contains one TX and the peer RX. The combined test executable
exercises the engines. The production NR executables continue to use UDP RLS.

## Wire profile

The pinned reference is [ETSI TS 138 323 V18.4.0, Release 18](https://www.etsi.org/deliver/etsi_ts/138300_138399/138323/18.04.00_60/ts_138323v180400p.pdf).
Sections 6.2.2.1–6.2.2.3 and their corresponding figures define the headers.
Section 6.3 defines the fields and §4.3 limits supported SDUs to 9000 octets.

| Bearer and SN | Header fields, most significant first | After the header |
|---|---|---|
| SRB 12 | 4 reserved bits, 12 SN bits | SDU and 4-octet MAC-I; inactive integrity uses zero padding |
| DRB 12 | D/C set to 1, 3 reserved bits, 12 SN bits | SDU and 4-octet MAC-I when integrity is configured |
| DRB 18 | D/C set to 1, 5 reserved bits, 18 SN bits | SDU and 4-octet MAC-I when integrity is configured |

Bits transmit most significant first. TX clears reserved bits. RX ignores them
when decoding fields (§6.3.6). NIA2 still authenticates the received header
octets, so changing a reserved bit after protection fails verification. The
decoder returns a distinct unsupported-control result for DRB D/C=0 (§6.3.7
and §6.3.8 field definitions). The profile requires a non-empty SDU and checks
header, payload and trailer extents before reading or allocating. The trailer
comes from the configured profile. Integrity covers the clear header and SDU.
Ciphering covers the SDU and MAC-I, with the header in the clear (§§5.8–5.9).
This profile carries bytes without SDAP headers or SDAP Control PDUs.

## COUNT and ownership

- **TX_NEXT** is the COUNT for the next admitted SDU. COUNT is 32 bits and SN
  is its low 12 or 18 bits. TX creates one protected PDU, records the next
  COUNT and tries lower-layer admission (§5.2.1). A rejected admission leaves
  the exact bytes pending; the next caller gets `Busy`. `retry()` submits
  the same PDU. Only one pending PDU can be held. Release discards the slot
  and invalidates security. There is no same-key COUNT reset API.
- **RX_DELIV** is the first COUNT still awaiting ordered delivery.
  **RX_NEXT** is one past the highest accepted COUNT. The signed SN difference
  from SN(RX_DELIV) chooses the HFN of the next cycle for differences strictly
  below minus half the SN space, and the previous cycle for differences at
  or above positive half. Values outside the 32-bit range are refused
  (§5.2.2.1 and §7.1–7.2). The state uses a wider one-past-end sentinel so the
  last COUNT is usable once and can never wrap. A future runtime must refresh
  keys before exhaustion and avoid more than half an SN space of ambiguity.
- RX deciphers and verifies integrity before changing delivery state. Its
  return status carries the integrity-failure indication. Duplicates in the
  receive buffer and stale COUNTs below RX_DELIV are dropped. Future SDUs are
  kept within the configured byte limit (up to 4 MiB, plus container overhead
  bounded by the receive window). A head SDU can arrive while the reorder
  buffer is full. Rejection for capacity leaves the existing data and timer
  intact. The caller can distinguish this isolated overload from corruption.
- **RX_REORD** records RX_NEXT when t-Reordering starts. Contiguous delivery
  stops a timer once RX_DELIV reaches RX_REORD. Expiry delivers retained SDUs
  below RX_REORD, skips gaps there, then delivers contiguous SDUs from RX_REORD
  and restarts when a gap remains (§5.2.2.2 and §7.3). Infinity tracks a running
  timer without a dispatch deadline. For a finite duration the owner dispatches
  at the returned logical deadline, including zero-duration expiry. Calls use
  monotonic milliseconds. The caller serializes same-tick expiry and reception.

## Deterministic acceptance

`nr/pdcp/codec:*` checks fixed TS header vectors, reserved bits and write bounds.
`nr/pdcp/entity:*` compares protected wire bytes to an independent HMAC/OpenSSL
oracle and checks both HFN edges, final COUNT, protected corruption, retries,
buffer limits, timer restarts and a bounded malformed-input campaign. The
test-only `StateSeed` friend sets initial COUNT on fresh entities before any
traffic. Production callers have no state-seeding or active-reset entrypoint.
See the [bearer contract](nr-pdcp-rlc-bearer-integration-contract.md) for
composition evidence.

The profile bounds cover one lower entity per direction and ordered Uu
delivery. PDCP status reporting, discard timers, data recovery, suspend/resume,
state continuation, out-of-order delivery, SDAP, compression, duplication,
split bearers, MBS, sidelink, DAPS and advanced reestablishment are unimplemented.

## Configured SDAP header

Profile 2 supplies `SdapHeader::Present` to the DRB12 TX and RX. The PDCP
header and the first SDAP octet stay clear. The integrity input includes
both headers; ciphering covers the IP packet and MAC-I. TX and RX require
room for the configured SDAP byte and a nonempty body. The setting is
immutable for a bearer and applies only to DRBs. The independent wire
oracle covers actual production data in both directions.
See [protected NR user plane](../user-plane/nr-protected-user-plane.md).
