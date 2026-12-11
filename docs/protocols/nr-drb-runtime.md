# NR data radio bearer runtime

`rlsFullBearer: true` on both NR nodes selects RLS bearer profile 2.
SRB0/TM and SRB1/PDCP12/AM12 retain their existing frame format and behavior.
RRC creates a DRB with PDCP12, RLC AM12, and one default SDAP QFI. The radio
owner serializes bearer work. Its monotonic wake combines RLC deadlines,
100 ms PDCP reordering, and bounded follow-up grants. The simulator gives
the DRB a 32-byte RLC grant and up to eight grants per wake. The AM profile
uses 45 ms t-PollRetransmit, 35 ms t-Reassembly, zero t-StatusProhibit, and
maxRetxThreshold 8. No performance result follows from these settings.

The profile-2 DRB envelope carries direction, DRB, LCID, radio epoch,
generation and an exact payload length. The runtime validates all of them.
The gNB spends DRB IDs 1–29 once per AS key context and picks LCID 33 minus
DRB ID. The generation is carried separately on the wire and is assigned
the same number as the DRB in this profile. A recreated PSI gets a fresh
DRB, LCID, generation and downlink TEID. Its new COUNT starts at zero
under a different BEARER input. Releasing an identity never makes it
available again under that key. The existing initial K_gNB history fences
cross-context reuse.

The RRC owner derives only K_UPenc and K_UPint from the initial AS key
on successful security activation. Each bearer has its own directional
PDCP protection state. The RLC admission path uses `tryReceiveSdu`.
PDCP retains one sealed pending PDU and its COUNT until admission; a
full pending slot refuses further submissions. The simulator may drop
traffic when admission is exhausted and when release discards AM state.

See [TS 38.322 V18.2.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138322/18.02.00_60/ts_138322v180200p.pdf)
for RLC and [TS 38.323 V18.4.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138323/18.04.00_60/ts_138323v180400p.pdf)
for PDCP. The scheduler and RLS envelope belong to the simulator.
