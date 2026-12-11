# Default-bearer user-plane baseline audit

Starting baseline: `e1708fa80ad184891af094f202e6ca66377a7227` on `develop`
(origin/develop identical, origin/master `4f45e18` frozen, worktree clean).

This record answers the audit questions of Workstream A before any code was
written, from the actual sources rather than from the roadmap.

## 1. What already exists

| Layer | Component | State |
|---|---|---|
| GTP-U codec | `src/lte/enb/gtpu.{hpp,cpp}` | Echo Request/Response, End Marker and G-PDU encode/decode; strict validation. |
| S1-U endpoint | `src/lte/enb/s1u_endpoint.{hpp,cpp}` | One shared UDP socket, TEID demultiplexing, peer validation, UL encapsulation, DL decapsulation, End Marker recording, retired/unknown TEID classification. |
| Bearer mapping | `src/lte/enb/user_plane.hpp` | `DefaultBearerContext` with logical/access state, QoS, linked default EBI, UE IPv4, per-bearer counters; monotonic `TeidSequence`; `RetiredTeidLedger`. |
| eNB user plane glue | `src/lte/enb/multiplexer.cpp` | Initial Context Setup / E-RAB Setup / Modify consume the S1AP E-RAB list, allocate local TEIDs, bind them and forward uplink. DL is framed onto the legacy software radio link (`DATA_DOWNLINK`/`DATA_DOWNLINK_BEARER`). |
| UE TUN | `src/lte/ue/tun.{hpp,cpp}` | Real Linux TUN with IPv4 /32 configuration, MTU and optional routes. |
| Legacy UE data path | `src/lte/ue/app.cpp`, `src/lte/ue/radio_link.hpp` | TUN -> bearer selection (TFT) -> `DATA_UPLINK` frames; `DATA_DOWNLINK` -> TUN. This path is a software-radio frame, not RLC/PDCP. |
| EPS bearer state (UE) | `src/lte/ue/nas.cpp`, `src/lte/ue/bearer_runtime.hpp` | Activate Default EPS Bearer Context Request is decoded from the Attach Accept, an Accept is sent, PDN IPv4 is retained, dedicated TFTs are matched on uplink. |
| PDCP profiles | `src/lte/security/pdcp_security.{hpp,cpp}` | SRB (5-bit SN, MAC-I) and DRB12 (12-bit SN, D/C=1, no MAC-I) with EEA0..3 ciphering and replay refusal. |
| AS keys | `src/lte/security/as_security.cpp`, `enb_as_security_context.cpp` | K_UPenc derived from KeNB on both sides after the SecurityMode procedure. |
| LTE RLC AM | `src/lte/rrc-runtime/lte_am.{hpp,cpp}`, `rlc_am.{hpp,cpp}`, `lte_am_bearer.{hpp,cpp}` | Real AM entity (mod 1024, 512 window, retransmission, STATUS, reassembly) already carried on DCCH for SRB1. |
| Simulated Uu | `src/lte/rrc-runtime/uu_transport.{hpp,cpp}` | UDP envelope: association, direction, logical channel (CCCH/DCCH/PCCH) and opaque RLC bytes. |
| SRB1 RRC runtime | `src/lte/rrc-runtime/rrc_srb1_runtime.{hpp,cpp}` | Initial access (SRB0/TM), SRB1 AM+PDCP, AS Security Mode, UL/DLInformationTransfer, PCCH paging, release. |
| eNB RRC bridge | `src/lte/enb/enb_rrc_bridge.{hpp,cpp}` | S1AP Initial UE Message / UL/DL NAS Transport over the real SRB1 runtime; deferred ICS commit after AS security. |
| LTE RRC codec | `src/lte/rrc/rrc_handover.cpp`, `rrc_information_transfer.cpp` | asn1c 15.6.0 UPER codec; DL-DCCH/UL-DCCH wrappers already used. |

## 2. Answers to the Workstream A questions

1. **Is there a GTP-U user plane?** Yes, on the network side: a real GTP-U UDP
   socket with TLS-free G-PDU encapsulation, TEID lifecycle and End Marker
   handling.
2. **Which paths really forward GTP-U?** The legacy software-radio path (UE TUN
   <-> `DATA_UPLINK`/`DATA_DOWNLINK` <-> S1-U) forwards real IPv4 packets over a
   real GTP-U socket. The S1-U side is production code.
3. **Is there a production UE TUN?** Yes, a real Linux TUN, created after the
   Attach Accept assigns the PDN address.
4. **Is there UE IP assignment?** Yes, IPv4 only, from the ESM Activate Default
   EPS Bearer Context Request; IPv6 is not implemented.
5. **Is there a Default EPS Bearer?** Yes in NAS: the UE decodes the activation,
   accepts it, retains EBI/QCI/PDN address; the eNB holds a `DefaultBearerContext`
   per E-RAB with S1-U TEIDs.
6. **Is there E-RAB establishment?** Yes, from S1AP Initial Context Setup and
   E-RAB Setup, with E-RAB ID, QoS, transport address and TEID.
7. **Is there a DRB codec and runtime?** **No.** There is no DRB identity, no
   `radioResourceConfigDedicated`/`DRB-ToAddMod` codec and no DRB bearer. SRB1
   is the only RRC bearer with a runtime.
8. **Is there an LTE PDCP data plane?** The DRB12 PDCP profile exists and is
   tested, but no data path instantiates it. Only the SRB profile runs.
9. **Which RLC modes exist?** TM (SRB0) and AM (SRB1). UM does not exist.
10. **What does Uu actually carry?** RRC on CCCH/DCCH and RRC Paging on PCCH.
    No user-plane PDU travels on Uu, and `LogicalChannel` has no DTCH.
11. **What remains legacy-only?** All IP user-plane traffic: uplink/downlink
    frames on the legacy `enbLink` socket. In a `uu` configuration the eNB's
    `sendRadio` deliberately drops those frames for a Uu UE, so a Uu UE has no
    working user plane at all today.
12. **How to connect them?** Add a DTCH logical channel to the Uu transport, a
    DRB bearer (PDCP DRB12 + RLC AM) on both sides, a real RRC
    `RRCConnectionReconfiguration` carrying `DRB-ToAddModList`, and route eNB
    DRB traffic into the existing `S1uEndpoint` (no second GTP-U codec).

## 3. Gap this phase must close

The control plane (Attach, Detach, ECM-IDLE, Service Request, Paging) already
runs on the production UE over SRB1. The user plane does not:

- the UE sends `BEARER_READY` and `DATA_UPLINK` on the legacy socket even in Uu
  mode, where the eNB has no peer for that endpoint and refuses them;
- the eNB has no way to deliver a downlink G-PDU to a Uu UE (`sendRadio` drops
  legacy frames for `UuSrb1`);
- there is no DRB identity mapping, no DTCH, and no RRC DRB configuration.

the default-bearer work therefore adds the missing user-plane layers without re-implementing GTP-U,
TUN, AM RLC or the PDCP profiles: the existing code is composed, not duplicated.

## 4. Reuse decisions

- GTP-U, S1-U socket, TEID allocator and End Marker handling: reuse unchanged.
- TUN, IPv4 validation and TFT classification: reuse unchanged.
- PDCP `PdcpSecurityEntity` DRB12: reuse; K_UPenc from the existing AS contexts.
- `LteAmBearer`/`LteAmEntity`: reuse for DRB on a new DTCH channel; the
  entity itself is not modified.
- RRC UPER codec (asn1c 15.6.0): reuse; add the DRB reconfiguration and
  completion messages, no private fields.
- Uu envelope: add `LogicalChannel::DTCH`; the DTCH payload starts with a
  one-octet DRB identity (the simulator's stand-in for MAC LCID demultiplexing).

## 5. Explicit non-claims

- IPv6 and dual-stack PDN are not implemented.
- RLC UM is not implemented; DRB uses RLC AM, which already exists for SRB1.
- This phase does not run a live Open5GS EPC, 512 UEs or a 1 Gbps acceptance.
- `LTE_DEFAULT_BEARER_OVER_SRB1_READY` is a historical, misnamed flag and stays
  false; the default bearer user plane is a DRB capability in this phase.
