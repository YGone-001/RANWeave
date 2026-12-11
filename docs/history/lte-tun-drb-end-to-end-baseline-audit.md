# TUN end-to-end baseline integration audit

Starting baseline: `b83b36c3cc0e6f4f86e656794d7af17dd9e9babd` on `develop`
(origin/develop identical; origin/master `4f45e18` frozen; worktree clean).

This record answers the TUN end-to-end work Workstream A questions from the actual the default-bearer work sources
before any the TUN end-to-end work code was written.

## 1. Production UE TUN

1. **How does `lte-ue` create a TUN?** In `src/lte/ue/app.cpp`, after the Attach
   Accept assigns the PDN IPv4 address, `TunDevice(config.tun, assignedIpv4)` is
   constructed. It calls `nr::ue::tun::TunAllocate/TunConfigure`, sets the
   address /32, the MTU and any explicit routes, and makes the fd non-blocking.
2. **Does the production app own it?** Yes. `Run` holds a
   `std::unique_ptr<TunDevice> tun` for the process lifetime and destroys it on
   release or shutdown.
3. **Can it read Linux TUN IP packets?** Yes. The main loop reads up to 16
   packets per turn from `TunDevice::readPacket`, validates the IPv4 packet and
   requires the source to equal the assigned UE address.
4. **Can it write decrypted DL packets to the TUN?** Yes. The default-bearer work DRB deliverer
   validates the IPv4 packet and destination and calls `TunDevice::writePacket`.
5. **Bearer selection?** `SelectUplinkBearer` returns the default EBI or the
   dedicated EBI whose TFT matches; no match falls back to the default bearer.
6. **Does the TFT participate?** Yes, `lte::tft` classification is the only
   dedicated-bearer selector, with evaluation precedence.
7. **Does the production app call PDCP/RLC?** In Uu mode the app calls
   `DrbRuntime::SubmitIp`, which runs `PdcpSecurityEntity` (DRB12, EEA2) and the
   LTE RLC AM entity. Before the default-bearer work it only used the legacy `DATA_UPLINK` frames.

## 2. eNB, S1-U and GTP-U

8. **Does the production EnbMultiplexer call the DRB runtime?** Yes. It owns
   `m_drbs` per Uu UE, creates the DRBs after the AS security/ICS commit, sends
   the RRC configuration, routes DTCH frames and the S1-U downlink.
9. **Does DTCH carry RLC PDUs?** Yes, over real UDP sockets; the payload is
   `kind(1) || DRB-id(1) || RLC PDU`.
10. **How does an eNB PDCP SDU reach S1uEndpoint?** The DRB deliverer calls
    `onUuUplinkIp`, which calls `S1uEndpoint::forwardUplink` for the bearer; the
    endpoint encapsulates a G-PDU with the bearer's SGW TEID.
11. **How does S1uEndpoint demux?** `findBearerByLocalTeid` resolves the local
    TEID, the peer is validated against `sgwAddress:2152`, the bearer must be
    active, the IPv4 destination must match, and for a Uu UE the packet goes to
    the bearer's DRB; otherwise the legacy radio frame is used.
12. **Is there an independent SGW-U process?** No. the default-bearer work tests bind a fake SGW
    socket inside the test process (127.0.0.9:2152). There is no standalone
    deterministic SGW-U/PGW-U executable.
13. **Is there a Core-side TUN?** No. There is no network-side TUN or Linux IP
    endpoint; the default-bearer work only proves payload equality at the test boundary.
14. **How are the UE IP and Core routes established?** The UE IP comes from the
    NAS Activate Default EPS Bearer Context Request. No Core-side route exists
    because no Core-side interface exists.
15. **Which the default-bearer work tests are component-only?** `test/lte/drb_user_plane.cpp` drives
    two production DRB endpoints and the production S1uEndpoint over real Uu and
    GTP-U UDP sockets, but it is one process: no production `lte-ue`, no Linux
    UE TUN and no Core TUN. The production-UE and multi-process user-plane
    flags remain false.

## 3. EBI / E-RAB / DRB mapping

the default-bearer work uses `EPS bearer identity = E-RAB identity = DRB identity`. These are three
different namespaces in 3GPP:

- EPS bearer identity (EBI) is ESM identity (5..15).
- E-RAB identity is the S1AP identity of the radio access bearer.
- DRB identity is the RRC radio bearer identity (1..32), mapped to a logical
  channel identity.

The equality is a deliberate controlled mapping for the single default bearer,
not a protocol rule. The current code derives all three from the same byte in
`EnbMultiplexer::establishUuDrbs` and `DrbConfig`; a second bearer with a
different E-RAB/DRB numbering would need an explicit table. the TUN end-to-end work will make the
mapping explicit (EBI -> E-RAB, EBI -> DRB, DRB -> LCID) while keeping the
default-bearer behavior, so the end-to-end test cannot hide a mapping defect.

## 4. What the TUN end-to-end work must add

1. An explicit bearer/radio mapping table on the eNB side.
2. An ICS Response decoder so the deterministic MME can learn the eNB local
   TEID and S1-U address (today only the encoder exists).
3. A standalone deterministic SGW-U/PGW-U process with a real GTP-U socket on
   :2152 and a Core-side Linux TUN.
4. A production eNB + deterministic MME process built on `EnbMultiplexer`
   (rather than the ECM-IDLE work bridge-only peer) so the production S1uEndpoint and DRBs
   are the ones under test.
5. A production-UE lifecycle mode that stays alive after an ECM-IDLE Service
   Request restoration so post-restoration traffic can be measured.
6. A privileged multi-namespace test with UE TUN, Core TUN, veth and real
   ICMP/UDP/TCP (and iperf3 when available).
7. A blocking GitHub Actions job for that multi-process acceptance.

## 5. Reuse decisions

- PDCP/RLC/DRB/Uu/S1-U/GTP-U/TEID/TUN: reuse the default-bearer work code; no new stack.
- NAS/ESM/AS security fixtures: reuse the deterministic MME logic from
  `tools/lte-uu-attach-peer.cpp`.
- Network namespace/TUN governance: follow the privileged LTE TUN job pattern.
- The SGW-U/PGW-U is deterministic test infrastructure, never a real EPC; it
  must not be described as Open5GS or as an S11/S5 procedure.

## 6. Non-claims

- No live Open5GS, 512-UE or 1 Gbps acceptance.
- No IPv6/dual-stack, RLC UM, DRX, TAU or Recovery.
- The internal READY/control messages are simulator transport control, not
  3GPP RRC/NAS.
