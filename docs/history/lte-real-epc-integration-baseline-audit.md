# Real-EPC integration baseline audit

- Date: 2026-11-25
- Branch: `develop`
- HEAD / origin/develop: `8b54dfe41350e40af7f0a34ee98c59535cc9e1b6`
- origin/master: `4f45e18f80b0684f7d6e29f1fea0f579e9243d68` (frozen)
- Worktree at audit start: clean (the user-plane reliability work report updates are in git-ignored `docs/history/`)

## 1. Historical Open5GS integration

Real Open5GS Attach is not new to this repository:

- `docs/operations/lte-512-real-attach-acceptance.md` (verdict `REAL_512_UE_ACCEPTED`)
  records 512 authorized subscribers completing genuine EPS-AKA, NAS security,
  Attach Accept/Complete, default EPS bearers and unique PDN IPv4 addresses
  against the owner's running Open5GS at `10.10.0.139`, using the production
  `lte-ue` and `lte-enb` binaries. The campaign used `apn cmnet`, pool
  `10.45.0.0/16`, TAC 1/2, eNB-ID `0x19D`, and detached every session through
  the production Detach path. A pilot ICMP through the real S1-U path received
  replies.
- `docs/protocols/lte-open5gs-s1-handover-interoperability.md` and `docs/architecture/lte-s1-setup.md`
  record the real SCTP/S1AP transport and S1 Setup behaviour.
- `config/open5gs-lte-enb.local.yaml` and `config/open5gs-lte-ue*.local.yaml`
  are the private live-EPC laboratory configurations. The eNB file already
  names the live MME `10.10.0.139:36412`, the loopback S1-U `127.0.0.5:2152`
  and the real SCTP retry policy. The UE file names the designated test
  subscriber `460020000000007`, APN `cmnet`, MTU 1400.
- The historical live campaign's UE lifecycle was attach-only: it proved NAS,
  EPC Attach, the default bearer, the PDN address and a pilot S1-U ICMP, but it
  did not carry sustained production-DRB traffic through the real SGW-U/PGW-U.
  The production Uu/DRB/PDCP/RLC AM user plane was validated in the ECM-IDLE work-the user-plane reliability work only
  against the deterministic MME/SGW-U.

Conclusion: the real MME/HSS/SGW-U/SMF path and the production UE/eNB binaries
are already known to interoperate for Attach. What the real-EPC work adds is the current
production Uu + DRB + PDCP + RLC AM user plane through the real Open5GS
SGW-U/PGW-U, with real UE IP and real GTP-U F-TEIDs.

## 2. Current the user-plane reliability work architecture relevant to the real-EPC work

- `src/lte/enb/app.cpp` owns a real `sctp::SctpClient` to the MME, performs S1
  Setup, binds the association epoch to `EnbMultiplexer`, and drains the shared
  user plane before a bounded SCTP receive.
- `EnbMultiplexer` accepts the same S1AP dispatcher for the deterministic peer
  and the live MME. When `uu.port` is configured it owns the production Uu
  socket and the SRB1 bridge.
- `src/lte/ue/app.cpp` runs the production UE; with a `uu` block it owns the
  `UuNasTransport`, the DRB12 PDCP, the LTE RLC AM, the TUN and the user-plane reliability work
  backpressure. The `user-plane` lifecycle attaches, keeps the TUN/DRB and
  accepts an ECM-IDLE release followed by a Service Request restoration.
- The user-plane reliability work fixes (1 ms RLC tick cadence, SRB completion, DRB configuration
  deferral, t32/ms40/p32 AM, bounded drains, TUN 64/16 backpressure) are in
  `8b54dfe`; CI run `45542203055` is 8/8 success.

Gap to close: the eNB live config has no `uu` block, and the UE live config is
`paging` with no `uu` block. The two halves exist; the real-EPC work joins them and runs the
real EPC path.

## 3. Live Open5GS environment (read-only audit)

| Item | Observed |
|---|---|
| Install | xCloud Open5GS build at `/usr/local/src/xcloud-5gs/install`; processes started 7 days ago; binaries were deleted after start |
| Version | Open5GS 2.8.0 (recorded by the performance campaign) |
| MME | `10.10.0.139:36412` SCTP, PLMN 460/02, TAC 1 and 2, GUMMEI group 2 / code 1 |
| HSS | MongoDB `xcloud`, 1000 subscribers; 460020000000007 exists with K/OPc/AMF matching the designated local config (compared without printing them) |
| SGW-C / SMF | 127.0.0.3 / 127.0.0.4 internal; SGW-U GTP-U `10.10.0.139:2152` |
| PGW-U / UPF | `smfd` 127.0.0.4:2152, `upfd` 127.0.0.7:2152 (5G) |
| PDN sessions | `cmnet` 10.45.0.0/16 (ogstun gateway 10.45.0.1), `cmwap` 10.47/16, `ims` 10.46/16 (ogstun1) |
| MTU | SMF 1400 |
| Active sessions at audit | 5 (owner's); subscriber 7 not attached (`mme_host` absent, no recent MME log entry) |
| SCTP/GTP-U | kernel SCTP present; MME 36412 and SGW-U 2152 listening |

No Open5GS service was restarted, reconfigured or modified. No subscriber was
created, changed or deleted. The designated test subscriber is
`460020000000007` (`cmnet`), whose local configuration is mode 600, outside Git.

## 4. the real-EPC work acceptance topology

```
host namespace (live EPC)                          d9ue namespace
+------------------------------------------+       +-------------------------+
| MME 10.10.0.139:36412  HSS  PCRF         |       | production lte-ue       |
| SGW-U 10.10.0.139:2152  SMF  10.10.0.139 |       |  uu 10.99.0.2:47101     |
| ogstun 10.45.0.1/16 (PDN)                |       |  TUN 10.45.0.x, route   |
|                                          |       |  10.10.0.139/32 via TUN |
| production lte-enb                       |       |                         |
|  SCTP 10.10.0.139 -> MME                 |       |                         |
|  S1-U 127.0.0.5:2152                     |       |                         |
|  uu   10.99.0.1:47100  <---- d9v0/d9v1 --+-------+ 10.99.0.2              |
| iperf3 server 10.10.0.139:5201 (host)    |       | iperf3 client (TUN IP)  |
+------------------------------------------+       +-------------------------+
```

The eNB stays in the host namespace so its loopback S1-U is reachable from the
SGW-U, and the UE stays in an isolated namespace so its PDN address is not a
local host route: downlink traffic must return through the PGW-U's `ogstun`,
not be delivered locally. The temporary veth `10.99.0.0/24` is a new isolated
test interface, removed after the run; no existing interface or route is
changed. The test endpoint is the host's existing `10.10.0.139`, so no PDN
interface or EPC route is added.

## 5. Reuse and adaptation

| Area | Status |
|---|---|
| S1-MME SCTP / S1 Setup / S1AP | Reuse `src/lte/enb/app.cpp`, `src/lib/sctp`, codec |
| NAS/EPS Attach/AKA | Reuse production UE NAS/ESM and the real HSS |
| Initial Context Setup / E-RAB | Reuse `EnbMultiplexer` and the codec |
| Uu/SRB1/DRB/PDCP/RLC AM | Reuse the ECM-IDLE work-the user-plane reliability work production path; add `uu` to the live configs |
| S1-U GTP-U | Reuse production `S1uEndpoint`; use the real SGW-U F-TEID |
| UE PDN address | Adopt the Attach Accept address; no fixed 10.45.0.2 |
| Test endpoint | Host 10.10.0.139 reached through the real PGW-U/ogstun |
| Detach / cleanup | Production UE Detach; no EPC restart |

## 6. Execution risks

1. The test subscriber's SQN at the HSS is not stored as a `security.sqn`
   field; the UE's configured initial SQN is used. A replay/AKA failure would be
   reported, not bypassed.
2. The live MME's ICS message shape must be accepted by the production bridge;
   this is the main untested seam. A refusal is recorded, not worked around.
3. ECM-IDLE/Service Request requires a network context release; the live Open5GS
   MME does not offer a controlled trigger in this environment. If no release
   can be produced without changing EPC configuration, G26 is PARTIAL.
4. The OCS/charging quota is a hard limit; the real-EPC work run is bounded to short 30 s
   flows and will stop on a session teardown rather than altering any balance.
