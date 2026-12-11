# Test AF (Rx and N5)

Test-owned AF emulation for LTE Rx (TS 29.214 over Diameter) and NR N5
(Npcf_PolicyAuthorization, TS 29.514). It is used only to build, encode and
correlate application-policy requests during qualification work; it is **not**
compiled or linked into `lte-enb`, `lte-ue`, `nr-gnb`, `nr-ue` or `nr-cli`.

## Layout

| Module | Purpose |
|---|---|
| `diameter.py` | Dependency-free Diameter base + Rx message/AVP codec (RFC 6733). |
| `rx.py` | Rx AAR/AAA and STR/STA builders, IPFilterRule rendering, BER-style client (CER/CEA first). |
| `n5.py` | AppSessionContext builders (create/update/delete), response and notification parsing, optional HTTP/2 transport. |
| `session.py` | Attributable AF session manager with bounded lifecycle evidence. |
| `operational.py` | Explicitly-gated live runners, notification sink, config validation. |
| `rx_server.py` | Listening Rx peer: accepts the PCRF's connection, answers CER/CEA, drives AAR/STR, answers DWR. |
| `flows.py` | Canonical TS 29.214 uplink (`permit in`) / downlink (`permit out`) Flow-Description builders. |
| `__main__.py` | Offline encoder CLI and gated `run-rx`/`run-n5`. |

## Rx peer modes

The deployed PCRF uses active peers (`ConnectPeer { ConnectTo ... }`) toward the
AF, like the IMS P-CSCF Rx listener. Two modes are supported:

- **Client** (`RxClient`): the AF connects to the PCRF and sends CER, then
  AAR/STR. Use only when the peer accepts an inbound AF connection.
- **Listener** (`RxPeerListener`): the AF listens on a loopback port configured
  as the PCRF peer; it answers the peer's CER with CEA (`Vendor-Id` 10415 and the
  Rx application), answers Device-Watchdog requests, then sends AAR/STR and
  reports the real AAA/STA Result-Code. This matches the working laboratory
  deployment.

3GPP Rx AVPs (AF-Application-Id 504, Media-Component-Description 517 and its
children) must be encoded **vendor-specific with Vendor-Id 10415**; otherwise
freeDiameter answers `5001 DIAMETER_AVP_UNSUPPORTED`. The codec applies this in
`rx.py`.

Flow-Description direction follows TS 29.214: **`in` is uplink**
(IP-CAN/UE → AF), **`out` is downlink** (AF → IP-CAN/UE). Writing the direction
backwards makes the core compile the server port as a local port, so uplink
traffic fails QoS-rule classification. Build uplink rules as
`permit in <proto> from <ue> to <server> <port>` and downlink rules as
`permit out <proto> from <server> <port> to <ue>`, or use
`flows.uplink()` / `flows.downlink()` / `flows.media_flows()`; deterministic
tests cover the reversed-direction regression.

N5 termination is `POST /npcf-policyauthorization/v1/app-sessions/{id}/delete`
(not HTTP DELETE); the adapter uses that operation. |

## Operational mode (disabled by default)

Live execution needs both `--enable-live` and a local JSON config that passes
`operational.validate_config`: `mode: "live"`, `lab: true`, `rat` of `lte` or
`nr`, and the peer in an explicit `allow_peers` list. Nothing live runs by
default and the CLI refuses without the flag.

```bash
python3 -m tools.test_af run-rx --enable-live --config <local-config.json> --out result.json
python3 -m tools.test_af run-n5 --enable-live --config <local-config.json> --out result.json
```

- LTE (`run-rx`): CER/CEA, AAR/AAA, STR/STA against the allowed Diameter peer,
  recording the session lifecycle and marking it removed on exit.
- NR (`run-n5`): create → optional PATCH → DELETE, with the DELETE attempted
  even if an earlier step fails; an optional `NotificationSink` records N5
  callback bodies.
- Failures raise `OperationalConfigError` (not authorized / malformed) or
  `OperationalError` (rejected step); socket timeouts are bounded by `timeout`.

Keep the operational config local (do not commit peers, credentials or
subscriber material). Real-core use still requires the owner authorization in
`reports/dual-rat-real-core-additional-policy-authorization.md`.

## Supported operations

Rx (`rx.RxRequest` / `rx.RxClient`):
- Create an application policy session (AAR) with Subscription-Id (IMSI or SIP
  URI), Framed-IP-Address/IPv6-Prefix and Media-Component-Description.
- Media-Sub-Component with Flow-Number and Flow-Description (IPFilterRule).
- Terminate the session (STR) with a Termination-Cause.
- Correlate the AAA/STA answers by Session-Id and Result-Code.

N5 (`n5.N5Request` / `n5.N5Client`):
- `POST /npcf-policyauthorization/v1/app-sessions` (create).
- `PATCH /.../{appSessionId}` (QoS reference or flow-description update).
- `DELETE /.../{appSessionId}` (remove).
- Parse `ascRespData`/`evsNotif` notifications and the `Location` header.

## Deterministic verification

`tools/tests/test_test_af.py` covers codec round-trips, AAR/STR field decoding,
a loopback Diameter CER/CEA + AAR/AAA + STR/STA handshake, N5 payload shape and
lifecycle against a fake transport, notification parsing, the gated operational
lifecycle (success, bounded timeout, delete-on-failure, create-failure),
notification sink, invalid/unauthorized config rejection, CLI gating and
production isolation. Run:

```bash
python3 -m unittest tools.tests.test_test_af -v
```

## Boundaries

- Do not link this package into production targets; an isolation unit test
  enforces that no `src/` file or CMake target references it.
- Real-core AF use (registering a Diameter peer, granting PCF AF permissions,
  binding via BSF, or mutating a shared subscriber policy) requires an explicit
  owner authorization captured in
  `reports/dual-rat-real-core-additional-policy-authorization.md`. The CLI is
  offline-only for this reason.
- The deployed PCF parses `qos_profiles` only inside the `pcf:` subtree; a
  root-level list is ignored and a `qosReference` the PCF does not know returns
  403. Verify the effective policy before relying on a mapping.
