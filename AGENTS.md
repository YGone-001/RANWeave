# AGENTS.md

Development and safety requirements for this repository: build and test entry
points, what must never be committed, the `develop` commit style, the GTP-U
receive path, and the constraints for driving the LTE path against a live EPC.

Rules say what a change must not weaken. Paths, symbols, constants, log strings,
flags and test filters are normative and reproduced exactly.

## Layout

| Path | Contents |
|---|---|
| `src/apps/` | executable entrypoints: `nr-gnb`, `nr-ue`, `nr-cli`, `lte-enb`, `lte-ue` |
| `src/nr/` | 5G NR implementation (`gnb/`, `ue/`) |
| `src/lte/` | LTE implementation (`enb/`, `ue/`, `common/`) |
| `src/platform/` | RAT-neutral platform services (`ip/`, `qos/`, `tun/`) |
| `src/asn/` | generated and hand-maintained ASN.1 codecs |
| `src/lib/` | shared protocol and platform libraries |
| `src/utils/` | configuration, logging and utility code |
| `src/ext/` | vendored third-party libraries |
| `src/integrations/devbnd/` | developer binder integration |
| `test/` | doctest suites, driven through `ctest` |
| `config/` | example configurations; `*.local.yaml` are private and git-ignored |
| `docs/` | records under `architecture/`, `protocols/`, `user-plane/`, `performance/`, `operations/`; `docs/history/` holds archived reports and text evidence |
| `tools/` | fixture generators and protocol references |
| `.github/workflows/test.yml` | the CI matrix |

RAT ownership and the rules for adding shared components are recorded in
`docs/architecture/source-tree.md`. LTE and NR keep separate protocol
implementations and state machines.

`docs/performance/lte-performance-scalability-roadmap.md` is a roadmap, not a
task list: milestones stay `DEFERRED — NOT IMPLEMENTED — NOT BENCHMARKED` until
deliberately taken on; otherwise leave it alone.

## Build and test

```bash
make build          # Release build; copies the run binaries into build/
make test           # Release build of the test binary, then ctest
```

`make build` clears `build/` and reconfigures `cmake-build-release`. The test
binary is `cmake-build-release/nr-tests`; filters look like
`./cmake-build-release/nr-tests --no-version --test-case="lte/paging/wait:*"`.

CI is the acceptance bar: every job must pass on the exact pushed commit (GCC,
Clang, ASan+UBSan, coverage, privileged TUN, multi-process production UE).
Local: Release per compiler; Debug with `-DRANWEAVE_SANITIZE=address,undefined`;
Debug with `-DRANWEAVE_COVERAGE=ON`; privileged cases under `unshare --net`
with `RANWEAVE_RUN_PRIVILEGED_TUN_TESTS=1`. The `vm.mmap_rnd_bits` sysctl step
may be skipped locally; CI sets it.

CMake options are `RANWEAVE_SANITIZE` and `RANWEAVE_COVERAGE`; legacy build
aliases were removed, and passing them no longer configures the build.

A `doctest::skip()` case has no `ctest` entry. The privileged job runs
`nr-tests --no-skip --test-case="<exact title>"` as root in a private netns
with a real `/dev/net/tun`, one invocation per case, each with its own log and
execution/completion sentinels; absent sentinels mean failure whatever the exit
code.

## Mandatory Isolated and Real-Core Acceptance

- Applicable protocol, bearer and user-plane changes require deterministic
  isolated acceptance. Applicable production interoperability changes also
  require bounded regression against the deployed EPC or 5GC using the actual
  production simulator entrypoints. Synthetic peers satisfy the isolated
  gate. Historical live evidence alone cannot qualify a changed implementation.
- Scope the regression to the production diff. Shared infrastructure affecting
  both RATs requires applicable live smoke tests in both. RAT-specific work
  requires live testing of the affected RAT and a smoke test of the other RAT
  when shared components or its interoperability may be affected. For docs,
  comments or demonstrably non-runtime changes, record the reused runtime SHA
  and why it applies. Historical scale and performance campaigns stay deferred.
- Verify functional registration and security, assigned addresses and actual
  bidirectional TUN traffic, affected feature behavior, protocol release and
  owned-resource cleanup. Use simulated Uu with LTE PDCP/RLC and NR Profile 2
  with required/performed UP protection for the primary runs. Retain correlated
  core-interface evidence and record isolated and live outcomes independently.
- The owner's standing scope covers routine bounded attach or registration,
  available sessions, probes, release and cleanup using only verified,
  designated test subscribers and existing profiles. Shared network function
  changes, subscriber writes, dedicated policy or charging changes, real
  phone actions, shared network changes and performance or scale campaigns
  require separate explicit owner authorization. Check resource headroom and
  co-tenant health before and during the run. Keep all live evidence private.
- Check the result of every pushed implementation commit at its delivery gate
  and require all existing hosted CI jobs on the final exact SHA. Keep hosted
  CI independent of private cores and credentials. Record the live-tested
  implementation SHA separately from any later docs-only SHA. A required
  live gate that is incomplete or blocked keeps full acceptance open.
  See `docs/operations/dual-rat-real-core-acceptance.md`.

## Testing rules

- Never assert on a `LogCapture` while capturing; the failure prints into the
  buffer. Record, `finish()`, assert.
- A production-run test uses that run's clean shutdown; a failure-path exit
  prints no statistics block, so a missing line proves nothing.
- No hand-built success that skips the production transition under test.
- Paging: build a valid S1AP Paging PDU and deliver it through the eNB's real
  S1AP dispatcher on non-UE-associated SCTP stream zero; each UE matches its
  own S-TMSI. Never inject `PAGING_INDICATION` into the UE.
- An outstanding Service Request retransmission is not another Paging round;
  count restorations by completed access epochs, not UE answers.
- Restoration proof: independent user-plane traffic on **every** claimed
  bearer (default plus dedicated; the dedicated flow uses its TEID).
  Control-plane-only, or a loopback packet that never left its socket pair, is
  not proof.
- Wait for a fake peer's synchronised event, not the "sent" log line; a worker
  may still hold the datagram at shutdown. `test/lte/ue_mobility_context.cpp`
  publishes TAU Complete under a mutex and waits on a bounded condition
  variable; a timeout fails.

## NR GTP-U and deterministic production acceptance

- The NR gNB GTP task owns each UE/PSI resource and both its downlink TEID and
  reverse UE/PSI indexes. Session release removes both session AMBR buckets
  and both indexes. UE context release enumerates and releases every session
  before clearing the UE AMBR buckets. A duplicate PSI or downlink TEID
  preserves the existing resource.
- NGAP AMBR is in bits per second. The GTP limiter passes the exact rate to
  `qos-platform`, which computes the one-second byte allowance separately from
  burst capacity. Legacy paths continue to use the first configured flow.
  Profile 2 uses the authenticated SDAP QFI.
- Initial NAS slice selection may remove only Requested NSSAI from a decoded
  plain Registration Request. Preserve all other bytes, including the form of
  the UE security capability, and pass protected NAS through untouched.
- The production fixture uses SCTP N2, UDP RLS/N3 and a real IPv4 TUN in a
  fresh anonymous namespace per run. Keep it on test-owned loopback and TUN
  links with synthetic credentials. Require verified registration, both
  sessions, exact UL/DL UDP payloads, old-TEID drops and cleanup before the
  completion sentinel. The coverage job requires three fresh repetitions.
- Keep both standalone RAT CI builds and the blocking NR coverage and
  sanitizer integration steps. The NR RLC engine has isolated deterministic
  verification. The opt-in production NR profile uses PDCP/RLC for signaling.
  Legacy and SRB-aware profiles retain the raw IPv4/RLS/N3 user plane.
  Full bearer-aware profile 2 uses protected NR data radio bearers.
  The deterministic profile carries no real-5GC claim.
- Records: `docs/user-plane/nr-gtpu-session-lifecycle.md`,
  `docs/protocols/nr-registration-pdu-session-runtime.md` and
  `docs/operations/nr-deterministic-integration-testing.md`.

## NR RLC engine and bearer boundary

- `nr-rlc` belongs to NR and links into the combined test executable. Production
  `nr-ue` and `nr-gnb` keep raw IPv4 for profiles 0 and 1 and use RLC AM12
  for DRB traffic in profile 2. CMake
  gates keep `nr-rlc` outside `nr-cli` and LTE-only closure.
- TS 38.322 V18.2.0 defines the tested wire formats. TM has no SN. UM supports
  6/12 bits and AM supports 12/18 bits. Keep independent vectors and checked
  codec extents. Set reserved bits to zero on transmit and ignore them on receive.
- An insufficient grant never acknowledges over a missing SN. AM only applies
  feedback to submitted data and never reuses released payload. UM/AM discard
  only SDUs that have not started transmission. Protect the receive window,
  byte ranges, buffer charges and timer semantics in deterministic tests.
- Future bearer callers use `tryReceiveSdu` for backpressure, supply writable
  grant extents, drive deadlines with a monotonic clock and fence stale
  transport by bearer generation. One owner serializes calls and callbacks.
- Run `--test-case="lib/rlc/*"` for the codec and entity suite. The ordinary
  sanitizer and coverage jobs exercise those cases. See
  `docs/protocols/nr-rlc-engine.md` and
  `docs/protocols/nr-rlc-bearer-integration-contract.md`.

## NR PDCP and AS security boundary

- `nr-pdcp` and `nr-security` belong to NR under `src/nr/common/`. The
  combined `nr-tests` links them with `nr-rlc`. Production NR nodes consume
  these libraries through `nr-bearer`. Keep `nr-bearer` and the engines outside
  `nr-cli` and LTE-only builds.
- Preserve the TS 38.323 V18.4.0 data-PDU profile: SRB12, DRB12 and DRB18.
  SRB has no D/C and always carries a 4-octet MAC-I field. DRB D/C=0 is
  unsupported. TX clears reserved bits; RX ignores reserved bits for header
  decoding and verifies the full received header when integrity is active.
- TS 33.501 V18.8.0 initial 3GPP AS derivation and NEA2/NIA2 are verified.
  RRC and UP keys are separate. The BEARER field is RRC RB identity minus
  one. Preserve explicit protection selection and reject unsupported IDs.
  No key, NAS context or subscriber credential is logged or passed from the
  UE NAS owner into PDCP. UE NAS hands only K_gNB to RRC. The gNB gets
  K_gNB from the NGAP Initial Context Setup Security Key.
- One owner serializes direction state. RLC admission uses `tryReceiveSdu`.
  Preserve the one pending sealed PDU and its COUNT across retries. Reject
  exhaustion instead of wrapping. Authentication failure, duplicate and
  stale traffic cannot update receive state.
- Replace and release using generation fencing on transport, timers and
  callbacks. Changing a bearer generation does not permit same-key COUNT
  reset. Initial SRB1 protection promotes under the same epoch and preserves
  TX/RX COUNT and sealed retry bytes.
- `rlsBearerAware: true` is opt-in at both peers. Heartbeats must establish
  profile agreement. Raw dedicated RRC is refused in this profile. SRB0
  uses RLC TM straight to CCCH. SRB1 uses PDCP12/AM12 after actual RRCSetup.
  Neither RLS TX ACK nor a fixture event may stand in for RLC STATUS.
- RRC SecurityModeCommand and Complete use NIA2 and are unciphered.
  Verify COUNT, integrity and transaction before committing. NGAP Initial
  Context Setup waits for the authenticated RRC result under the same
  context and epoch. Derived keys stay with SRB1. Keep the release bearer
  until AM acknowledgement or bounded failure.
- Preserve the private-namespace regression for both radio profiles.
  See `docs/protocols/nr-srb-runtime.md`, `docs/protocols/nr-rrc-as-security-activation.md`
  and `docs/protocols/nr-radio-bearer-transport.md`.
- Run `--test-case="nr/security/*,nr/pdcp/*"`. See
  `docs/protocols/nr-pdcp-engine.md`, `docs/protocols/nr-as-security-foundation.md`
  and `docs/protocols/nr-pdcp-rlc-bearer-integration-contract.md`.

## NR full bearer-aware data boundary

- `rlsFullBearer: true` is opt-in at both peers. Profile 2 keeps the SRB
  frame format, uses explicit DRB/LCID/epoch/generation for data and refuses
  raw RLS user DATA. Keep `nr-sdap` and the data bearer owners outside LTE
  and `nr-cli` closure.
- The bounded profile is IPv4, IPv6 or IPv4v6, one default and at most one
  additional non-GBR QFI on one DRB per session, PDCP12, AM12, NEA2 and NIA2. Resolve PSI/QFI from the
  authenticated NAS and NGAP procedures plus protected RRC configuration.
  Count and generation are per bearer. Never reuse a DRB identity under
  the same AS key or treat an RLS acknowledgement as RLC STATUS.
- The configured SDAP data octet stays clear and is included in the PDCP
  integrity input. Cipher only the IP packet and MAC-I. Key ownership
  remains in RRC and PDCP; logging or forwarding key material is forbidden.
- A matching authenticated RRC completion and confirmed GTP batch precede
  NGAP setup success. Release fences late traffic and clears the bearer,
  NAS binding, TUN, both TEID indexes and session limiters. Other sessions
  retain their COUNT and readiness unless context release is required.
- The harness requires three fresh private-namespace runs, exact TUN/N3
  traffic, independent OpenSSL verification, and cleanup. See
  `docs/user-plane/nr-protected-user-plane.md`.

## QoS rate enforcement

- Keep `qos-platform` RAT-neutral. RAT owners validate identity and packet
  extent before charging each inner IP byte once. Transport, RLC and PDCP
  retransmissions do not cause another debit.
- Monotonic updates settle the previous policy, clamp credit and preserve
  unrelated aggregates. Keep finite zero, absent and unlimited distinct.
- LTE eNB scopes UE-AMBR to non-GBR traffic and MBR to valid dedicated GBR
  bearers. The LTE UE applies authenticated APN-AMBR to uplink non-GBR
  traffic in its one active PDN. S1AP and ESM outcomes are independent.
- NR GTP owns UE-AMBR and the simulator-local Session-AMBR guard. A rate-only
  NGAP modification waits for the owning task, uses the current context/PSI
  generation and preserves the DRB, QFI mappings, PDCP COUNT and TUN.
- Keep [rate-test evidence](docs/operations/qos-rate-control-testing.md)
  local. Exercise fresh namespace repetitions for both IP profiles.

## Bearer and QoS-flow modification

- LTE E-RAB Modify and protected NAS have separate outcomes. Keep EBI and
  linked default ownership and apply the UE's QoS and TFT as one candidate.
  Supported S1-U endpoint replacement preserves the eNB-local TEID.
- NR network-initiated modification uses PTI 0. Apply the rules and optional
  flow description against the existing family, default policy and the
  authorized SDAP mapping. Reject invalid candidates without broadening a rule.
- The added NR QFI stays on the existing DRB, LCID, generation and session.
  A protected RRC SDAP mapping update preserves PDCP/RLC entities. Submit the
  one-octet UL SDAP End-Marker through protected PDCP on the default DRB.
  It authorizes no traffic or tunnel state.
- Validate the matching protected RRC result and GTP owner confirmation
  before an N2 success for a changed mapping. An uncertain modified session
  must be released before another modification. Preserve sibling forwarding.
- Keep the new QoS and dual-stack raw records out of hosted artifact paths.
  See `docs/operations/nr-deterministic-integration-testing.md`.

## Inner IPv6 and IPv4v6

- Keep `ip-platform` RAT-neutral. Preserve exact packet extent validation,
  bounded IPv6 extension traversal and opaque fragments. Keep NAS requested
  and negotiated type distinct and refuse inconsistent address extents.
- IPv6 and IPv4v6 use LTE simulated Uu or NR profile 2. Existing raw profiles
  keep IPv4. Preserve PDCP protection, generation, EBI or PSI, QFI,
  the GTP-U peer and TEID checks, and IPv4 outer transport.
- Configure the NAS IID on the owned TUN. An in-band Router Advertisement
  establishes the autonomous /64. Preserve per-interface ownership and the
  namespace dev/inode checks. Keep host-wide sysctls unchanged.
- An IPv4v6 PDN or PDU session owns both addresses and its one TUN. A linked
  LTE dedicated bearer uses its default PDN address and its own transport.
  NR sibling state keeps its own address, mapping and COUNT on release.
- Run LTE IPv6 and IPv4v6 through the privileged production DRB job and NR
  through Coverage and ASan+UBSan. Use the private fixture and exact
  application and GTP-U packets. Use existing approved profiles for bounded
  real IPv6 qualification. Shared changes require separate authorization.
  See `docs/operations/dual-stack-integration-testing.md`.

## Real NR Open5GS qualification

- Real-core network and database mutations require separate explicit
  owner authorization. Prefer test-owned namespaces, a separate
  MongoDB instance and one synthetic subscriber. Access to a shared
  service follows the standing scope for verified designated subscribers and
  bounded traffic. Administrative database writes and network function changes
  require separate approval. Distinguish source revisions from binary
  and process provenance.
- Check resource headroom, swap and PSI and preserve the 512 MiB
  MemAvailable hard floor. Verify PID, start time and namespace before
  test-owned process cleanup.
- Validate the complete setup batch before spending DRB IDs 1–29.
  Refused batches spend none. Once issued, an ID stays spent for its AS
  context even if radio configuration subsequently fails.
- Shared SMF policy activation requires approval for the active configuration,
  the original process manager, service interruption and SMF-only rollback.
  Validate a restorable backup, current process identity, NRF/SBI readiness
  and both PFCP peers before starting one designated test UE.
- Require actual N2, N3, N4 and N6 evidence for each real-core status. The
  setup transfer must show both `required` values and the successful response
  both `performed` values. Correlate TUN addresses, QFI, DRB, TEIDs, probe
  hashes and release PTI. Independent crypto, stale-traffic and AMBR tests
  use the synthetic fixture. Keep live capture metadata scoped and private.
- `ps-establish` submits its configuration to the NAS task and leaves RRC
  available for UAC. A same-context recreation check uses an empty default
  session list so the test can observe release before explicitly establishing
  the next session. A same-DNN dual run requires independent PSIs, DRBs,
  TUNs and tunnels, plus sibling PDCP continuity over both operations.
  See `docs/operations/nr-open5gs-interoperability.md`.

## GTP-U receive path

`S1uEndpoint::handleDatagram` is a safety boundary.

- `gtpu::Decode` accepts exactly Echo Request (1), Echo Response (2), End Marker
  (254) and G-PDU (255); anything else is rejected. Widening the whitelist
  requires a dispatch rule.
- Dispatch: Echo Request → `handleEchoRequest`, End Marker → `handleEndMarker`,
  **only** G-PDU → `handleGPdu`. Only a G-PDU reaches the UE link, frame
  encoders or user-plane counters; control messages never fall through.
- An End Marker names the TEID whose stream ends; it is not a release, bearer
  transition or handover authorisation. Handling one releases nothing, advances
  no access generation, starts no procedure; it is recorded and nothing moves.
  No eNB path generates or transmits one; the sole producer is the isolated SGW
  simulator (`handover_core_path.cpp`), to the old source endpoint only. Its S
  flag must be clear (TS 29.281 V14.0.0 §5.1); S set is refused at decode, with
  no runtime switch.
- TEID rules stay per type: G-PDU non-zero TEID, non-empty payload, no IE; End
  Marker non-zero TEID and, beyond an empty IE area, only well-formed Private
  Extensions; Echo zero TEID. Reject rather than guess.
- A Private Extension is Type `0xFF`, **16-bit** Length, **16-bit** Extension
  Identifier and value (TS 29.281 figure 8.6-1). Length excludes Type/Length
  and counts identifier and value: `Length >= 2`, element size `3 + Length`.
  The identifier is an IANA PEN and is never interpreted. No one-octet length;
  it accepts `FF 02 AA BB`, which is truncated.
- A local TEID is active (`UeRegistry::m_byLocalTeid`), retired
  (`RetiredTeidLedger`) or unknown. Every live-tunnel release goes through
  `UeRegistry::retireLocalTeid`; the sole exception is rollback of an
  establishment that never bound anything, where `unbindLocalTeid` drops the
  reservation and retires nothing.
- Uniqueness comes from the allocator alone: `allocateLocalTeid` reserves,
  `bindLocalTeid` accepts only a reserved value, no caller supplies its own.
  The allocator is monotonic over a bounded issuance window, never reissues,
  fails closed with `TeidExhausted`; the guarantee is process-lifetime only.
- `allocateLocalTeid` refuses zero/live/still-retired; `bindLocalTeid` refuses
  unreserved/still-retired. No revival withdraws a retirement record. The
  bounded ledger holds only identifier and retirement order (no UE identity,
  peer or subscriber data); it is an observation aid, not an allocation
  guarantee, and an aged-out identifier stays unusable.
- A G-PDU with an unresolved TEID is dropped: a retired TEID outlived its
  tunnel, an unknown one never had it. Neither may disturb bearer/UE state.
- `retiredTeidDrops` is a **process-lifetime endpoint-level** counter of the
  shared S1-U endpoint, not a per-UE forwarding counter. It appears as
  `retired-total=N` on the retired-drop warning and `drops(retired-teid)=N` on
  the shared shutdown line. Unknown, malformed, evicted-tombstone and
  unexpected-peer cases stay distinguishable. Append to the fixed warning
  prefix and pre-existing shutdown fields; never rewrite them. A cumulative
  log value is **not** proof a specific packet reached the real S1-U receiver;
  that needs a separately authorized probe and capture.
- Peer identity is validated per bearer against `sgwAddress:2152` before
  anything else, for control messages as well as G-PDUs; never after a state
  change.
- Detail: `docs/user-plane/gtpu-end-marker-retired-tunnel-lifecycle.md`; cases:
  `test/lte/gtpu_end_marker.cpp`
  (`--test-case="lte/gtpu/*,lte/enb/retired-teid*"`).

## Dedicated bearer restoration

A dedicated EPS bearer is logical state that outlives its access.

- Identities are decoded from signalling. No assumption of EBI 5/6; never infer
  default-versus-dedicated from QCI or E-RAB order; a reordered list yields the
  same roles.
- A dedicated bearer keeps EBI, linked default EBI, QoS, EPS session identity
  and a **non-empty TFT** across release and restoration. Uplink selection
  matches the retained TFT, never QCI or order.
- Readiness is ordered: default first whatever the arrival order; a dedicated
  bearer restores only after its linked default is ready.
  `BearerRuntime::restoreAccess` is deliberately TUN-gated and refuses without
  a real TUN; never relax that gate for a control-plane test.
- The radio answer form comes from `MobilityContext::accessBootstrap`
  (**confirmed** role ownership), never `accessGeneration`. An unconfirmed cell
  needs the inventory; a confirmed one does not, whatever its generation.
  `onAttachComplete` does not mark roles retained; a TAU establishing no bearer
  leaves the declaration outstanding.
- Local S1-U TEIDs are a fresh pair per restoration: the old pair stops
  resolving, a delayed old G-PDU reaches no new tunnel, an old End Marker
  releases/modifies nothing, a fresh TEID inherits no old counters.
- Multi-round restorations after one EPS registration must not re-Attach. The
  first at an unconfirmed cell declares the retained inventory; later ones
  there use the compact Service Request.

### Dedicated bearer QoS identity

- NAS EPS quality of service (TS 24.301 §9.9.4.3) carries QCI and, extended,
  bitrates, and **no ARP**. ARP priority, pre-emption capability and
  vulnerability stay in the S1AP E-RAB Level QoS Parameters (TS 36.413
  §9.2.1.15); never add ARP to EPS QoS or drop it from the E-RAB.
- GBR/MBR belong to GBR QoS Information (TS 36.413 §9.2.1.18) and exist only
  for a GBR bearer. Never fabricate GBR values for non-GBR QCI; full GBR is not
  implemented.
- For one EBI, NAS activation and S1AP E-RAB name the **same QCI**. Remapping
  under roaming or inter-RAT needs explicit signalling or configuration
  evidence; never invent one to excuse a same-PLMN mismatch.
- Fixtures state QCI explicitly per bearer; `ActivateDedicated` takes it as an
  argument and a scripted list carries one (EBI, QCI) pair per bearer.
- A capture-backed fixture says exactly what was captured: a captured TFT value
  is not a captured NAS message; the activation and S1AP E-RAB are built in the
  test. Never claim capture or byte equivalence that is absent.
- Detail: `docs/protocols/lte-dedicated-bearer-paging-restoration.md`.

## S1AP handover message handling

Foundation: `src/lte/enb/codec.{hpp,cpp}` and the pure evaluator
`src/lte/enb/handover_admission.{hpp,cpp}`.

- S1-based only: Handover Required, Request, Request Acknowledge, Command,
  Notify, Preparation Failure, Failure. A Path Switch Request is X2-based and
  must not stand in for Notify or the MME-controlled bearer path update; none
  exists here and none may be added.
- Procedure codes and IE identifiers come from TS 36.413. Tests read PDU
  category, code and criticality back from raw envelope bytes; moving
  Notification to *reject* or Preparation to *ignore* is a wire change.
- Opaque containers are preserved byte for byte, never parsed for RRC or
  security content, and authorise no invented fields. Empty and past
  `MaxTransparentContainerSize` are refused whole, never truncated and
  accepted.
- `nextHopChainingCount` and `nextHopParameter` are carried from signalling:
  never generated, defaulted, derived or logged. A Request without
  `UESecurityCapabilities` is refused, not given guessed algorithms; never
  fabricate UE keys.
- `HandoverType` is `intralte` only; inter-RAT is refused at decode and encode,
  and a secondary transparent container is refused intra-LTE.
- A Handover Request carries no TargetID; only Required names a target, and
  only `CheckNamedTarget` checks it. Never compare a Request with an identity
  it does not carry.
- A target identity is coherent only if its Global-ENB-ID PLMN and selected-TAI
  PLMN agree; two networks is invalid.
- Bearer identity comes from the network's EPS session statement; no roles from
  QCI/order. A reordered E-RAB list still yields the same roles and
  default-first readiness.
- Admission and commitment are separate. `EvaluateHandoverAdmission` allocates
  nothing: no tunnel, TEID, session, G-PDU, source retirement or bearer
  release. Only `BuildHandoverRequestAcknowledge` with an explicit
  `CommittedTransport` set may acknowledge, inventing no address or TEID.
- Admission is all-or-nothing: every E-RAB or none, with a standard-cause
  Handover Failure. No partial admission.
- Local S1-U TEIDs stay a fresh pair per access, with the delayed-old-G-PDU,
  old-End-Marker and counter rules above.
- A handover is not an Attach or idle Service Request; never substitute one or
  mutate an unrelated UE.
- Detail: `docs/protocols/lte-s1-connected-handover.md`; cases:
  `test/lte/handover_s1.cpp` (`lte/handover/*`).

## Handover preparation and target resource commitment

`handover_preparation.{hpp,cpp}` with provisional contexts in
`ue_registry.{hpp,cpp}`.

- A plan that cannot commit whole is refused before allocation: validate the
  complete bearer set, then reserve the first identifier.
- `CommitHandoverResources` uses `allocateLocalTeid` and `bindLocalTeid` and
  builds real contexts via `establish`/`addDedicatedBearer`. No fabricated
  identifiers; a partial multi-bearer commit is never success — every E-RAB is
  reserved, prepared and bound, or the whole attempt rolls back with the cause.
- A prepared context comes from `allocateProvisional`, has `radioUeId == 0`
  (`registerPeer` refuses it) and is absent from radio/peer indexes. Never
  invent a radio peer, UE session or TUN attachment to fake arrival.
- A prepared bearer is not UE-ready (`active()` false); its G-PDUs drop as
  `bearerInactiveDrops` — not unknown, retired or malformed — and never reach
  the UE link or counters.
- Rollback leaves no live mapping: a bound TEID goes through `unbindLocalTeid`
  and becomes retired; a reserved-only TEID loses its reservation and is not
  retired. Nothing withdraws a retirement record or rewinds the allocator.
- An incomplete rollback is `CLEANUP_FAILED` with `outstandingTeids` (the whole
  reserved set) kept for retry; the identifiers stay spent and a retry must not
  reissue or lose sight of one.
- Source state stays intact: preparation touches the target registry only. No
  source context, TEID, bearer identity, generation or session state moves, and
  no source TEID retires.
- Source eNB identity is never inferred from SCTP, TAC, matching EBI/TEID or
  the opaque container; a preparation needing an unestablished identity is
  refused, not guessed.
- A repeat under the same identity is one transaction and allocates nothing
  again; a disagreeing repeat is a conflicting duplicate refused; a stale
  association epoch is refused before touching anything.
- `TARGET_PREPARED` is not a handover: nothing sends Notify, updates a path,
  forwards data, releases a source context or drives RRC.
- Detail: `docs/protocols/lte-s1-connected-handover.md`; cases:
  `test/lte/handover_preparation.cpp` (`lte/handover/preparation:*`).

## Verified target arrival and the Handover Notify gate

- Promotion requires `HandoverPreparationOwner::acceptArrival` driven by a
  handover-specific simulated frame that reached
  `EnbMultiplexer::handleRadioFrame`. A decoded Request, admission, committed
  resources, built acknowledge, UDP datagram or caller-supplied identity is
  insufficient; no `arrived=true` flag substitutes for evidence.
- `TARGET_PREPARED`/`RESOURCES_COMMITTED_PREPARED` mean transport for a UE that
  has not arrived; prepared bearers stay inactive and their G-PDUs drop as
  `bearerInactiveDrops`, never to the UE link.
- Promotion moves one entry: same local TEIDs, eNB-UE-S1AP-ID and
  MME-UE-S1AP-ID, with no allocation or re-establishment. Every prepared bearer
  is re-bound to the arrived radio identity; MME-UE-S1AP-ID and radio identity
  are not interchangeable.
- Ownership transfers once: `ownershipTransferred` set, `entry`/`ownedTeids`
  cleared, immutable audit scalars kept.
- `releaseOwned`, `expireDue` and the destructor are no-ops after transfer.
  Cancellation, repeat cancellation, expiry and destruction must never touch a
  reached UE or retire its TEIDs.
- Activation validates the whole prepared set before the first `activateUe`;
  default first whatever the arrival order, dedicated only after its linked
  default. Readiness comes from real `BearerContext` objects;
  `restoreAccess` stays TUN-gated and is not involved.
- `notify()` refuses absent, stale, uncommitted, unreached, incompletely
  promoted, ambiguous, identity/cell-mismatched transactions and unready
  bearers. Already notified is a duplicate; a failed send leaves `notifySent`
  false. `EncodeHandoverNotify` alone yields bytes, not a handover.
- `SourceContext` is caller-supplied and harness-verified, never derived from
  the MME SCTP peer, TAC/PLMN, EBI/TEID or a container. The live S1AP
  dispatcher cannot establish provenance and fails closed.
- `SIMULATED_HANDOVER_COMMAND`/`SIMULATED_HANDOVER_ACCESS` are internal frames;
  the arrival binding is a correlation value, not a credential, has no S1AP
  representation and derives no key. Never containerise, send to an MME or call
  it 3GPP RRC.
- Source release and the MME-controlled path update remain deferred: no
  Context Release, no source retirement, no real downlink redirect, no
  completion claim.
- Detail: `docs/protocols/lte-s1-connected-handover.md`; cases:
  `test/lte/handover_target_arrival.cpp` (`lte/handover/arrival:*`).

## Connected-mode handover orchestration and UE-side execution

Contract: `handover_orchestration.{hpp,cpp}`; UE execution: production radio
receive in `src/lte/ue/app.cpp` through `MobilityContext` in
`src/lte/ue/lifecycle.{hpp,cpp}`.

- The isolated MME relay only transports encoded S1AP between simulator-owned
  eNBs. It holds no subscriber state, is not an MME and performs no core
  procedure. It proves a target sent Notify and both eNBs agree, never a Modify
  Bearer Request, redirected real downlink or bearer path update. No Path
  Switch Request shortcut.
- The state machine ends at `AWAITING_CORE_PATH_UPDATE`; the MME path update and
  source release are not implemented, and reaching that state is not a
  completed handover.
- `SourceContext` is explicit, caller-supplied and verified against the live
  source registry; never derived from SCTP, TAC/PLMN, EBI/TEID or a container.
- `HandoverTargetBinding` states identity, CGI, TAI, radio endpoint, S1-U
  address, algorithm sets, association epoch and the one permitted source. A
  binding naming two networks, omitting this source or using a stale epoch is
  refused.
- The arrival token is a correlation value the preparation issues and the UE
  repeats, not a credential or cell authorisation. The target accepts the whole
  frame: both cells, both S1AP identities and the PDN address agreeing with the
  committed preparation in its production radio path. Replays, disagreements
  and another cell move nothing.
- The PDN address is never adopted: the UE compares the command address with
  its NAS-assigned address, and the relay compares the arrival with the bound
  address, both before movement.
- A handover command is consumed in the UE's production radio path and fully
  checked before transport moves. It names a cell, never an address; the
  endpoint comes from UE configuration. An unknown or serving cell is refused,
  leaving the UE on its current cell.
- The S1AP binding is checked against what the UE holds, never adopted. It
  reaches the UE through `S1_CONTEXT_ESTABLISHED`, an internal downlink
  simulator frame sent when a bearer becomes UE-ready, carrying non-zero
  eNB-UE-S1AP-ID and MME-UE-S1AP-ID. It is not 3GPP and never leaves the
  simulator radio layer; no command establishes one.
- The endpoint moves only after the last check. The UE sends the arrival from
  its own socket, naming both cells from its own configuration, so the source
  identity is the source's own statement.
- A handover is not an Attach or Service Request; one EPS registration stays
  one registration, so a second Attach/SR means no handover occurred.
- `SIMULATED_HANDOVER_COMMAND`/`ACCESS` are not 3GPP RRC, have no S1AP form and
  derive no key.
- Source release and core path update remain deferred: no source TEID retires,
  no Context Release, no real downlink redirect. The source still owns,
  resolves and forwards; never simulate deferral by retiring early.
- A delayed source G-PDU reaches no handover tunnel; the target never bound it,
  so it is refused before touching the UE and no counter moves. An End Marker
  is recorded only and releases/starts nothing.
- A handover leaves every other UE's context, generation, bearers, transport
  and data path untouched.
- Detail: `docs/protocols/lte-s1-connected-handover.md`; cases:
  `test/lte/handover_orchestration.cpp` (`lte/handover/orchestration:*`). The
  end-to-end `test/lte/handover_acceptance.cpp` is a skipped privileged case
  with sentinels `RANWEAVE-PHASE18D-PRIVILEGED-EXECUTED` and
  `RANWEAVE-PHASE18D-PRIVILEGED-COMPLETE`.

## Isolated core path migration and source handover release

`handover_core_path.{hpp,cpp}` (SGW map, MME update/confirmation) and
`handover_source_release.{hpp,cpp}` continue past `AWAITING_CORE_PATH_UPDATE`.

- The isolated MME owns the decision. `BeginIsolatedCorePathUpdate` validates
  isolated mode, the isolated core-path boundary, a bound arrival token, a
  complete coordination record, a target holding the reached UE with an active
  bearer set exactly matching admitted E-RABs, and an SGW holding the source
  path; then records the request. Nothing else dispatches; Notify alone never
  does.
- `IsolatedSgw` owns the map: one entry per bearer, keyed by verified EPS
  session identity (MME-UE-S1AP-ID plus NAS PDN address) and EBI, carrying SGW
  TEID, downlink endpoint tuple, original source endpoint, generation and
  transaction. Nothing outside writes it; `sendDownlink` names a bearer, never
  a destination.
- Dispatched is not committed: `CORE_UPDATE_REQUESTED` →
  `CORE_UPDATE_COMMITTING` → only a read-back of the SGW's actual map yields
  `CORE_PATH_UPDATED`. Never take the answer from the requester or infer a
  commit from sending.
- A request is written against the generation the MME read; the SGW refuses a
  mismatched expected generation.
- Validate the whole replacement set, then publish as one assignment of
  complete session state. No mixed default/dedicated path is observable; a
  second-bearer failure leaves the first unchanged; a partial replacement is
  never a commit.
- Target endpoints come from the target's reached registry: its bound S1-U
  address, listening port and allocator-bound TEID held by its bearer. Never a
  constant, caller value, UE report or frame field; SGW TEID, role and linked
  default must match the transaction inventory.
- eNB-local TEIDs are not globally unique: a destination is the endpoint tuple,
  never the TEID alone. Two cells may hold the same number; source retirement
  never retires a target's identifier because numbers match.
- An indeterminate update stays `CORE_UPDATE_INDETERMINATE`: nothing released,
  no second update. `ReconcileIsolatedPathUpdate` reads the actual map and
  moves only when the exact transaction and complete endpoint set are proven;
  it never re-applies.
- A settled path cannot cancel or expire: `cancel` refuses dispatched,
  installed or indeterminate; `expireDue` leaves all core-phase records.
- The isolated MME owns release authority: a real encoded UE Context Release
  Command, the source's record of having commanded this handover, and a
  decision buildable only after the SGW map is confirmed. The Cause
  (`radioNetwork`/`successful-handover`) is corroborating, never
  authorisation; a second matching UE authorises nothing.
- `UeRegistry::releaseS1` is ECM-IDLE: retains EPS bearers, entry and retained
  session. `UeRegistry::removeHandoverSource` is handover-only: retires every
  bound TEID, drops S1AP identity indexes, releases bearers and erases entry,
  radio identity and peer.
- A handover release sends no `S1_CONTEXT_RELEASED`; the idle path still does.
- Release timing is a bounded guard event: a caller deadline, early release
  `RELEASE_GUARD_NOT_SATISFIED`, and delivery of an encoded message through the
  source's S1AP path awaiting a real Complete. No direct context deletion.
- Sent is not released: `SOURCE_RELEASE_COMMAND_SENT` ≠
  `SOURCE_RELEASE_CONFIRMED`; only a matching decoded Complete or a registry
  reconciliation proving context gone and every named TEID retired yields
  `ISOLATED_HANDOVER_COMPLETE`. Reconciliation is `RECONCILED_REGISTRY`, never
  a received Complete.
- A duplicate release reaches no context; the first spends the entry, source
  record and MME decision.
- Source cleanup preserves the target's registry, IDs, TEIDs, readiness, peer,
  PDN address and counters exactly.
- An End Marker is not a release or core update: the SGW sends one after a
  confirmed update, the eNB records it, and map generation, readiness, TEID
  retention and transaction state stay put.
- This is not S11 GTPv2-C or Modify Bearer: the MME/SGW contract is
  `IsolatedPathUpdateRequest`/`Commit`, with no wire format, no GTP-C and no
  real EPC claim.
- Detail: `docs/protocols/lte-s1-connected-handover.md`; cases:
  `test/lte/handover_core_path.cpp`, `test/lte/handover_core_phase.cpp`.

## Live S1AP handover ingress

`handover_live_ingress.{hpp,cpp}` recognises, checks and refuses real-MME
handover messages.

- Classification needs PDU category *and* procedure code in the correct
  direction: Request initiating 1; Command successful outcome 0; Preparation
  Failure unsuccessful 0; Cancel initiating 4.
- Refused, never executed: no target TEID, provisional context, promotion,
  Notify, SGW map touch or source release. `LiveHandoverOutcome::mutatedState`
  stays false.
- A refusal is only an encodable Handover Failure naming the MME-UE-S1AP-ID and
  `radioNetwork/ho-failure-in-target-EPC-eNB-or-target-system`. If decode failed
  before an identity, record and send nothing.
- Capability is computed per call and set by nothing (no option, config, S1AP
  message or test); it becomes true only when code and tests exist.
- `SOURCE_PROVENANCE_READY` false: no compliant source identity; inference from
  MME peer, TAC, PLMN, EBI, TEID, timestamp or container is forbidden.
- `RRC_CONTAINER_READY` false: no TS 36.331 codec; `SIM-HOv1` never reaches a
  real MME/eNB/UE and opaque bytes never become simulator commands.
- `HANDOVER_SECURITY_READY` false: no KeNB, NH handling or AS key; NH is
  carried, never applied; zero NH or empty algorithms is refused, never
  fabricated.
- `MME_PATH_UPDATE_OBSERVABLE` false: an eNB cannot see the SGW map; Notify is
  not proof, and the isolated map is not the core's.
- The isolated path is unchanged and still stops at `AWAITING_CORE_PATH_UPDATE`
  / `ISOLATED_HANDOVER_COMPLETE`; live ingress neither calls nor bypasses it.
- No live handover is authorized; it needs a fresh, separately scoped
  authorization naming every resource and the rollback.
- Record: `docs/protocols/lte-open5gs-s1-handover-interoperability.md`.

## LTE RRC handover codec

`src/lte/common/rrc/` uses UPER; `src/asn/lte-rrc/` is asn1c output and never
hand-edited.

- LTE RRC is UPER, S1AP is APER; never cross-encode or reinterpret an S1AP
  octet string as an S1AP PDU.
- Pinned release TS 36.331 V15.6.0 as `tools/lte-rrc-15.6.0.asn1`, SHA-256 in
  `docs/protocols/lte-rrc-handover-codec.md`. Regenerate; never patch ASN.1 or
  generated sources to make a build or test pass.
- Release 16 does not compile with the available asn1c (extension additions in
  a CHOICE); recorded, not worked around.
- Source container: `HandoverPreparationInformation`. Target container: RRC
  `HandoverCommand` with `handoverCommandMessage` =
  `RRCConnectionReconfiguration`. Both layers encoded and checked; no simulator
  bytes.
- The 36.413 container SEQUENCE is not encoded yet, so output is the
  `rRC-Container` payload one layer inside a real container; never call it a
  complete transparent container.
- `SIM-HOv1` is simulator-only and refused by the RRC decoder.
- A valid UPER message is not an executable handover: `RRC_CODEC_VALID`,
  `RRC_CONFIGURATION_VALID`, `RRC_RUNTIME_INPUT_AVAILABLE`, `RRC_SECURITY_READY`
  and `RRC_UE_EXECUTION_READY` are separate; only the first is true. The codec
  derives, logs and invents no security material.
- Unmodeled fields (`sourceMeasConfig`, `sourceRadioResourceConfig`, optional
  MIB/SIB1/SIB2 and `radioResourceConfigCommon` members, `carrierFreq`,
  `rach-ConfigDedicated`, measurement/security IEs) are omitted or empty legal
  structures; the record says which.

## S1AP transparent containers

TS 36.413 wraps each RRC message in a SEQUENCE carried by the S1AP IE:

```
TS 36.331 RRC message          UPER   src/lte/common/rrc/rrc_handover.cpp
TS 36.413 container SEQUENCE   APER   src/lte/enb/transparent_container.cpp
TS 36.413 S1AP message         APER   src/lte/enb/codec.cpp
```

- Three separate layers: never another writer's encoding, never raw RRC where
  an S1AP IE expects a container.
- Container fields are typed with provenance: a target E-UTRAN-CGI states
  fixture/simulator/running origin; UE history states recorded/fixture/stale/
  unknown-predecessor. A decoded CGI is not proof the cell exists.
- A source container needs runtime-recorded history. Offline fixtures may use
  labelled fixture history; live use refuses missing/stale history. A timestamp
  difference is not history.
- The target-to-source payload is the RRC HandoverCommand whose
  handoverCommandMessage is an OCTET STRING (CONTAINING DL-DCCH-Message)
  carrying the reconfiguration (TS 36.331 V15.6.0).
  `EncodeHandoverCommandPayload` is the only live form; the historical
  `EncodeHandoverCommand` pair is for pinned vectors and refused by the
  conformant decoder.
- Unsupported optionals fail encoding (e-RABInformationList, iE-Extensions);
  omission only where the specification makes a field optional.
- A syntactically valid AS-Config can still be incomplete:
  `AssessAsConfigCompleteness` names the difference; no default without a
  normative basis; fixture values stay labelled.

## Handover runtime provenance

`handover_runtime_provenance.{hpp,cpp}` owns typed-input provenance.

- Decoding is not verification: a wire value is `WIRE_UNVERIFIED` until a
  runtime authority raises it. Matching PLMN, TAC, cell ID or a well-formed
  structure raises nothing.
- A cell identity is real only from this eNB's `EnbConfig` or a current
  `TargetInventory` entry; PCI alone is not a globally unique CGI.
- Serving-cell history belongs to one EPS session, recorded from real
  transitions on a monotonic clock. Release is not a visit, same-cell
  re-establishment is not a duplicate, a fresh Attach starts new history.
  `Time-UE-StayedInCell` saturates at 4095.
- `SourceHandoverSnapshot` comes only from live components; a missing input is
  named and nothing is produced. Never put a fixture in live use.
- The live HandoverCommand form is as stated under S1AP transparent
  containers.

## LTE AS security context

`src/lte/common/security/` owns TS 33.401 Annex A;
`docs/protocols/lte-as-security-context.md` is the record.

- **Keys are owned, never shared.** `AsSecurityContext` is move-only, bound to
  one UE id and NAS generation: wrong UE `CROSS_UE_CONTEXT`, older generation
  `STALE_NAS_GENERATION`. No global context or copy in a snapshot, session,
  history, target inventory or manifest.
- **UL NAS COUNT is explicit.** `KeNB = KDF(KASME, 0x11, count)` uses the
  Security Mode Complete COUNT read at the call site *before* `SendProtected`
  advances it. Never reuse an easier field, reconstruct or reset it.
- **NCC labels a chain position, not an NH KDF input.** Keep an absolute index
  beside the three bits; a wrap is a later position with a different key. A
  request behind the current position is `STALE_NH`, never walked backwards.
- **Handover keys are staged.** `PrepareHandover` leaves the active key alone;
  `CommitHandover` installs the candidate; `DiscardHandover` changes nothing. A
  failed handover never replaces the active KeNB.
- **No algorithm is guessed.** Runtime contexts start `negotiated == false`;
  `DeriveAccessKeys()` refuses instead of copying the NAS selection. K_UPint is
  derived only for a profile with UP integrity, which this UE lacks.
- **No fabricated radio parameters.** `DeriveTargetKenbStar` needs a verified
  `TargetRadioConfig`; without PCI/EARFCN-DL it refuses with
  `MISSING_TARGET_RADIO_CONFIG`. Never invent or infer one from a CGI.
- **Every refusal is typed.** `AsSecurityError` names it, the operation throws,
  and a rejected derivation leaves no partial state. No silent default or
  all-zero key path.
- **Secrets stay in memory.** No key material in logs, metrics, JSON or capture
  notes; destruction uses a volatile store loop; `Describe()` carries no key
  bytes.
- **Derivation is not activation.** `AS_KEY_DERIVATION_READY` may be true while
  `HANDOVER_SECURITY_READY`, `UE_RADIO_EXECUTION_READY` and
  `LIVE_HANDOVER_EXECUTION_READY` stay false.

### Initial AS security mode procedure

`as_algorithm_selection`, `as_security_codec`, `pdcp_security` and
`as_security_procedure` implement TS 33.401 7.2.4 / TS 36.331 5.3.4;
`docs/protocols/lte-as-security-activation.md` is the record.

- **Priority is the operator's order.** `SelectAsAlgorithms` takes the first
  allowlist entry the UE advertises that this build implements. Never sort by
  identity, derive from the UE bitmap or let the bitmap select alone.
- **Fail closed, never downgrade.** Empty allowlist/bitmap, no intersection,
  unsupported identity, stale configuration generation and
  EIA0-without-null-NAS are refusals; never fall back quietly to null.
- **Null security is named.** EEA0/EIA0 protect nothing; never call them
  confidentiality or integrity.
- **Two bearer profiles.** SRB: one-octet header, 5-bit SN, no D/C bit, 32-bit
  MAC-I always, **ciphered with the data** (TS 36.323 6.2.2). DRB 12-bit:
  two-octet header, D/C = 1, no MAC-I (TS 36.323 6.2.3). An ordinary UE DRB
  never gets a MAC-I; an SRB MAC-I is never clear when ciphering is active.
- **MAC-I covers COUNT||BEARER||DIRECTION||0^26||header||data**, computed
  before ciphering; the receiver parses the clear header, deciphers data and
  MAC-I, then verifies.
- **BEARER is RB identity minus one** (SRB1=0, SRB2=1, DRB3=2). Use
  `RadioBearerIdentity`/`BearerField()`; never pass an RB identity.
- **UP integrity is not claimed.** No `UE-EUTRA-Capability` UP-integrity
  indication, so `PDCP_UP_INTEGRITY_READY` is false; no DRB accepts an
  integrity algorithm. "Not a relay node" is not a reason.
- **Activation is a protocol event.** SecurityModeCommand is integrity
  protected and unciphered; Complete is integrity protected and unciphered;
  ciphering starts only after Complete verifies. Selected is not activated;
  sent is not completed.
- **Failure changes nothing.** A rejected command/completion leaves context,
  keys and ciphering as they were; a failed transaction cannot be revived.
- **Secrets stay owned.** PDCP wipes keys on destruction; no key material
  reaches a log, metric or diagnostic.
- **No carrier:** no RRC connection or SRB1, so `AS_SMC_RUNTIME_READY` and
  `AS_INITIAL_SECURITY_ACTIVATION_READY` stay false. Do not wire a flag without
  a bearer.

## LTE simulated Uu transport and SRB0

`src/lte/common/rrc-runtime/` owns it. Records: `lte-simulated-uu-transport.md`,
`lte-srb0-rlc-tm.md`, `lte-rrc-initial-access.md`,
`lte-rrc-connection-runtime.md` (under `docs/`).

- **RRC travels through RLC**, never RRC→UDP→RRC. The envelope carries
  association, direction, logical channel and opaque bytes; it never names an
  RRC type.
- **Not reliable by accident:** no hidden ACK, retransmission, SN, reordering
  or deduplication. Loss stays observable.
- **RLC TM adds nothing:** no header, SN, STATUS or segmentation; an SDU above
  1024 bytes is refused, never truncated/segmented.
- **SRB0 has no PDCP:** no SN, MAC-I, ciphering or integrity; nothing in that
  path instantiates security.
- **No RRC_CONNECTED without SetupComplete:** the UE stops at
  `RRC_SRB1_CONFIGURING`; only a validated RRCConnectionSetupComplete on SRB1
  completes.
- **The association is not a C-RNTI:** no PRACH, contention resolution or MAC
  scheduling; it is a unique, validated simulator routing id per UE.
- **Never duplicate NAS:** the legacy NAS_UPLINK path must not run alongside
  NAS moved into SetupComplete.

## Platform TUN boundary

`src/platform/tun/` builds `tun-platform` and owns Linux TUN device creation,
interface and namespace naming, the injectable system environment, and
namespace ownership and cleanup.

- `tun-platform` is RAT-neutral: it includes no NR or LTE header, holds no RAT
  state and builds `AllocateTun`, `ConfigureTun`, `CleanupTun`, naming and
  `TunEnvironment`.
- Both `ue` (NR) and `lte-ue-lib` link `tun-platform`. `lte-ue-lib` must not
  link the NR `ue` library; that dependency existed only for TUN utilities and
  is not reintroduced for any TUN call.
- The NR adapter stays in `src/nr/ue/tun/`: `TunTask`, NTS delivery,
  PDU-session association, logs and namespace semantics are unchanged. It
  calls the platform and registers `CleanupAllOwnedNamespaces` through
  `app::RunAtExit` on the first namespaced allocation. The platform library
  itself has no application-lifecycle dependency.
- The LTE adapter in `src/lte/ue/tun.{hpp,cpp}` calls the platform directly
  without a namespace and keeps its non-blocking descriptor, route, read/write
  and cleanup behaviour. Do not add namespace management to LTE UE.
- Namespace ownership stays fail-closed: an existing namespace is never
  claimed as created; only a namespace recorded as created here and still
  identical by device and inode may be deleted; absent, unknown, replaced or
  unowned namespaces are left intact; cleanup consumes the record so a repeat
  is a no-op; a failed delete is never reported as success.
- Only `src/platform/tun/env.cpp` opens `/dev/net/tun` or issues `TUNSETIFF`.
  Never add a second TUN implementation to a RAT.
- Platform tests live in `test/platform/tun/` and drive a fake environment;
  ordinary tests never need root, a real device or a real network namespace.
  The NR adapter has a small regression there as well.

## LTE shared identity boundary

`src/lte/common/identity/plmn.hpp|cpp` builds `lte-identity` and owns
`lte::identity::Plmn`, `EncodePlmn`, `DecodePlmn` and the narrow
`IdentityError`.

- The PLMN type and TBCD codec are implemented once. Do not copy the codec into
  the UE or the eNB, and do not make `lte-identity` depend on S1AP, UE or eNB
  code.
- LTE UE sources include `<lte/common/identity/plmn.hpp>` directly and must
  contain no `<lte/enb/...>` include or `enb::` symbol.
- The eNB keeps `enb::Plmn` as an alias of the canonical type and the inline
  `lte::enb::s1ap::EncodePlmn`/`DecodePlmn` adapters translate
  `lte::identity::IdentityError` to `CodecError`, so S1AP callers keep their
  exception type and messages. Inside eNB code, call the qualified
  `lte::enb::s1ap::EncodePlmn`/`DecodePlmn`: an unqualified call is ambiguous
  because the canonical type's namespace also declares them.
- `lte-ue-lib` must not link `lte-enb-lib` or `ue`; `lte-enb-lib` must not link
  `lte-ue-lib`. Both LTE libraries link `lte-identity` directly and declare
  the common libraries they actually use.
- Preserve the wire rules exactly: three-octet TBCD, two- and three-digit MNC,
  `0xF` filler for two digits, leading zeroes, invalid-digit refusal and the
  existing messages. Reference vectors live in `test/lte/enb.cpp` and
  `test/lte/identity.cpp`.
- A configure-time CMake gate walks the target graph and refuses a UE/eNB
  implementation edge, an identity-to-node edge or a TUN-platform-to-RAT edge.
  It runs in every configure, including CI.

## Common infrastructure and RAT library boundaries

Monolithic `common-lib` is retired; `src/lib/CMakeLists.txt` owns explicit,
non-overlapping source lists for RAT-neutral targets (`common-crypto`,
`common-udp`, `common-sctp`, `common-asn-utils`, `common-app`) and NR-exclusive
targets (`nr-app`, `nr-ngap`, `nr-rrc`, `nr-nas`, `nr-rls`, `nr-rlc`).

- `RANWEAVE_BUILD_LTE` and `RANWEAVE_BUILD_NR` both default to `ON`.
  LTE-only (`RANWEAVE_BUILD_NR=OFF`) builds `lte-enb` and `lte-ue` without
  `asn-ngap`, `asn-rrc`, `ue`, `gnb` or any `nr-*` target; NR-only
  (`RANWEAVE_BUILD_LTE=OFF`) builds `nr-gnb`, `nr-ue` and `nr-cli` without
  `asn-lte-rrc` or any `lte-*` target. Combined `nr-tests` requires both `ON`.
- Never reintroduce `common-lib` or a `GLOB_RECURSE` across mixed-RAT code in
  `src/lib/`, and never place RAT-specific headers or protocol state into a
  `common-*` target.
- `cmake/ArchitectureGate.cmake` enforces these boundaries on every CMake
  configure, including generator expressions (`$<LINK_ONLY:...>`), aliases,
  `INTERFACE_LIBRARY` and imported targets. Gate regression tests live in
  `tools/tests/test_architecture_gate.py`.
- Any newly added first-party library target must be added to
  `RANWEAVE_COVERAGE` in `CMakeLists.txt`. See
  `docs/architecture/library-dependency-boundaries.md`.

## LTE RLC AM entity and bearer

`lte_am.{hpp,cpp}` is the entity, `rlc_am.{hpp,cpp}` the codec;
`docs/protocols/lte-rlc-am-entity.md` is the record.

- **No NR reuse:** `src/lib/rlc/entity_am` is NR-typed; adapting it would
  fabricate NR headers. Keep both formats and entities separate.
- **One SN arithmetic path:** modulus 1024, one `Distance()`; never `<` or
  open-coded modulo.
- **The window is a boundary:** 512 outstanding PDUs; beyond it is refused, not
  sent out of window.
- **Per-SN state:** duplicates rejected, out-of-order buffered, segmented SDUs
  reassembled by FI before delivery; never piecemeal.
- **Timers are tick-driven:** no clock in the entity; reaching `maxRetx` fails
  it rather than retrying forever.
- **SRB1 is a bearer, not a connection:** `lte_am_bearer` carries SRB1 on
  DCCH, but the entity knows nothing of PDCP/NAS/RRC state.

`lte_am_bearer.{hpp,cpp}` binds one entity to one Uu endpoint. Records:
`lte-rlc-am-engine.md`, `lte-rlc-am-state-machine.md`,
`lte-rlc-am-retransmission.md`, `lte-rlc-am-pdu-format.md`.

- **One bearer, one socket, one association:** no cross-endpoint entity calls
  or shared buffers.
- **The D/C bit routes receive:** AMD/STATUS from the first LTE header octet;
  no added type field or RRC shortcut.
- **Reassembly merges:** keep only unseen byte ranges, so duplicates and
  overlaps cannot double a delivered SDU.
- **A reordering expiry must not acknowledge past a hole:** make STATUS due,
  leave VR(R) at the missing SN; VR(R)→VR(H) silently drops the SDU because the
  report covers `[VR(R), VR(H))`.
- **Impairment is test-owned:** `test/lte/lte_am_uu.cpp` drops, duplicates,
  delays, reorders or re-segments only; never repairs loss, fabricates an ACK
  or enters production. Partial PDUs are re-encoded AMD segments at the link.
- **Evidence comes from frames:** direction, endpoint, PDU type, SN, SO,
  length, poll bit and STATUS from decoded frames plus counters; never infer
  from no crash.

## LTE SRB1 runtime and the RRC connection

`rrc_srb1_runtime.{hpp,cpp}`; halves `srb1_pdcp.{hpp,cpp}` and
`srb1_rlc_config.{hpp,cpp}`; record `docs/protocols/lte-srb1-pdcp-runtime.md`.

- **Pre-security means pre-security:** SetupComplete precedes SMC, so its SRB1
  PDCP PDU has a one-octet header (three reserved bits, 5-bit SN), **no MAC-I
  and no ciphering**. Never call `PdcpSecurityEntity` here.
- **An enumerator is not a tick count:** resolve every TS 36.331 RLC field via
  `MapSrb1Configuration`; spare value, non-1 SRB, zero tick or unknown field is
  a typed refusal. The eNB maps the exact sent message.
- **maxRetxThreshold counts retransmissions:** `AmConfig.maxRetx` counts
  transmissions, so the mapper adds one.
- **One direction per bearer by role:** UE bearer transmits uplink; eNB bearer
  the reverse. Never infer from a frame or let a test relay fix a wrong
  direction.
- **A held frame belongs to its destination:** reorder impairment never feeds a
  delayed outgoing frame locally; release on next send, `FlushPending()` or
  close.
- **RRC_CONNECTED needs acknowledgement:** UE moves to
  `RRC_CONNECTION_COMPLETE_PENDING` on submit and to `RRC_CONNECTED` only on
  RLC ACK; the eNB only after decode and validation.
- **One SetupComplete per context:** duplicate message/PDCP SN, wrong
  transaction or wrong PLMN must not redeliver NAS; callback fires once.
- **No NAS interpretation:** `dedicatedInfoNAS` stops at the callback.

## LTE NAS over SRB1 and S1AP

`enb_rrc_bridge.{hpp,cpp}` joins SRB1 to the S1AP codec;
`docs/protocols/lte-nas-s1ap-runtime.md` is the record.

- **NAS stays opaque.** Encode/decode S1AP containers only; never read, decrypt
  or rewrite a NAS PDU, and never move NAS security into the eNB.
- **No fabricated identities.** The eNB allocates the eNB-UE-S1AP-ID and learns
  the MME-UE-S1AP-ID from the first downlink NAS; never invent or answer a
  mismatched pair.
- **KASME belongs to UE and MME.** The eNB context starts at `securityKey`'s
  KeNB; `EnbAsSecurityContext` has no KASME input and the AS procedure keeps
  `AsKeySource`.
- **Read capability MSB first.** TS 36.413 UESecurityCapabilities has EEA0/EIA0
  in the first bit; use `MapUeSecurityCapabilities`, not a raw cast reading
  EEA0 as EEA15.
- **One PDCP entity per direction carries the procedure:** command downlink
  COUNT 0, completion uplink COUNT 0, then the same entities; never recreate
  after activation.
- **A failed/unverified completion activates nothing;** no ICS outcome before
  the radio procedure is ACTIVE.
- **The legacy link remains for idle and mobility;** never send one NAS PDU
  over both paths or create a second delivery path.

## LTE Uu endpoint configuration

`docs/architecture/lte-uu-endpoint-configuration.md` is the record. Both UE and
eNB accept an optional `uu` block; absence leaves the legacy `enbLink`/`ueLink`
path only.

- Opt-in, never inferred: no socket because another field looks like an
  address; no silent fallback.
- One endpoint per address/port: refuse a `uu` block reusing `ueLink`, `s1u` or
  the UE's `enbLink` local endpoint.
- No configuration without a consumer; do not call the production path
  integrated until both sides bind it.

## LTE eNB SRB1 multiplexer integration

`EnbMultiplexer` owns the Uu socket and `EnbRrcBridge` with `uu.port`;
`docs/protocols/lte-nas-s1ap-runtime.md` is the record.

- Transport is a per-UE property (`EnbUeEntry::transport`), never inferred from
  an address/pointer; never send legacy frames to a Uu UE or fall back.
- One identity authority: `UeRegistry::allocateEnbUeS1apId` plus the identified
  sink, preserving the SCTP stream/sender; no second allocator or SCTP path.
- Register before asking: the setup callback creates `CONTEXT_PENDING` before
  the Initial UE Message leaves.
- Answer after security: for a Uu UE, ICS commits only from
  `commitPendingIcs()` once AS security is ACTIVE; never in the request handler
  or by early E-RAB marking.
- `unbindAssociation()` cancels pending transactions and releases only their
  reservations; no old callback commits.
- A deterministic MME fixture is not Open5GS, and a green eNB integration is
  not production UE/EPS Attach acceptance.

## LTE eNB attachment boundary

- Initial Context Setup carries a message-level NAS-PDU (IE 26) **and** an
  optional per-E-RAB one; they are distinct. The message-level PDU goes over
  SRB1 only after AS security is active.
- A duplicate Initial Context Setup Request while pending is refused and its
  reservations released; never a second transaction or response.
- Capabilities are earned, not switched; there is no separate "production UE"
  switch.

## LTE production UE SRB1 attach

`docs/user-plane/lte-production-ue-srb1-attach.md` is the record.

- One NAS downlink entry: legacy `NAS_DOWNLINK` and `UuNasTransport` both feed
  `handleNasDownlink` via `deliverNas`; no second state machine or double
  processing.
- `Run` owns the `UuNasTransport` by RAII when `uu` is configured; never a
  global, temporary or test-only object.
- The Attach Request is built once and offered to `SendNas` only when the
  connection can carry it; never send it over the legacy link in Uu mode and
  never sleep to fake ordering.
- Every Attach NAS message uses `sendNas`; a refusal fails the run, no fallback.
- `PrepareAsSecurity` uses the same KASME and uplink COUNT as Security Mode
  Complete; the eNB's KeNB derives from that COUNT.
- The callback only queues (`Pump`/Tick on the UE thread); release clears it
  before runtime/socket destruction.
- Uu scope: `ATTACH_ONLY`, `ATTACH_DETACH`, `SERVICE_REQUEST`, `PAGING`.
  Recovery, TAU and user plane stay legacy; other lifecycle scenarios are
  refused at startup.
- `RANWEAVE_RUN_TWO_PROCESS_ATTACH=1` runs `tools/lte-uu-attach-peer.cpp` and
  the real `lte-ue`; otherwise NOT_EXERCISED. A deterministic MME is not
  Open5GS.

## LTE production UE detach and EPS lifecycle

`docs/user-plane/lte-production-ue-srb1-detach.md` is the record.

- Detach Request uses the same `sendNas`; in Uu mode a protected
  ULInformationTransfer on SRB1, and a refusal fails the run (no `enbLink`
  retry).
- `attach-detach` is an alias of `detach`, not a second mode: attach, register,
  then detach the same session after `triggerAfterMs`; never skip Attach or
  start a new session.
- No security reset: reuse the Attach context; UL/DL COUNT 2 after SMC (0) and
  Attach Complete/Accept (1). Never re-key, re-initialise or hardcode COUNT.
- `EMM_DEREGISTERED` only after the protected Detach Accept verifies; bad MAC,
  replayed COUNT or a silent peer leaves the UE registered and fails the run.
- Release only NAS context, bearer set, TUN and pending wire on completion;
  transport dies by RAII at exit. Do not destroy RRC/PDCP another layer owns or
  send legacy `EPS_SESSION_DELETED` for a Uu session.
- The deterministic MME assigns a GUTI in Attach Accept and verifies Detach
  with the production decoder and active EIA2 key; never accept by type or
  length.
- Duplicate downlink, peer exit, corrupted MAC and unreachable peer each have a
  case; an unexercised failure path stays PARTIAL.
- `RANWEAVE_RUN_TWO_PROCESS_ATTACH=1` gates the two-process lifecycle jobs;
  otherwise NOT_EXERCISED.

## LTE production UE ECM-IDLE access restoration

`docs/user-plane/lte-production-ue-ecm-idle.md` is the record.

- EMM-REGISTERED, ECM-IDLE and RRC_IDLE coexist. ECM-IDLE releases only
  access; never a Detach and never clears NAS security, GUTI or EPS bearer
  identities.
- The network owns release: an MME S1AP UE Context Release Command plus a real
  RRCConnectionRelease. Never set an ECM-IDLE flag directly.
- Defer RRC teardown to `Tick()`; the delivering bearer is on the stack, so
  destroying it in `OnRrc` is use-after-free.
- Service Request is the first NAS of the new connection, in
  RRCConnectionSetupComplete (not ULInformationTransfer), via
  `nas::EncodeServiceRequest` and `nas::VerifyServiceRequest`. Never bypass the
  short MAC, reuse the previous COUNT or accept a COUNT that did not advance.
- Paging is `LogicalChannel::PCCH` with a real RRC Paging; the eNB delivers to
  bounded idle endpoints, the UE matches its own S-TMSI. Never deliver it as
  NAS or a boolean event.
- The S-TMSI adopted after Attach Accept is the same in the next RRC request,
  Initial UE Message and page; never hardcode it in a test.
- `PrepareAsSecurity` and the MME's `DeriveKenb` use the recovered uplink
  COUNT; a mismatch fails rather than falling back.
- A wrong/absent page, bad short MAC or departed peer leaves the UE registered
  and exits non-zero; never claim ECM-CONNECTED.
- `lte/uu/idle` runs under `RANWEAVE_RUN_TWO_PROCESS_ATTACH=1` as blocking CI.

## LTE production UE DRB user plane

`docs/user-plane/lte-production-ue-drb.md` is the record.
`DrbRuntime`/`DrbBearer` compose PDCP DRB12 and LTE RLC AM on DTCH;
`rrc_drb_config.{hpp,cpp}` is the RRC configuration.

- A DRB is not SRB1: user-plane IP travels PDCP → RLC AM → DTCH, never DCCH or
  NAS. `LTE_DEFAULT_BEARER_OVER_SRB1_READY` is misnamed and false; the default
  bearer user plane is a DRB capability.
- A DRB is added by standard `RRCConnectionReconfiguration` with
  `drb-ToAddModList` (`eps-BearerIdentity`, `drb-Identity`, PDCP, RLC AM,
  logical channel) and acknowledged by `RRCConnectionReconfigurationComplete`.
  A field the decoder cannot represent is refused.
- EPS bearer identity = E-RAB identity = DRB identity here; no roles from QCI
  or order, default DRB first.
- PDCP direction is traffic direction (UE uplink, eNB downlink); COUNT, BEARER
  (identity − 1) and DIRECTION agree both ends. EEA0 is null; an ordinary UE
  DRB has no UP integrity and no MAC-I.
- `kind=1` is an RLC PDU; `kind=2` is READY, an internal control restating the
  generation and NAS PDN address. The eNB decrypts no NAS, invents no address
  and refuses a contradicting restatement.
- S1-U is reused: uplink via `S1uEndpoint::forwardUplink`, downlink G-PDUs via
  the Uu handler. A Uu downlink no DRB can carry is an inactive-bearer drop,
  never a legacy fallback.
- ECM-IDLE destroys access, not the bearer: S1 release retires the access TEID
  and destroys DRB/PDCP/RLC; bearer and TUN address stay. Restoration uses a
  fresh TEID pair and keys on the same EBI; the old TEID stays retired.
- Component flags rest on `test/lte/drb_user_plane.cpp`; production promotion
  is the end-to-end acceptance below. Cases: `--test-case="lte/drb/*"`.

## LTE production UE TUN user plane

`docs/user-plane/lte-production-ue-tun-user-plane.md` is the record; acceptance
is `test/lte/production_uu_user_plane.cpp`: three real processes (production
`lte-ue`, production `EnbMultiplexer` + deterministic MME, deterministic
SGW-U/PGW-U) in two namespaces with real TUNs and GTP-U.

- Three processes, no object shortcuts: UE→eNB over Uu UDP, eNB→SGW-U over real
  GTP-U UDP `:2152`. Never replace a hop with a call, inject downlink into the
  UE TUN or claim a core round trip from a process buffer.
- The deterministic EPC is not an EPC: its MME is a fixture, SGW-U/PGW-U is
  test infrastructure, and its labelled bearer map derives from the eNB ICS
  Response. It is not S11, GTP-C or Open5GS.
- Two namespaces, two TUNs, connected only by veth/GTP-U; TUN and PDN addresses
  come from the same NAS assignment. Same-namespace routing around GTP-U is not
  evidence.
- The `user-plane` lifecycle attaches, keeps TUN/DRB, accepts a network
  release, restores the same session with a compact Service Request and
  continues. Never exits on success, re-Attaches or treats ECM-IDLE as Detach.
- A DRB configuration arriving before the TUN is queued and applied right after
  the NAS queue creates the TUN; never acknowledge an unapplied configuration.
- Drain Uu in bounded batches both ends and tick every DRB RLC AM entity each
  turn; otherwise no STATUS/retransmission and TCP bursts overflow loopback.
- The DRB AM PDU bound is local and symmetric: RRC carries RLC enumerators,
  not the local size. `DrbBearer` normalizes `DrbAmMaxPduBytes`; the 128-octet
  SRB default fragmented every IP packet.
- A Uu Service Request reuses the retained registry entry with a fresh
  eNB-UE-S1AP-ID; EPS bearers, access epoch and TEID retirement survive.
- Restoration allocates a fresh local/SGW TEID pair; the old local TEID is
  retired and a late G-PDU dropped. A late old-SGW-TEID G-PDU is dropped by the
  SGW. Both counted, neither reaches the UE.
- Evidence checks ICMP/UDP/TCP payloads and hashes both ways, SGW UL/DL
  counters, restored map generation and retired TEID. iperf3 was attempted but
  stalled after a first interval, so the baseline is PARTIAL. PCAPs go to
  `docs/history/evidence/tun-drb-end-to-end/` only if `tcpdump` exists, else
  NOT_GENERATED.

Build targets `nr-tests lte-ue lte-uu-user-plane-peer lte-uu-sgw-peer
lte-uu-traffic-probe`; run the skipped case with `--no-skip` under
`unshare --net --mount --pid --fork --mount-proc` with
`RANWEAVE_RUN_PRIVILEGED_TUN_TESTS=1`. The blocking CI job is `Production UE
DRB TUN End-to-End User Plane (multi-process, blocking)`, requiring both
sentinels, the pass line and the evidence summary.

## LTE production UE user-plane stability

`docs/user-plane/lte-user-plane-stability.md` is the record.

- AM timers are milliseconds: tick elapsed milliseconds with bounded
  catch-up, never once per main-loop iteration. A >1M/s tick once expired a
  15-tick timer in microseconds, retransmitted the oldest PDU and failed at
  `maxRetxThreshold` before STATUS returned; that was the stall.
- Completion is "VT(A) passed the SetupComplete SN", not equality: later SRB1
  PDUs may precede the ACK. A reconfiguration received while
  `RRC_CONNECTION_COMPLETE_PENDING` is held is delivered on transition; the
  application still defers it until the TUN exists.
- DRB RLC: `t-PollRetransmit ms40`, `pollPDU p32`, `pollByte kBinfinity`,
  `maxRetxThreshold t32`, `t-Reordering ms5`, `t-StatusProhibit ms5`, window
  512. `PollByteCount` stores the kB enumerator number but the entity treats it
  as bytes, so a finite index effectively polls every PDU; do not use finite
  pollByte for the DRB until table and unit test are corrected together.
- Drains are bounded and deeper than one frame: eNB Uu 64 frames/poll, UE pump
  64/turn, SGW peer 32 datagrams/loop; bounded, arrival order, never unbounded.
  The S1-U send is non-blocking; a refusal is `s1uSendDrops`/`send-drops=`,
  not silent loss.
- TUN backpressure: pause at 64 unacknowledged DRB PDUs, resume at 16, wait on
  the Uu socket while paused. The RLC window stays 512; never enlarge it.
- Local goodput was ~62–70 Mbit/s UL and ~51–56 Mbit/s DL over 60 s, DRB RLC
  ACTIVE, 0 application drops, 24–84 pauses per UL run; simultaneous UL+DL
  starved DL (58.5/6.5 Mbit/s). These are application numbers, not live
  EPC/wire rates; 1 Gbps stays unclaimed.
- Failure injection is evidence, not recovery: killing Uu fails DRB RLC
  bounded but shuts down cleanly; deleting the TUN gives EBADFD and a failure
  exit; an SGW-U exit is undetectable at the UE. No RRC re-establishment or
  DRB recovery exists after AM failure.
- The privileged acceptance requires restored DRB `rlc_state == 0`, so CI fails
  if the stall signature returns.

## Real Open5GS EPC integration

Records: `docs/operations/lte-open5gs-epc-integration.md`,
`docs/operations/lte-open5gs-live-acceptance.md`.

- Live acceptance is production code: real SCTP S1-MME (`src/lte/enb/app.cpp`),
  S1AP, NAS, EPS AKA, NAS security, default bearer, ICS, E-RAB, DRB12 PDCP,
  RLC AM and S1-U GTP-U. No fixture stands in.
- PDN address comes from Attach Accept (live pool 10.45.0.168/.170 etc.; never
  a fixture or unassigned address such as 10.45.0.2).
- The SGW-U F-TEID is the value the MME delivered; never copy the deterministic
  bearer map. The eNB allocates and advertises its own local S1-U TEID.
- Designated identities and private mode-600 git-ignored `config/*.local.yaml`
  only; generated configs mode 600 outside Git, deleted after. K, OPc, OP and
  auth traces never enter Git, reports, logs or PCAP analysis. Never
  restart/reconfigure/modify the live EPC or create/change/delete a
  subscriber. Run the eNB and UE in an isolated simulator namespace over a
  verified test-owned veth. An existing dedicated, idle lab link can be reused
  without modifying it. Bind the peer application to the core-side interface.
- Uu is simulated loopback-only: the eNB binds `127.0.0.1` and uses configured
  `uu.address` as peer, so both share one namespace. Separating needs an
  unimplemented source-address change. Never call it RF.
- A clean Detach releases the eNB SRB and repeats Attach. Without Detach, the
  retained SRB RLC state is not reset and SetupComplete is treated as old; use
  a fresh eNB or clean Detach and report the abnormal path as a limitation.
- ECM-IDLE/Service Request on a live MME is PARTIAL; the isolated functional
  evidence is authoritative. Never claim a live network-initiated restoration
  from a UE-only test.
- Live throughput (~19–20 Mbit/s on debug Open5GS; ~70 Mbit/s isolated) is not
  1 Gbps; the 1 Gbps flag stays false.
- Live EPC is not in hosted CI: the deterministic matrix stays blocking, the
  live job is NOT_EXECUTED rather than simulated.
- `LTE_OPEN5GS_ATTACH_ACCEPTED` is true on live evidence (production UE, real
  MME/HSS, AKA, NAS security, default bearer, ICS, E-RAB, real IP, Attach
  Complete). Live-handover prerequisites stay false and live handover is
  unauthorized.

## LTE multi-UE architecture and 512-UE isolated acceptance

Records: `docs/architecture/lte-multi-ue-architecture.md`,
`docs/performance/lte-512-ue-scale-testing.md`. The production fleet reached
**512 simultaneous UEs** on an isolated Open5GS: 512 MME sessions, per-UE
default bearer, DRB and PDN address, 1024/1024 zero-loss probes at 512 and
after 10 minutes, and a 512-UE production Detach to 0. The real shared-EPC
portion is **256 UEs** with owner-designated subscribers — separate, not a
512 real-EPC claim.

- One context per UE, one owner per layer: UE process owns NAS/ESM, bearer/TFT,
  TUN, PDCP and RLC AM; eNB registry owns S1AP IDs, E-RAB, local TEID and peer;
  the per-association bridge owns the SRB; isolated EPC owns SGW-U/PGW-U
  F-TEIDs and sessions. EBI 5/DRB 5 are reused per UE context, never globally
  unique.
- Shared sockets, per-UE routing: one SCTP association, one Uu socket and one
  S1-U socket; Uu routes by association and UE source port, S1-U by local TEID
  and verified peer. Never fan a shared socket into global UE state.
- Per-UE TUN traffic uses `ip rule from <UE IP>` plus a per-table route after
  readiness; delete stale rules at that priority and verify rule and route
  before ready. A UE without the route is failed, not a silent probe failure.
  The 512 shared one namespace, so PDN addresses are local interfaces; per-UE
  EPC traffic is verified but hostile-tenant L3 isolation is not. Per-UE
  namespaces/VRFs and a concrete Uu bind address remain future work.
- The scale EPC is isolated: a private Open5GS in its own namespaces with its
  own MongoDB, a 10.80.0.0/16 pool, its own TUN and 512 generated subscribers.
  The real-256 portion used the shared EPC read-only with owner-designated
  subscribers and removed its sessions by production Detach, leaving the
  owner's four. Never create/modify/delete a shared subscriber or reconfigure
  the shared EPC. Test credentials are mode 600, outside Git, never printed.
- The resource budget is a gate: RSS ~8.6 MiB/UE is an observation; 512-UE sum
  PSS 1.77 MB/UE, cumulative MemAvailable increment 1.96 MB/UE. Gate: 3.0 MB/UE
  host-increment model, 512 MB `MemAvailable` floor, material SwapUsed/paging
  and PSI stops, cumulative estimate adopted only at ≥128 UEs (a 100 MB cache
  swing is noise below). Never approach the floor/OOM around the shared EPC,
  never substitute a deterministic 512. Start test UEs and daemons with
  `setsid`; a tool-shell group cleanup must not kill them.
- Failure isolation is per UE: killing UE 300 left 299 and 301 answering
  1372-byte probes with 0 loss. A new RRC connection gets a fresh SRB; a stale
  active access from the same radio identity is released (session retained, old
  local TEIDs retired). A later fix made same-eNB reattach after abnormal exit
  pass (8×3 and 512×1). A clean Detach and fresh eNB work.
- GUTI Reallocation is still a gap: EMM type 97 is ignored; do not claim GUTI
  handling until decoded and completed.

## Paced concurrency, peer failure and capture

Records: `docs/performance/lte-multi-ue-user-plane.md`,
`docs/architecture/lte-multi-ue-failure-isolation.md`,
`docs/performance/lte-512-ue-scale-testing.md`.

- `UNPACED_STRESS` is a study, never a gate. `PACED_LOSSLESS` is the gate:
  pilot-calibrated per-UE rate (50 × 1372 B/s in the first campaign), absolute
  monotonic deadlines, bounded catch-up, warmup, 60 s window, bounded drain,
  and 8/16/32/64 active UEs while 512 stay online. `PACED_CAPACITY_SWEEP` is
  exploratory; loss there is a result, not a gate failure.
- A per-UE payload is `seq || hash || tag || pattern`; cross-UE delivery fails
  the tag. Loss, duplicate, out-of-order, corruption and RTT are separate.
- Backpressure stays: pause at 64 unacknowledged DRB PDUs; no queue
  enlargement or removed backpressure to pass. The paced gate is below the
  pause-entering rate. The watermark is a stability constraint, not a
  conservative cap: doubling it to 128/32 halved pause events while UL goodput
  stayed identical and RLC NACKs and out-of-window events appeared where 64/16
  had none, so 64/16 is not raised to chase throughput.
- The echo counter is not UL goodput: subtract warmup; DL goodput comes from
  senders. Queue evidence names its observation point (`ip -s link`, UE DRB
  counters, eNB per-UE stats); they are not interchangeable.
- Every level needs a unique echo port and readiness check; an earlier
  zero-byte capture came from a previous level holding the port.
- TCP is full-duplex: poll loop, chunked send/receive, partial I/O, half-close,
  bounded timeout, SHA-256 both streams. Never judge the user plane with the old
  send-all-then-read client.
- PCAP evidence is refused when empty: check tool, disk, namespaces,
  interfaces, unique echo port, representative UEs, non-zero file size and
  packet count.
- Uu liveness is simulator-internal: `uu::LogicalChannel::KEEPALIVE` every
  second; after 10 s silence the eNB sends a real S1AP UE Context Release
  Request (`radioNetwork/radio-connection-with-UE-lost`, 21) through MME
  Command/Complete. It is not RRC/NAS/3GPP; only keepalive-sent peers are
  eligible. The MME keeps the EPS session in ECM-IDLE and a new Attach replaces
  it; the session gauge does not drop on S1 release.
- A restarted process is a new access baseline: generation-0 READY on a new S1
  context is adopted and may restate the new PDN address; same-process
  ECM-IDLE restoration must match the advanced generation. Non-fresh mismatch
  refused.
- No manual core cleanup: no MME DB edit, session deletion, EPC restart or
  Detach to make reattach pass.
- A mass silence is local pressure: one silent eligible peer is a dead UE; more
  than four simultaneously silent are host pressure and release nothing (a 512
  run without this guard released 434 live UEs after a keepalive backlog).

## Activity-aware RLC scheduling

Audit: `docs/history/lte-512-ue-rlc-scheduler-audit.md`; records:
`docs/performance/lte-multi-ue-user-plane.md`,
`docs/performance/lte-512-ue-scale-testing.md`.

- Idle entities are not ticked: `LteAmEntity::NextTickIn` returns the nearest
  running timer in 1 ms ticks or `NeverTick` with no transmission, reordering
  gap, pending STATUS or timer. No per-millisecond scan of 512 contexts.
- Activity and existing timers decide the schedule: submit, received PDU and
  received STATUS fire a callback; the owning DRB runtime/SRB context re-arms a
  deadline. Timers remain `pollTicks`, `reorderingTicks`, `prohibitTicks`; no
  protocol timer added or changed.
- The deadline queue carries lifetime identity: id, sub-id, runtime/context
  generation and schedule version; stale entries are skipped before any entity
  touch. DRB runtimes also carry a process-unique generation.
- `LteAmBearer::AdvanceTo` advances at most 20 ticks/call and does not charge an
  idle interval to later work. Production uses monotonic; deterministic SRB
  tests pass 1 ms/round via `EnbSrb1Runtime::Tick(nowMs)`.
- No protocol relaxation: SN, windows, poll, STATUS, ACK, retransmission,
  reordering, segmentation/reassembly, prohibit, poll retransmit, `maxRetx` and
  the 64-PDU backpressure are unchanged. This section changes only when
  entities are ticked.
- Tests: `test/lte/rlc_activity.cpp` covers idle deadlines, activity callback,
  idle baseline, ordering, 8-of-512, all-512 fairness and stale versions. The
  8-UE run passed paced 1/2/4/8, 8×60 s, TCP 64 KB–4 MB and 3 recovery rounds.

## Uu drain accounting and idle wakeup

Forensic baseline: `docs/history/lte-512-ue-rlc-forensic-baseline.md`; trace
design: `docs/protocols/lte-rlc-am-forensics.md`. These rules are what a change
must not weaken.

- **A Uu-only turn is user-plane progress.** `EnbMultiplexer::poll` must count
  frames dispatched by `pollUu` as handled. Otherwise `DrainUserPlane` stops
  after one 64-frame batch and the next wait leaves a retransmission burst in
  the shared Uu socket. The drain remains bounded by the existing batch limit;
  do not remove the bound or add an unbounded queue.
- **Idle UE waits are not 1 ms.** A UE with no running RLC timer, no
  outstanding PDU, no backpressure, no recent TUN uplink and no pending
  procedure waits 10 ms on the Uu socket. A busy UE keeps the 1 ms bound so AM
  timers, backpressure and traffic latency stay unchanged. This is an
  application-level wakeup budget, not a protocol timer; do not replace it with
  a global sysctl, CPU affinity, IRQ affinity or a process priority change.
- **The UE, not only the eNB, is activity-aware.** `UuNasTransport::AdvanceTo`,
  `UeSrb1Runtime::AdvanceTo` and `DrbRuntime::AdvanceTo` advance the RLCs on
  elapsed milliseconds and do not tick an idle entity. Do not restore a
  per-millisecond `Tick()` loop for 512 UE processes: it costs a no-op RLC tick
  per process per millisecond and is part of what starved the eNB.
- **An idle turn does not drain empties.** `UuNasTransport::Pump` continues its
  bounded no-sleep drain only after the first receive actually delivered a
  frame, and `UeSrb1Runtime::Pump` returns that fact. A fixed 63 extra empty
  receives per turn cost about 12,800 syscalls per second per idle process; at
  512 processes that is the host load the RLC changes alone did not remove. Do
  not restore an unconditional drain, and do not turn the idle wait into a
  spin.
- **A STATUS NACK report is paced, not a burst.** A received STATUS processes
  at most `MaxRetxPerStatus` (2) retransmissions; the peer's next STATUS names
  the rest. This keeps a large NACK list from oversubscribing the shared Uu
  socket. The TX/RX windows, poll/STATUS timers, `maxRetx` and the 64-PDU
  backpressure are unchanged; do not turn the pacing into a window change or
  drop the remaining NACKs permanently.
- **The AS cipher is part of the per-frame budget.** The MME currently
  forwards EEA1/EIA1 in the Initial Context Setup even though the UE's Attach
  advertises EEA2, so the eNB's ordered allowlist selects EEA1/EIA1. SNOW 3G's
  `MULalpha`/`DIValpha` are 256-entry tables evaluated once; the keystream is
  the TS 33.401 output and the reference vector in `test/lib/crypt/crypt.cpp`
  passes. Do not restore the recursive `MULxPOW` per clock, and do not change
  the selection or claim EEA2 to make a traffic gate pass.
- **Per-UE RLC/Uu forensics are opt-in and bounded.** The trace is enabled only
  by `RANWEAVE_RLC_TRACE_DIR` plus a UE list; it has a per-file event cap, a
  bounded ring and a separate failure-context file. It carries no IMSI, K,
  OPc, OP, NAS payload or key material and never changes protocol behaviour
  when off. The analyzer is `tools/lte-rlc-forensics.py`.
- **No protocol relaxation.** SN, TX/RX windows, poll, STATUS, ACK,
  retransmission, reordering, segmentation/reassembly, status prohibit, poll
  retransmit, `maxRetx` and the 64-PDU backpressure are unchanged. The 10 ms
  idle wait is not a protocol timer, and the drain accounting enlarges no queue
  or timeout.
- **The evidence is a trace, not a live EPC claim.** Kernel UDP drops come from
  `/proc/net/udp`, `/proc/net/snmp`, `/proc/net/softnet_stat` and `ss -uanm`,
  not from the JSONL stream. The reproduction used the isolated EPC; the shared
  laboratory EPC was not touched.
- The final report for this work records the 512 single/rotation/lossless/TCP/
  PCAP/recovery/stability/Detach gates and the capability result. The scale
  flag follows that report only when every gate passes.

## Residual loss attribution and receive-path fixes

`docs/history/lte-512-ue-first-loss-analysis.md` is the record.

- **A first loss is a boundary, not a counter delta.** Sender and echo traces
  carry per-sequence sets; `tools/lte-r1c-first-loss.py` classifies a sequence
  missing at the echo as uplink before the echo, and one the echo received but
  the sender did not as downlink after it. Kernel counters (`SO_RXQ_OVFL`,
  `/proc/net/udp`) are cross-checks; never subtract them from sequence counts
  or treat them as application loss.
- **An echo socket drop is a measurement boundary.** The echo server drains up
  to 64 datagrams per poll and writes its result file once per second. A
  one-recv-per-poll loop with a 100 ms synchronous write dropped hundreds of
  sequences with `SO_RXQ_OVFL` matching exactly. Do not restore the one-recv
  loop or the per-100 ms write.
- **The eNB services S1-U before Uu each poll, with a 64-packet budget.** At
  64 UEs the Uu burst previously starved the GTP-U receive socket at 16
  packets/poll; the 212,992-byte S1-U queue dropped downlink PDUs no RLC
  retransmission can recover. With the priority and budget the 64-UE level is
  lossless three times (192,000/192,000) and `s1u_drops=0`; Uu drops stay
  RLC-recovered. The socket buffer and `rmem_max` are unchanged.
- **The startup burst does not justify delaying the profile.** All senders
  start together and the receive queues are ~47 ms deep at 3,200 pps. Fix the
  receiver scheduling/batching; do not lower 50 pps/UE, the UE count, the
  payload, warmup, duration or drain to make a gate pass.
- **Evidence boundaries.** The 16-UE pre-fix samples are from the 512 fleet;
  the 64-UE fix iteration used a 64-UE fleet with the same eNB/EPC. S1-U PCAP
  exposes TEIDs and inner IPs; the Uu leg is ciphered. The final gate is the
  512 fleet with three consecutive 8/16/32/64 lossless sequences.
- The final acceptance (2026-11-30) passed: 512 attach with 1024/1024 probes
  and 600 s stability, 7/7 single-UE gates, 6/6 rotating sets, three
  consecutive 8/16/32/64 sequences (12/12 levels zero loss), capacity lossless
  through 35.1 Mbps and 70.2 Mbps at the boundary, TCP, PCAP, recovery, 512
  Detach and cleanup. `LTE_512_UE_SCALE_ACCEPTED` is true; single-UE 1 Gbps
  remains unachieved.

## LTE performance and capacity

PERF-P1 (single UE, 1 Gbps over real EPC) reached 929–941 Mbps TCP uplink
(best 1 s: 999.71 Mbps) and 663 Mbps downlink, so 1 Gbps is unachieved; one
PGW-U thread at 89.8% of a core is the uplink plateau. The 512-subscriber
campaign is accepted and `LTE_512_UE_SCALE_ACCEPTED` is true. Record:
`docs/performance/lte-single-ue-1gbps-benchmark.md`.

The UE downlink receive path sustains 245,000–287,000 frames/s on one core
against 62,000 offered, so it is not the limit; remaining candidates are
EPC-side. `docs/performance/lte-downlink-receive-performance.md` holds the
measurement and bounded-drain invariants;
`tools/lte-downlink-receive-experiment.cpp` builds only with
`-DBUILD_EXPERIMENTS=ON` and never joins CI.

- An isolated 512-context registry is `ISOLATED_CONTEXT_CAPACITY`, never a real
  Attach; report `capacity_report.hpp` classifications separately.
- A loopback/private-namespace number is `ISOLATED_SIMULATOR_THROUGHPUT`, never
  `REAL_EPC_USER_PLANE_THROUGHPUT`. Goodput and GTP-U wire rate are different;
  quote each with its measurement point.
- `maxUes` `1..512` is a validation bound, not measured capacity; do not raise
  it and call that scalability. Evidence:
  `docs/performance/lte-512-ue-capacity-foundation.md`,
  `docs/performance/lte-ue-runtime-scalability.md`.
- LTE is process-per-UE (`lte-ue -c <config>`): one process, TUN and UDP socket
  each; no 5G multi-UE option.
- `perf_counters.hpp` is opt-in and holds no IMSI, key or auth material.
- Measurements needing real EPC, new subscribers or sustained load are
  `NOT_MEASURED`/`BLOCKED_AUTHORIZATION`, never a fabricated zero.
- The eNB loop must drain radio and S1-U in bounded batches before sleeping on
  SCTP, and check SCTP non-blocking while traffic is present. 16 packets after
  a 20 ms wait is an 800 packet/s ceiling.
- The UE must not wait 50 ms on radio after an uplink TUN read; that is a 320
  packet/s ceiling. Idle turns keep longer waits; busy turns check radio
  non-blocking.
- iperf3 profiles: 5 s warm-up, 60 s window, decimal Mbps, application goodput
  separated from S1-U wire rate, installed version recorded.
- OCS quota is a hard limit. Never modify a subscriber, balance or tariff. A
  60 s 1 Gbps run needs ~7.5 GB; a lower balance stops before teardown and
  reports `BLOCKED_EPC_CONFIGURATION`.
- UDP loss, jitter and retransmissions are results; no favorable-sample retry
  and no discarding earlier samples.
- A receive-buffer experiment states every hop budget; inherited `rmem_default`
  is not per-socket evidence, and one larger hop is not a controlled A/B.
  Open5GS never requests a buffer, so its sockets take `rmem_default` at
  creation and need a restart after a sysctl change.
- Receive buffers are opt-in and verified: absent means no syscall; an explicit
  request is getsockopt-checked, and a kernel-capped value is a configuration
  failure. Linux reports 2× the applied request, so lower means capped. Never
  `SO_RCVBUFFORCE`, never write a sysctl, never enable a large per-UE buffer by
  default; 512 tuned UEs is a deliberate memory decision.
- A downlink TCP plateau is loss before processing. Attribute with per-socket
  `/proc/net/udp` drops/queue and both ends' `ss -tinm`. The first loss point
  moves among eNB S1-U, UE radio and SGW-U sockets, so one buffer fix
  relocates loss. Quote goodput with loss; never call a flow
  receive-window-limited from `rcv_space` alone; check `rwnd_limited` and
  window vs measured BDP.
- On the isolated single-UE path, TCP SRTT is owned by the UE TUN->Uu leg, not
  the EPC: seq-matched captures of the UE TUN, the S1-U (inner TCP inside
  GTP-U) and the PDN TUN closed a 34.5 ms round trip as 31.3 ms TUN->S1-U,
  0.15 ms EPC+server and 2.7 ms ACK return. Attribute an SRTT by matching the
  same segment across those boundaries; never assume the EPC or the cwnd is
  the cause from the SRTT alone.
- RLC forensics cost about 37% of isolated single-UE throughput; primary
  acceptance runs keep them disabled unless the overhead is separately
  accounted for.
- An aggregate per-millisecond series lag is not a per-packet residence time,
  and a TCP ACK measurement is not an RLC AM STATUS measurement; keep the
  protocol models and measurement classes separate.
- An uplink gap can be lost at the UE TUN before the radio. When the UE cannot
  drain the TUN, the kernel counts `TX … dropped` on `ip -s link` while the
  radio link carries every packet it was given; that is `UE_TUN_PACKET_LOSS`,
  upstream of the simulated radio, and must be checked before attributing
  uplink loss to the radio path. The UE and eNB counters then still agree to
  the packet (`tun-ul == radio-ul == s1u-ul`).
- One simulated-radio receive per turn is production behaviour (about 30% of a
  core at DL4, ≥4× headroom). A bounded drain is a per-turn saving, not a
  throughput fix: bounded, arrival order, zero timeout after the first frame,
  return to TUN uplink between turns; pinned in
  `test/lte/downlink_receive.cpp`.
- The OCS ledger can differ from its conservation equation by exactly 2^32
  bytes (`data_used` in one snapshot, `data_available` in another). It is an
  external carry artefact, never repaired here; reconcile from session/usage
  records, quote the window, never write a balance.
- A larger UE TUN read budget is safe only if DRB admission is re-checked
  inside the batch, not merely because the 64/16 watermark constants are
  unchanged: the turn-start check alone lets a larger batch submit more PDUs
  between checks. One production SDU is one RLC PDU (`MaxDrbSduBytes` 1600 + a
  2-octet PDCP header is below `maxPduBytes - 2`), so the exact admission is
  `outstanding + 1 <= 64` before each read and the overshoot is zero.
- Performance A/B pairs need comparable host conditions. A newly started
  foreign agent, a material CPU/PSI change or a regime transition invalidates
  the comparison: keep the invalidated runs as evidence and report
  `BLOCKED_HOST_CO_TENANCY` rather than mixing regimes or stopping foreign
  processes.

## Isolated capacity and process fleet

- A synthetic registry entry is `ISOLATED_CONTEXT_CAPACITY`, never a simulated
  Attach. `capacity_report.hpp` names each classification separately (nine base
  fields plus later concept fields), each assigned `PASS`, `FAIL`,
  `NOT_MEASURED`, `NOT_APPLICABLE`, `BLOCKED_AUTHORIZATION` or
  `BLOCKED_RESOURCE_LIMIT`. An unattempted checkpoint is not a failure; a
  budget-stopped workload is not a feature failure.
- Each simulated radio endpoint is its own UDP socket: the registry keys a UE
  on peer address, so a shared socket cannot present many.
- Kernel drops on burst-before-receive (222/300 raw, 222/512 microburst) come
  from `/proc/net/udp`; report delivered, dropped and unaccounted separately.
  Interleave sends with polling. `SO_RXQ_OVFL` is tried and `/proc/net/udp` is
  authoritative. Never change `rmem_max`, `wmem_max` or any persistent sysctl;
  per-socket `SO_RCVBUF` comparison is allowed.
- A full registry refuses new contexts deterministically and still accepts
  release/cleanup; no slot leaks.
- Evidence states: `ACTUAL_LTE_UE_PROCESS_ALIVE`, not authentication;
  `SIMULATED_RADIO_ENDPOINT_ACTIVE`, not an EPS bearer;
  `PRE_AUTH_ATTACH_ATTEMPT`, not Attach Accept; `ISOLATED_CONTEXT_RETAINED`;
  `STABLE_REGISTRATION_RETAINED` stays `NOT_MEASURED` without a real EPC.
  Never set the second from the first.
- Memory is three observations: current RSS (`VmRSS`), peak (`VmHWM`) and
  PSS/private (`smaps_rollup`); one current sample is not a peak. Page size
  from `sysconf(_SC_PAGESIZE)`, never 4096.
- `process_fleet.{hpp,cpp}` runs the real binary with generated test-only
  configs, closes inherited child descriptors, drains the radio socket between
  spawns, stops at the `MemAvailable` reserve, fd limit or startup deadline,
  reaps its children and reports orphans/residual sockets.
- The fleet is opt-in/local-only (`RANWEAVE_RUN_PROCESS_FLEET=1`), never in
  ordinary CI; sanitizer/coverage jobs do not build `lte-ue`.
- The principal 512 acceptance uses production `poll(16, 16)`; a larger budget
  is a comparison only. Paced, staggered and microburst are labelled profiles.
- Latency is per measurement point, nearest-rank p50/p95/p99 with sample count.
  Enqueue-to-processing, multiplexer handling and the full eNB loop are not the
  same number; never claim the loop from a multiplexer-only fixture.
- `KEEP_PROCESS_PER_UE` holds only while the measured fleet stays in budget
  with clean teardown. It covers pre-authentication runtime; the 512-subscriber
  campaign measured post-authentication TUN and registration with the
  authorized cohort. User-plane throughput is separate PERF-P1.
- Nothing here changes GTP-U forwarding, TUN handling, TEID lifecycle or
  benchmark profiles.

## Real LTE Attach campaigns

- Verify an inventory as a set, not a count: every IMSI first-to-last exactly
  once, complete K, exactly one usable OPc/OP, AMF and intended APN.
- Only designated identities; never create/modify/clone/delete subscribers.
  Never print K, OPc, OP or an auth trace. Generated configs are mode 600,
  outside Git, never logged.
- One-to-one manifest: index → IMSI → radio UE id → `enbLink.localPort` → TUN
  prefix; every runtime identity unique.
- TUN naming is collision-safe under concurrency: unique prefix or serialized
  allocation, else two UEs can be offered the same name.
- A live campaign is bounded/staged 1 → 4 → 16 → 32 → 64 → 128 → 256 → 512,
  production radio budget, bounded outstanding Attaches, stop on first
  material failure. Never launch 512 Attaches at once.
- Process, radio registration, Attach Request, Attach Accept and EPS
  registration are five states; name which each number is. MME gauges are
  corroborated by, not replaced with, UE logs.
- Retention is a measured window; sample population, TUNs, addresses and
  processes throughout.
- A TUN moved out of the host namespace may lose its address; restore exactly
  the assigned one.
- Cleanup uses production Detach. Stopping the eNB clears eNB contexts but not
  MME/SMF sessions; never restart Open5GS or delete unrelated sessions. Verify
  pre-campaign counts return.
- The 512 live campaign is separately authorized and local; never in GitHub
  Actions and never a dependency of an ordinary test on the live EPC, MongoDB
  or subscriber secrets.

## What must never be committed

- `config/*.local.yaml` — private laboratory configurations including
  subscriber authentication material; git-ignored, mode 600.
- `reports/` and `artifacts/` — generated raw reports and packet captures;
  git-excluded, local only. The curated text archive under `docs/history/` is
  committed: reports, manifests and small text results only, never packet
  captures, experiment binaries or subscriber material.
- Credentials, packet captures or generated acceptance evidence.
- The local `CLAUDE.md` adapter for these instructions.

## Commit style on `develop`

Forward-only commits directly on `develop`. No feature branches, pull requests,
rebase, reset, amend, force push or history rewrite; `master` is frozen.

Subject: one sentence, imperative, lowercase, `type: summary` prefix (`fix:`,
`feat:`, `test:`, `docs:`, `refactor:`). No phase/stage markers, external
project names or attribution trailer. A short body is optional and says why.

## Live EPC laboratory

- Never run an Open5GS binary with `--version`; it prints the version and then
  starts the daemon, colliding with live sockets.
- Never start, stop, restart or reconfigure the shared EPC, change the MME TAI
  list or modify HSS authentication data in development.
- Preserve pre-existing resources; an empty-looking resource is not ours to
  delete. Removal needs ownership established and separate authorization.
- PCC/policy changes are authorization-gated per change and per subscriber. A
  used authorization is spent, not standing. Without a fresh authorization
  naming subscriber, APN/session, rule scope, backup, rollback and
  verification, do not alter PCC/PCRF, HSS/auth data, provision a subscriber
  or touch another subscriber's rules. Root is not authorization. Record absent
  authorization as blocked; never substitute a local result.
- A temporary non-GBR PCC rule carries **neither `mbr` nor `gbr`**. Naming one
  makes Open5GS raise the other to `OGS_MAX_BITRATE_S1AP` (10 Gbps), producing
  GBR above MBR, which the eNB must refuse as `invalid-qos-combination`. Both
  absent is conformant; never relax production QoS validation to fit a broken
  rule.
- Subscriber provisioning, `maxUes` and throughput benchmarking are outside
  ordinary development scope.

## Design records

`docs/` holds one record per LTE slice. When behaviour is verified, update the
relevant record to describe what was observed; correct one only for a
demonstrated inconsistency.

### Documentation layout and naming (applies to every agent)

- A new design record goes in the topic subdirectory that matches its subject:
  `docs/architecture/`, `docs/protocols/`, `docs/user-plane/`,
  `docs/performance/` or `docs/operations/`. Never add a new file to the
  `docs/` root, and keep cross-document links updated when a file moves.
- Historical engineering reports and their text evidence live under
  `docs/history/` (`docs/history/evidence/<topic>/`, each with a `manifest.md`
  that lists what was archived and what stayed local). That archive is
  committed so development can continue from a fresh checkout.
- **Committed file names and committed contents carry no development-stage
  identifiers** (phase numbers, stage codes, run labels). Name a document for
  its subject, and describe history as "an earlier investigation" or by what
  was measured, not by when it happened. The only exceptions are operational
  string constants that code or CI matches verbatim (for example the
  `RANWEAVE-PHASE18D-*` privileged-test sentinels) and local, unfetched run
  directories quoted as evidence paths.
- An archived report is a **snapshot, not a living document**. While a phase is
  still open, CI results and other bookkeeping go only into the local
  `reports/` original; never re-sync the archived copy on every update,
  because a tracked copy turns each bookkeeping edit into a commit, a new
  exact-SHA CI run and another update. Refresh `docs/history/` **once**, when
  the phase is genuinely closed, and record that snapshot as final.
- Never commit raw packet captures, experiment binaries, subscriber records or
  authentication material, or generated acceptance evidence. `reports/` and
  `artifacts/` are local-only and git-excluded; the committed archive holds
  text reports, manifests and small text results only. When new evidence is
  produced, update its `manifest.md` rather than copying captures into Git.

## Current capability truth

The maintained dual-RAT capability baseline and prioritized backlog live in
`docs/architecture/product-capability-matrix.md` and
`docs/architecture/product-development-roadmap.md`.

Capabilities are earned by code and tests; no switch, configuration or message
sets one. Current values:

- **True:** `LTE_EPS_ATTACH_OVER_SRB1_READY`,
  `LTE_EPS_DETACH_OVER_SRB1_READY`, `LTE_EPS_SERVICE_REQUEST_OVER_SRB1_READY`,
  `LTE_PRODUCTION_UE_PAGING_PCCH_READY`,
  `LTE_ECM_IDLE_ACCESS_RESTORATION_READY`, `LTE_PRODUCTION_UE_DRB_READY`,
  `LTE_PRODUCTION_UE_BIDIRECTIONAL_USER_PLANE_READY`,
  `LTE_OPEN5GS_ATTACH_ACCEPTED`, `LTE_512_UE_ATTACH_ACCEPTED`,
  `LTE_512_UE_BEARER_ACCEPTED`, `LTE_512_UE_DRB_ACCEPTED`,
  `LTE_512_UE_BIDIRECTIONAL_SMOKE_ACCEPTED`,
  `LTE_512_UE_FAILURE_ISOLATION_ACCEPTED`,
  `LTE_512_UE_SAME_ENB_REATTACH_ACCEPTED`,
  `LTE_512_UE_PACED_LOSSLESS_ACCEPTED`,
  `LTE_512_UE_CONCURRENT_TRAFFIC_ACCEPTED`, `LTE_512_UE_SCALE_ACCEPTED`,
  `AS_KEY_DERIVATION_READY`, `RRC_CODEC_VALID`.
- **False:** `LTE_DEFAULT_BEARER_OVER_SRB1_READY` (historical, misnamed),
  `LTE_SINGLE_UE_1GBPS_ACCEPTED`, `HANDOVER_SECURITY_READY`,
  `UE_RADIO_EXECUTION_READY`, `LIVE_HANDOVER_EXECUTION_READY`,
  `SOURCE_PROVENANCE_READY`, `RRC_CONTAINER_READY`, `RRC_CONFIGURATION_VALID`,
  `RRC_RUNTIME_INPUT_AVAILABLE`, `RRC_SECURITY_READY`, `RRC_UE_EXECUTION_READY`,
  `MME_PATH_UPDATE_OBSERVABLE`, `AS_SMC_RUNTIME_READY`,
  `AS_INITIAL_SECURITY_ACTIVATION_READY`, `PDCP_UP_INTEGRITY_READY`.
- `LTE_512_UE_SCALE_ACCEPTED` rests on the 512-UE acceptance above; the final
  report records PASS/PARTIAL/FAILED, and the flag follows it. It is not a
  1 Gbps claim and does not apply to a changed production tree without
  revalidation.

## Test AF and shared-core corrections

- `tools/test_af/` is a test-owned AF for LTE Rx (Diameter) and NR N5
  (`Npcf_PolicyAuthorization`). It must never be linked into `lte-enb`, `lte-ue`,
  `nr-gnb`, `nr-ue` or `nr-cli`; `tools/tests/test_test_af.py` fails if any
  `src/` file or CMake target references it. Run
  `python3 -m unittest tools.tests.test_test_af -v`. Live execution requires
  `--enable-live` plus a local config with `mode: live`, `lab: true` and an
  allowlisted peer; the CLI refuses live execution by default.
- Real-core AF operations — a new PCRF Diameter peer, PCF AF permission or BSF
  binding, or a shared `cmnet` policy mutation — stay behind
  `reports/documents/dual-rat-real-core-additional-policy-authorization.md`. The deployed
  PCF parses `qos_profiles` only under the `pcf:` mapping; a YAML root-level list
  is ignored, so a `qosReference` mapping is ineffective until corrected.
- A shared NF image change needs explicit owner authorization, a byte-identical
  backup with original owner/mode, atomic replacement, the original process
  manager, working directory, arguments and configuration, readiness on SBI,
  NRF and both PFCP peers, and a prepared same-workflow rollback. The authorized
  SMF CP2UP QER correction (`fad69d…` to `04241e…`) is the worked example; the
  corrected image stays active after acceptance.

## Reports and stage deliverables

- A new development stage gets its own stage-themed final report under
  `reports/documents/` (for example `reports/documents/<stage-topic>-final-report.md`). Do not write
  every stage's final report into one fixed filename; preserve the previous
  stage's report instead of overwriting it.
- Final report Markdown files under `reports/` are never committed to Git. Keep
  reports and raw evidence local, and never force-add them.

## Branding assets

- Canonical tracked branding lives in `docs/assets/branding/`:
  `ranweave-banner.svg`/`.png`, `ranweave-logo.svg`/`.png`, and a short
  `README.md`. The horizontal banner is the official README brand image; the
  square logo is used for project introduction and square placements. These
  are documentation resources only: never add them to a CMake target or
  runtime installation.
- Preserve the owner-approved artwork byte-identically; do not regenerate,
  recolor, crop or convert it, and keep the SVGs free of scripts and external
  references. Reference them with repository-relative paths and never from
  `reports/`.
- This is the only exception to the local-only `reports/` rule: the four assets
  are copied into the tracked repository by explicit owner instruction. Do not
  commit any other file from `reports/`.

## Hierarchical QoS acceptance tooling

- `tools/qos_acceptance/` is offline analysis and lifecycle tooling: envelope
  reconciliation that mirrors `qos::Bucket`, `QOSDEC` and LTE bucket-summary
  parsing, bounded traffic plans, non-overwriting run directories and cleanup,
  Rx/N5 AF-session lifecycles, and CAS subscriber policy with a `wx` backup and
  a drift-refusing restore. It never starts a core, carries no subscriber
  identity, and is never linked into a simulator binary.
- Live orchestration stays in local `reports/evidence/` scripts and supplies
  explicit configuration. Production runs stay free of `QOSDEC`; record
  diagnostic runs separately.
- A dedicated bearer's negotiated MBR is installed when the bearer is
  established, not only by a later E-RAB Modify. The negotiated values remain
  the network's; never substitute test values for what S1AP signalled.
- Cleanup failures are reported in the run result; never mask them by
  restarting a core network. See
  `docs/operations/hierarchical-qos-acceptance-harness.md`.

## QoS evidence levels

- `qos_acceptance.envelope` / `reconcile()` answer only the mathematical
  envelope question; `reconcile_window()` uses admitted bytes and is not
  independent receiver evidence. The CLI labels them `ENVELOPE_COMPLIANCE_ONLY`.
- `qos_acceptance.acceptance` is the strict model. Scenario acceptance requires
  the declared conjunction of envelope, decision replay, accounting,
  independent delivery and classification. Missing evidence is INSUFFICIENT;
  contradictory evidence is FAILED. Never compare application payload, inner
  IP and GTP-U outer bytes without an explicit per-packet conversion.
- Historical reanalysis is labelled `NEW_EVIDENCE_REANALYSIS` over
  `HISTORICAL_RUNTIME_RESULT`; it is never described as a new live execution.
  An LTE run without `QOSDEC` cannot satisfy the per-decision replay bar.

## Lifecycle stability and acceptance completeness

- `qos_acceptance.acceptance` full-delivery compares offered, admitted and
  delivered packet counts and bytes; declared policy rate/burst and credit
  capacity are checked, run identity cannot be mixed, byte conversion needs an
  explicit protocol overhead, and FAILED outranks INSUFFICIENT. A required
  subset yields PARTIAL_ACCEPTANCE, never full scenario ACCEPTED.
- Repeated lifecycle and bounded soak use the production binaries in private
  namespaces: `tools/lte-dual-stack-integration.py --repeat` and
  `tools/nr-deterministic-integration.py --full-bearer --repeat`, plus
  `--soak-seconds/--soak-interval`. Evidence per cycle and `*-soak.json` remain
  local. See `docs/operations/lifecycle-stability-testing.md`.

## Acceptance completeness rules

- Expected-full delivery compares offered, admitted and delivered packet
  counts **and** bytes. A rejecting limiter cannot satisfy an expect-full
  scenario. Recorded rate/burst must equal the declared policy; the first
  credit may not exceed capacity; bucket run identity cannot be mixed.
- A required subset yields PARTIAL_ACCEPTANCE, never full scenario ACCEPTED.
  FAILED outranks INSUFFICIENT independent of iteration order. Byte conversion
  requires an explicit protocol per-packet overhead; there is no implicit
  IPv4/UDP default.

## Project identity and history reinitialization

- Canonical identity: display and repository `RANWeave`, CMake project
  `RANWeave`, environment prefix `RANWEAVE_`, internal identifier `ranweave`.
  The official tagline is `Two RATs. One Platform.`; the subtitle is
  `Unified Radio Access Network Simulation Platform`. The stable node
  entrypoints `lte-enb`, `lte-ue`, `nr-gnb`, `nr-ue` and `nr-cli` keep their
  names.
- The only official repository is
  `https://github.com/YGone-001/RANWeave.git`. Never push this migration or its
  root commit to the former repository. The former repository's `develop`,
  `master`, tags and objects stay unchanged.
- The owner directs an internal, non-commercial, non-distributed tree. The root
  `LICENSE` file is removed; no project-level open-source license is offered.
  Third-party licenses under `src/ext` and srsRAN 4G attribution remain in
  force. Removing a product string never removes third-party legal notices.
- `main` is one parentless commit created by explicit owner authorization and
  is the only branch delivered by this migration. Do not create `develop` in
  the new repository; the owner decides after acceptance. The new `develop`
  must branch from the new `main` and never inherit the former history.
- This one-time reinitialization is not a permanent licence to rewrite history.
  Never rewrite, squash, force-push or delete normal history, tags, releases or
  remote branches later.
- The owner-directed migration normalized `docs/history/` and local `reports/`
  to RANWeave. Do not reintroduce former product names into tracked files or
  local reports; pre-normalization copies remain only in local backups.
  Original SHAs, commands and technical records stay factual.
- Branding artwork is owner-supplied and tracked under
  `docs/assets/branding/`; do not regenerate or replace it. The single-root
  `main` commit is reviewed by the owner before any push.
- Old-to-new mapping, backup location and exact-SHA CI are recorded under the
  local-only `reports/` evidence; private configurations, credentials, PCAPs
  and bundles are never committed.
