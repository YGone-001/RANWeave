# RANWeave Product Development Roadmap

This roadmap ranks product gaps and near-term engineering work packages from
the audited baseline at `afe5ba2bb7858a3b8de55eb93d2d6aba7df0da5f`
(`docs/architecture/product-capability-matrix.md`).

Priority levels (`P0`–`P3`) represent backlog urgency, not development-stage
identifiers:
- **P0**: Correctness, critical reliability, or core automated verification gaps.
- **P1**: High-value dual-RAT protocol or user-plane capabilities.
- **P2**: Product maturity, observability, and operational usability.
- **P3**: Deferred performance, scale revalidation, or host/authorization-blocked work.

## 1. Prioritized capability gap summary

| Priority | Gap | Classification | Cause / Ownership |
|---|---|---|---|
| **P1** | NR RLC, NR PDCP and NR AS security foundations are `DETERMINISTICALLY_VERIFIED`. SRB integration, initial RRC AS activation and the full bearer-aware single-default-flow DRB are `MULTIPROCESS_VERIFIED`. Bounded same-DRB QoS modification is multiprocess verified. Cross-DRB migration and mobility remain open | Bounded profile | RANWeave NR |
| **P1** | LTE IPv6 and IPv4v6 are verified on the deployed EPC. NR IPv6 and IPv4v6 are verified 3/3 on the deployed 5GC after an authorized SMF CP2UP QER correction. IPv6 mobility and IPv6 outer transport remain open | Bounded implementation | RANWeave LTE + NR |
| **P1** | LTE bearer modification uses production NAS and S1AP dispatch. Private IPv4/IPv4v6 modification is multiprocess verified. Live modification, S1 handover and AS Security Mode remain open | Incomplete procedure / runtime gap | RANWeave LTE / Missing auth |
| **P1** | NR NGAP supports bounded Resource Modify. N2 handover, Path Switch and advanced DRB reconfiguration remain open | Incomplete protocol procedure | RANWeave NR |
| **P1** | Isolated UE-originated NR periodic and mobility Registration Update is multiprocess verified with protected NAS, TAI-list refresh and backoff. A real-core trigger remains authorization-blocked | Bounded lifecycle closure | RANWeave NR / Missing auth |
| **P1** | NR RRC Reject recovery and radio-link-failure recovery are multiprocess verified (isolated 3/3 each) preserving 5GMM/RM/CM, NAS COUNT, security and PDU sessions on the real UE, with the gNB and UE independently detecting RLF and the original session restored via the real user plane. The RLF run also replays genuine old-epoch SRB1/DRB frames through the current association, proves the production UE/gNB reject them by radio epoch, and verifies the restored DRB/SRB with OpenSSL on a fresh K_gNB. AS root retirement and epoch fencing are deterministically verified. RRC establishment failure, RRC release, T3517/T3525 and Service Reject are deterministically verified; T3517 and Service Reject are multiprocess verified. A gNB-side barred-cell RRC-establishment-failure injector and real-core failure campaigns remain open | Bounded lifecycle closure | RANWeave NR / Missing gNB-barred injector & auth |
| **P1** | NR NGAP UE context identity is AMF-association scoped and deterministically verified: RAN-only, AMF-only and paired lookups enforce association ownership, the same numeric AMF UE NGAP ID is isolated per association, AMF UE NGAP ID zero is a valid identifier distinct from the `-1` sentinel, UE/AMF context deletion is idempotent, and the UE Context Release completion barrier sends Release Complete only after both RRC and GTP acknowledgements (stale/duplicate rejected), and a minimal two-AMF association-isolation scenario is multiprocess verified 3/3 (a UE release on the non-owning association is refused while the original UE is unaffected), and duplicate UE Context Release idempotency is multiprocess verified 3/3 (repeated command while pending ignored; late command does not resurrect), and legacy (non-bearer-aware) UE Context Release is multiprocess verified 3/3, and sequential-context isolation is multiprocess verified 3/3 (two sequential real UE lifecycles in one gNB, distinct ids/epochs), and release-during-pending-activity is multiprocess verified 3/3 with a reinforced pending oracle (the relay holds the UE's RRCReconfigurationComplete so the DRB setup transaction stays genuinely pending; strict full-window audit; exactly one Release Complete; production `beginContextRelease` now cancels the in-flight data transaction) and an acceptance-point witness (default-off build `RANWEAVE_NGAP_RELEASE_WITNESS=ON`) with one shared pending predicate applied to the positive scenario (true) and the negative `release-after-setup-failure` control (false, with `case_ok` reported separately); an independent protected user-plane (D10) control and live GTP/RRC index snapshots remain PARTIAL/NOT_OBSERVED; the witness evidence now carries a schema-v4 fail-closed (peer SENT-after-send / RECV UE+sinfo_stream bound to accept, canonical case/slot, single-monotonic-ns window within the hard budget) `setup_anchored` owner-bound anchor, ACK/Complete bound to run+owner-ctx+token+epoch, a strict anchor<accept<ACK<Complete order, a peer's real decoded failed PSI before the send record, a provably finite quiet window, and a batch checker that enforces exactly 3 positive + 1 negative with four unique runs; the shared validator rejects malformed/cross-run/wrong-PSI/truncated-window input and the four packages (3 pos + 1 neg) replay offline with the same code. Literal internal UE-id reuse remains BLOCKED_BY_DESIGN (monotonic allocator), covered by the owner-approved sequential-isolation + deterministic substitute contract. | Isolated WP E closed except owner-approved substitute | RANWeave NR / id-reuse blocked-by-design substitute accepted |
| **P1** | Real full bearer-aware single-session and same-DNN dual-session IPv4 are verified with required UP policy. Broader core policy and distinct-DNN coverage remain open. | Bounded interoperability | RANWeave NR / External core |
| **P2** | Bounded LTE UE/APN-AMBR and MBR plus NR two-QFI aggregate enforcement are implemented. GBR/GFBR minimum service, NR GBR/MFBR, and scheduling remain deferred | Standards compliance limitation | RANWeave LTE + NR |
| **P2** | LTE runtime CLI parity with `nr-cli` absent | Operational usability issue | RANWeave LTE |
| **P2** | NR multi-UE scale (`nr-ue -n`) & failure isolation unverified; post-refactor LTE 512-UE revalidation | Missing regression evidence | RANWeave NR / Missing auth |
| **P3** | `PERF-P1` (1 Gbps, PGW-U 1-core ceiling), `PERF-P2` live revalidation, UE TUN scheduling candidate (`BLOCKED_HOST_CO_TENANCY`) | Performance / Host & Auth blocked | External core / Host |

## Live acceptance gate

The [dual-RAT real-core acceptance record](../operations/dual-rat-real-core-acceptance.md)
tracks applicable real EPC and 5GC gaps independently of the isolated suites.
Use existing authorized profiles for bounded regressions. Close the open
qualification items or record their precise blockers before advancing GBR
scheduling, mobility or performance work. The performance roadmap remains
deferred.

## 2. Candidate work packages

### NR production baseline and independent RAT builds

The deterministic baseline exercises production NR registration, NAS security,
two IPv4 PDU sessions, TUN/N3 traffic and session and UE context release.
The gNB regression suite covers NGAP dispatch, Initial NAS byte preservation,
RRC paging identity and GTP-U lifecycle. CI gates both standalone RAT builds
and runs the NR production profile in coverage and sanitizer configurations.

The [integration record](../operations/nr-deterministic-integration-testing.md)
describes the deterministic profile. The [real-core record](../operations/nr-open5gs-interoperability.md)
covers legacy, SRB-aware and full bearer-aware profiles. CM-IDLE Service
Request/Paging restoration and UE-originated periodic/mobility Registration
Update are multiprocess verified in isolation; real-core triggers remain
authorization-blocked.

### NR Registration Update lifecycle

[The lifecycle record](../protocols/nr-registration-update-lifecycle.md) closes
the production UE NAS path for T3512 periodic updates and TAI-change mobility
updates. It covers current ngKSI/TSC and NAS COUNT, absent/deactivated T3512,
TAI-list refresh, T3511/T3502/T3346 backoff, duplicate suppression and
PDU-session retention. The isolated fixture runs real `nr-gnb`/`nr-ue` Profile
2 processes 3/3 for periodic and mobility and 1/1 for an in-list TAI change.
N2/Xn handover, RRC_INACTIVE and inter-system mobility remain outside this
scope. A shared-core Registration Update trigger still needs separate owner
authorization.

### NR RLC engine foundation

The deterministic engine verifies the supported TM, UM and AM profiles against
TS 38.322 vectors and controlled two-endpoint scenarios. The
[bearer contract](../protocols/nr-rlc-bearer-integration-contract.md) defines
admission, grants, timers, ownership and generation fencing. Profiles 1 and 2
use RLC for production signaling over UDP RLS. Profile 2 also carries
SDAP/PDCP/AM12 data bearers. Profiles 0 and 1 retain raw IPv4 user data.

### LTE bearer modification and interoperability

- The production UE processes `ModifyEpsBearerContextRequest` and the production eNB handles E-RAB Modify. The deterministic suite covers the bounded profile. Real-core AS Security Mode and S1 handover have separate prerequisites.
- **Dependencies**: Deterministic bearer-modify work needs no live EPC; live AS SMC and live S1 handover require separate Open5GS authorization.
- **Evidence available**: The current LTE real EPC IPv4 regression covers simulated Uu, exact bidirectional delivery and Detach. Live bearer modification requires a compatible policy trigger.

### NR PDCP, AS security and bearer integration

The isolated [PDCP engine](../protocols/nr-pdcp-engine.md) and
[AS security foundation](../protocols/nr-as-security-foundation.md) include
independent vectors and verified [PDCP/RLC composition](../protocols/nr-pdcp-rlc-bearer-integration-contract.md).

[Production signaling](../protocols/nr-srb-runtime.md) uses SRB0/RLC TM,
SRB1/PDCP12/AM12 and initial RRC AS activation in the opt-in simulated
profile. The full bearer-aware profile adds [protected IPv4, IPv6 and IPv4v6 with a
  single default SDAP flow](../user-plane/nr-protected-user-plane.md)
  through PDCP12 and RLC AM12.
- **Deferred protocol work** includes status reporting, PDCP discard and
  data recovery, split/duplicated bearers, ROHC, DAPS, mobility and NR MAC.
  Real full-profile data has affirmative UP Security Indication and data-plane
  evidence for the qualified IPv4 topology.

### LTE and NR dual-stack user plane

[Production runtime](../user-plane/dual-rat-ipv6-user-plane.md) exercises
IPv6 and IPv4v6 over IPv4 GTP-U in private namespaces with real TUNs and
protected radio bearers. The deployed EPC also verified both LTE IPv6
profiles. The deployed 5GC IPv6 cases require an N3 RA carrying the
negotiated QFI before live NR dual-stack qualification can close.

### Operational observability, QoS enforcement and multi-RAT control

- **Scope**: QoS beyond the [bounded rate profile](../user-plane/dual-rat-qos-enforcement.md), optional runtime control CLI parity for LTE (`lte-enb`/`lte-ue`), NR multi-UE (`nr-ue -n`) isolation tests.
- **Dependencies** include the production baselines and the relevant bearer features.
- **Test AF**: `tools/test_af/` has an explicitly gated operational mode and deterministic tests. Real Rx/Gx and N5/N7 integration, dedicated-bearer/additional-QFI lifecycles and independent aggregate-rate tests remain `BLOCKED_AUTHORIZATION` pending the consolidated subscriber/AF/PCF proposal; the deployed PCF also needs the `qos_profiles` placement correction before a `qosReference` mapping is effective.

## 3. Deferred performance and scalability work

- **`PERF-P1` (Single-UE 1 Gbps)**: Remains below target (`941.4` Mbps UL / `947.24` Mbps DL on shared EPC legacy path, PGW-U 1-core ceiling; `144.12` / `153.72` Mbps on isolated Uu+PDCP+RLC AM). Deferred pending separate EPC/host authorization.
- **`PERF-P2` (512-UE Scale Revalidation)**: Historical isolated 512-UE acceptance (`5fe0334f`) is preserved; revalidation on modernized tree is deferred pending authorization and quiet host window.
- **UE TUN Scheduling Candidate**: Remains `BLOCKED_HOST_CO_TENANCY`; preserved verbatim in `docs/history/evidence/tun-scheduling-candidate/`. Future re-application will require trivial context reconciliation in `src/lte/ue/app.cpp` (`lte::identity::EncodePlmn`) and `src/lte/CMakeLists.txt` (explicit `tun-platform`/`common-*` target links).
