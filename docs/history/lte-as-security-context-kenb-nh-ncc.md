# LTE AS security context, KeNB/NH derivation and NCC lifecycle

Work order: the AS security context work. Host `morun`. Branch `develop`.
Starting SHA `53d23ff9515266b9feb2e309fbfee008e52ce9ea`.
Commit for this phase: `9cf6a61f7fb5356eb8d5cc2c706a46bb1137e761`,
pushed and verified - run `44476108953` is 5/5 on that exact SHA.

**Engineering: `ACCEPTED` for the key-derivation foundation. Live S1 handover:
still `LIVE_S1_HANDOVER_NO_GO`.**

---

## 1. Executive decision

The LTE Access Stratum key hierarchy of TS 33.401 Annex A now exists as its own
library, is derived from the NAS security context by the message that actually
activated it, is independently verified against a Python HMAC-SHA-256 reference,
and is bound to the UE's lifecycle. Every derivation gate passes.

What did **not** change: no RRC or PDCP security is activated, no AS algorithm is
selected, no target derives a key (there is no PCI or EARFCN-DL in the simulator
runtime), and the live S1AP ingress still refuses to execute a handover. The
phase's own boundary - "make the security foundation genuinely correct before
letting the handover implementation consume it" - is met without pretending the
consumer exists.

---

## 2. Repository starting and final SHA

```text
start   53d23ff9515266b9feb2e309fbfee008e52ce9ea   (origin/develop equal)
commit  9cf6a61f7fb5356eb8d5cc2c706a46bb1137e761   feat: derive the lte access-stratum key hierarchy...
master  4f45e18f80b0684f7d6e29f1fea0f579e9243d68   (frozen, unchanged)
```

Forward-only on `develop`; no amend, rebase, reset or force push. All B3 changes
are present: the history contains `4974da2 feat: give the handover containers
runtime provenance` and the provenance sources are untouched by this phase.

## 3. Baseline preservation

| B3 invariant | State |
|---|---|
| wire-decoded provenance never becomes trusted runtime provenance | unchanged (`handover_runtime_provenance` untouched) |
| UE history from real lifecycle events | unchanged |
| target CGI bound to verified inventory identity and generation | unchanged |
| snapshots built only from owned runtime state | unchanged |
| stale generations cannot authorize | unchanged, and extended to the AS context |
| missing inputs fail closed | unchanged |
| no key material in the provenance snapshot | **still true** - keys live in `lte::security` only |
| legacy `HandoverCommand` API cannot enter the conformant path | unchanged |
| live handover remains fail-closed | unchanged |

`git diff --stat` touches no provenance source.

## 4. Source audit findings

- **UE NAS security context** - `lte::ue::SecurityContext` (`src/lte/ue/types.hpp`)
  holds KASME, CK, IK, KSI, the NAS algorithms and the 32-bit UL/DL COUNTs.
  Security becomes active on the Security Mode Command
  (`src/lte/ue/app.cpp`, header type 3), which sets `ulNasCount = 0`, verifies
  the command's MAC, and then sends the Security Mode Complete through
  `SendProtected`, which advances the counter **after** the send.
- **Cryptography** - the project already has a single 3GPP KDF
  (`crypto::CalculateKdfKey`, `src/lib/crypt/crypt.cpp`) and HMAC-SHA-256
  (`crypto::HmacSha256` -> `hmac_sha256`). No new primitive and no new
  dependency was added; the AS layer wraps the existing KDF.
- **NAS key derivation** - `lte::ue::nas` already derives K_NASint/K_NASenc with
  FC 0x15 and distinguishers 0x01/0x02, so the AS layer's FC 0x15 usage with
  0x03-0x06 follows the same function, not a parallel one.
- **Handover** - `SecurityContext` (IE 40) decodes to
  `nextHopChainingCount` + `nextHopParameter` in `src/lte/enb/codec.{hpp,cpp}`,
  is carried through `HandoverAdmission`, and is refused today only as
  "recognized but not executable".
- **Target radio parameters** - `lte::enb::TargetContext` carries the eNB
  identity, the S1-U address and the supported EPLMN algorithm sets. It carries
  **no PCI and no EARFCN-DL**, and nothing in `src/lte` produces either.

## 5. Security-context architecture

Two contexts, two owners:

| | EPS NAS context (`lte::ue::SecurityContext`) | EPS AS context (`lte::security::AsSecurityContext`) |
|---|---|---|
| owns | KASME, eKSI, NAS algorithms, COUNTs, validity | KeNB, NH, chain position, pending candidate, AS generation |
| created | successful EPS AKA | NAS security activation |
| destroyed | deregistration / fresh AKA | fresh AKA, deregistration, UE destruction |
| survives RRC release | yes | no |

The AS context is `std::optional` in the UE runtime, move-only, and never
copied. It is not a field of `SecurityContext`, so a copy of the NAS context
cannot duplicate key material.

## 6. Exact UL NAS COUNT source

```cpp
const uint32_t securityModeCompleteCount = security.ulNasCount;   // before the send
SendProtected(... EncodeSecurityModeComplete ...);                 // the send advances it
asSecurity.emplace(AsSecurityContext::Create(ueId, security.kasme,
                                             securityModeCompleteCount, ...));
```

The value is the COUNT the Security Mode Complete travelled with, captured at the
call site rather than recomputed by subtraction, and it is passed explicitly into
`Create`. It is 0 in the current flow, which is what TS 33.401 7.2.1 requires
for the first protected uplink message of a new context.

## 7. KDF implementation

`lte::security::Kdf` wraps `crypto::CalculateKdfKey`; `EncodeKdfInput` exposes
`FC || P0 || L0 || ...` with two-byte big-endian lengths so the encoding can be
pinned separately from the digest. Tests check both the encoding and the digest.

## 8-11. Derivation evidence

| Derivation | Formula | Vector |
|---|---|---|
| KeNB | `KDF(KASME, 0x11, UL NAS COUNT)` | COUNT 0 and COUNT 0x00ABCDEF, both pinned |
| NH_1 | `KDF(KASME, 0x12, KeNB)` | pinned |
| NH_2, NH_3 | `KDF(KASME, 0x12, NH_n)` | pinned |
| KeNB* horizontal | `KDF(active KeNB, 0x13, PCI, EARFCN)` | pinned |
| KeNB* vertical | `KDF(NH_n, 0x13, PCI, EARFCN)` | pinned |
| EARFCN-DL 2-byte | 1650 | pinned |
| EARFCN-DL 3-byte | 100000 | pinned |

NCC state: initial KeNB at position 0 (NCC 0); NH_1 at position 1 (NCC 1) derived
eagerly. A vertical handover walks forward to the next position carrying the
received NCC; a horizontal handover derives from the active KeNB and leaves the
chain untouched. The absolute position is kept beside the three-bit value, so the
eighth advance repeats NCC 0 with a different key, and a request naming an earlier
position is realised as the *next* occurrence, never as a stale NH.

## 12-13. Target and UE handling

`DeriveTargetKenbStar(nh, ncc, TargetRadioConfig)` validates a 32-byte non-zero
NH, an NCC in 0-7, and the target's own PCI (0-503) / EARFCN-DL (0-262143), then
derives KeNB* from the MME-provided NH. It never sees KASME.

The target cannot call it in this build: `TargetContext` has no PCI and no
EARFCN-DL, so `TargetRadioConfig::available` is false and the call refuses with
`MISSING_TARGET_RADIO_CONFIG`. No PCI or EARFCN was invented to make a test
pass; the negative case is itself a test.

## 14. UE/target cryptographic equality

The UE walks its own NH chain to NCC 1 and commits; the target derives from the
NH hex the MME would send, plus the same PCI/EARFCN. Both produce
`7860f6d8...5ae4` (pinned). No precomputed KeNB* is shared between the two test
actors - each side starts from its own inputs.

## 15. RRC and UP keys

Annex A.7 with distinguishers 0x03/0x04/0x05/0x06, keyed by KeNB, 128-bit result
= rightmost half. All four are pinned for EEA1/EEA2/EIA1/EIA2 identities.

**Algorithm selection is not guessed.** The simulator has no RRC security mode
procedure, so a runtime context is created with `negotiated == false` and
`DeriveAccessKeys()` refuses (`UNSUPPORTED_ALGORITHM`) rather than copying the
NAS selection into the AS role. K_UPint is implemented and tested because
Annex A.7 defines it; the LTE UE profile here has no relay role and derives none.

## 16. Negative and cross-UE isolation tests

| Test | Result |
|---|---|
| missing / malformed KASME | `MISSING_KASME` |
| COUNT outside 24 bits | `INVALID_UL_NAS_COUNT` |
| missing / short NH | `MISSING_NH` / `INVALID_NH_LENGTH` |
| NCC > 7, PCI > 503, EARFCN > 262143 | `INVALID_NCC` / `INVALID_PCI` / `INVALID_EARFCN_DL` |
| no verified target radio configuration | `MISSING_TARGET_RADIO_CONFIG` |
| algorithm identity > 15 | `INVALID_ALGORITHM_ID` |
| unnegotiated algorithm set | `UNSUPPORTED_ALGORITHM` |
| stale NAS generation | `STALE_NAS_GENERATION` |
| cross-UE context use / replacement | `CROSS_UE_CONTEXT` |
| second candidate before commit | `HANDOVER_ALREADY_PENDING` |
| commit without candidate | `NO_PENDING_HANDOVER` |
| discarded candidate | active key, NCC and chain unchanged |
| repeated NCC after a wrap | next chain position, not the stale NH |

All failures are typed, throw, and leave no partial state.

## 17. Secret-handling review

- Keys live only in `AsSecurityContext` and the NAS context.
- Destruction uses a volatile store loop, on reset, replacement, move-out and
  destruction.
- `Describe()` names the lifecycle state only; a test asserts neither KASME nor
  KeNB hex appears in it, and that the word "kenb" does not.
- Nothing is written to disk, logged, metered or put in a JSON diagnostic.
- The context is move-only, so no accidental copy duplicates key material.

## 18. Capability assessment

| Capability | State |
|---|---|
| `ISOLATED_SIMULATOR_READY` ... `RRC_RUNTIME_INPUT_AVAILABLE` | unchanged |
| `AS_KEY_DERIVATION_READY` | **true** (new) |
| `HANDOVER_SECURITY_READY` | **false** - no AS algorithm selection, no RRC/PDCP activation, no radio move |
| `UE_RADIO_EXECUTION_READY`, `LIVE_HANDOVER_EXECUTION_READY` | false |
| `LIVE_S1_HANDOVER` | `NO_GO` |

The capability count moved from 13 to 14; `test/lte/handover_live_ingress.cpp`
was updated to assert the new capability is available *and* that the execution
prerequisite beside it stays false. The test's meaning is unchanged.

## 19. Build and sanitizer results

| Configuration | Result |
|---|---|
| GCC Release | **882/882** tests passed |
| Clang Release | **882/882** passed |
| ASan + UBSan (Debug) | **882/882** passed |
| Coverage (Debug) | **882/882** passed, 132 `.gcda` files, no checksum conflicts after a clean run |
| New suite | 14 AS-security cases, 168 assertions |

## 20. Four privileged integration results

Each case run individually under `unshare --net` with `ip link set lo up` and
`RANWEAVE_RUN_PRIVILEGED_TUN_TESTS=1`, sentinels checked:

| Case | Sentinels | Result |
|---|---|---|
| LTE mobility restoration | EXECUTED + COMPLETE | 1 passed, 49 assertions |
| Dedicated-bearer multi-round regression | EXECUTED + COMPLETE | 1 passed, 101 assertions |
| an earlier phase connected-mode handover | EXECUTED + COMPLETE | 1 passed, 135 assertions |
| an earlier phase core path migration and source release | EXECUTED + COMPLETE | 1 passed, 142 assertions |

No privileged case was connected to the running Open5GS core.

## 21. Exact-SHA GitHub CI

Workflow run **`44476108953`** (workflow `Test`, event `push`, branch `develop`)
on head SHA `9cf6a61f7fb5356eb8d5cc2c706a46bb1137e761`: **completed successfully**,
2026-11-19T06:58:51Z.

| Job | Conclusion | Started -> finished |
|---|---|---|
| Build and test (gcc) | **success** | 06:58:54Z -> 07:04:02Z |
| Build and test (clang) | **success** | 06:58:54Z -> 07:03:47Z |
| Test (ASan + UBSan) | **success** | 06:58:53Z -> 07:05:26Z |
| Coverage | **success** | 06:58:54Z -> 07:03:11Z |
| Privileged LTE Mobility TUN Integration | **success** | 06:58:53Z -> 07:02:40Z |

The privileged job (id `135396951678`) ran one invocation per skipped case and all
four are individually `success`: the TUN integration, the dedicated-bearer
multi-round integration, the connected-mode handover acceptance, and the core path
migration and source release acceptance.

Remote state after the push: `origin/develop` = `9cf6a61`, `origin/master` still
`4f45e18` (frozen), worktree clean. The run proves the suite, the sanitizer build,
the coverage report and the four privileged cases on the exact SHA that carries
the key hierarchy; it says nothing about real-radio interoperability, and this
report does not claim otherwise.

## 22. Documentation changes

| File | Change |
|---|---|
| `docs/protocols/lte-as-security-context.md` | new: the full design record |
| `AGENTS.md` | new "LTE AS security context" section with the rules a later change must keep |
| `docs/protocols/lte-s1-connected-handover.md` | security-derivation bullet, handover-path limitation, §36 note, capability table |
| `docs/architecture/lte-handover-runtime-provenance.md` | none - nothing in it changed |
| `docs/protocols/lte-open5gs-s1-handover-interoperability.md` | none - nothing in it changed |

Historical LTE handover and performance reports were not modified.

## 23. Remaining limitations

1. **No AS algorithm selection.** The runtime cannot name a selected AS algorithm
   because no RRC security procedure exists; RRC/UP keys are therefore not
   derived at runtime, only in tests.
2. **No target radio parameters.** `TargetContext` has no PCI or EARFCN-DL, so a
   target cannot derive KeNB*; the derivation is proven but unused.
3. **No RRC or PDCP activation.** Nothing protects a real message yet.
4. **`STALE_NH` is unreachable by construction** (the chain invariant makes
   `target < nhIndex` impossible today); it is kept as a guard and documented as
   such rather than presented as a tested path.
5. **No real-radio interoperability evidence**, and none is claimed.

## 24. Live interoperability GO/NO-GO

**NO-GO.** Key derivation being correct does not make a handover executable. The
live ingress continues to classify a Handover Request and refuse it, and
`LIVE_HANDOVER_EXECUTION_READY` is false.

## 25. Final engineering verdict

**`ACCEPTED`** for the AS key-derivation foundation: the hierarchy is
standards-derived, independently verified, securely owned, lifecycle-correct and
fail-closed. Live interoperability remains a separate, unpromising-until-later
decision and is **NO-GO**.

## 26. Recommended next development phase

**the initial AS security work** is NOT STARTED. Where the next phase should go depends on which
gap is taken first, and this phase deliberately does not choose beyond naming
them:

1. **RRC security mode** - select AS algorithms from `UESecurityCapabilities` and
   activate RRC integrity/ciphering, which would let `DeriveAccessKeys` be used
   at runtime;
2. **target cell radio parameters** - give `TargetContext` a verified PCI and
   EARFCN-DL so a target can derive KeNB*;
3. **live execution** - only after both, and after the RRC reconfiguration path
   exists.

Performance work is not part of any of them: PERF-P1 remains
`PERF_P1_SUSTAINED_BELOW_TARGET`, PERF-P2 remains `REAL_512_UE_ACCEPTED`, and
the radio-path discrepancy from the live SGW-U first-burst attribution stays a separate future
investigation.

## 27. Acceptance gate matrix

| Gate | Requirement | Status |
|---|---|---|
| 18FB4-G1 | Repository and baseline verified | PASS - `53d23ff` start, clean, `origin/master` frozen |
| 18FB4-G2 | B3 implementation audited | PASS - section 4; provenance sources untouched |
| 18FB4-G3 | Existing NAS security context identified | PASS - `lte::ue::SecurityContext` |
| 18FB4-G4 | UL NAS COUNT provenance verified | PASS - read at the SMC send site, section 6 |
| 18FB4-G5 | Existing cryptographic primitives audited | PASS - one KDF, one HMAC, no new dependency |
| 18FB4-G6 | Standardized 3GPP KDF implemented/reused | PASS - `lte::security::Kdf` over `crypto::CalculateKdfKey` |
| 18FB4-G7 | Initial KeNB derivation correct | PASS - two pinned COUNT vectors |
| 18FB4-G8 | Initial NH derivation correct | PASS - NH_1 pinned |
| 18FB4-G9 | Subsequent NH chain correct | PASS - NH_2, NH_3, NH_10 pinned |
| 18FB4-G10 | NCC initialization correct | PASS - position 0 / NH_1 at position 1 |
| 18FB4-G11 | NCC lifecycle and wrap-around correct | PASS - eight-step wrap, no backward reuse |
| 18FB4-G12 | Horizontal KeNB* correct | PASS - pinned |
| 18FB4-G13 | Vertical KeNB* correct | PASS - pinned |
| 18FB4-G14 | PCI/EARFCN-DL encoding correct | PASS - two- and three-byte cases, range refusal |
| 18FB4-G15 | Target-eNB SecurityContext validation correct | PASS - NH length/zero, NCC range; radio config required |
| 18FB4-G16 | UE NCC synchronization correct | PASS - forward-only walk, bounded at 7 steps |
| 18FB4-G17 | UE/target KeNB* equality verified | PASS - independent inputs, identical output |
| 18FB4-G18 | KRRCint derivation correct | PASS - EIA2 vector |
| 18FB4-G19 | KRRCenc derivation correct | PASS - EEA2 vector |
| 18FB4-G20 | KUPenc derivation correct | PASS - EEA1 vector |
| 18FB4-G21 | Applicable KUPint derivation verified | PASS - Annex A.7 vector; profile derives none |
| 18FB4-G22 | Independent vectors pinned | PASS - Python hmac/hashlib reference |
| 18FB4-G23 | Negative tests fail closed | PASS - 19 typed refusals |
| 18FB4-G24 | Multi-UE isolation verified | PASS - two contexts, independent chains |
| 18FB4-G25 | Session-generation binding verified | PASS - NAS generation + UE id bound |
| 18FB4-G26 | Secret redaction and destruction verified | PASS - `Describe()` test, volatile wipe |
| 18FB4-G27 | Failed handover leaves active context unchanged | PASS - discard and reject paths |
| 18FB4-G28 | B3 provenance architecture unchanged | PASS - no provenance source touched |
| 18FB4-G29 | Live handover remains NO-GO | PASS - ingress unchanged, capability false |
| 18FB4-G30 | dedicated-bearer regressions pass | PASS - privileged case 2, 101 assertions |
| 18FB4-G31 | an earlier phase through B3 regressions pass | PASS - 157 handover cases + four privileged cases |
| 18FB4-G32 | GCC passes | PASS - 882/882 |
| 18FB4-G33 | Clang passes | PASS - 882/882 |
| 18FB4-G34 | ASan + UBSan passes | PASS - 882/882 |
| 18FB4-G35 | Coverage passes | PASS - 882/882, clean gcov run |
| 18FB4-G36 | Four privileged integration cases pass | PASS - local and in CI |
| 18FB4-G37 | AGENTS.md updated | PASS - new section |
| 18FB4-G38 | Technical documentation complete | PASS - `docs/protocols/lte-as-security-context.md` |
| 18FB4-G39 | No Open5GS or live EPC modification | PASS - no EPC contact of any kind |
| 18FB4-G40 | Exact-SHA five-job CI passes | PASS - run `44476108953`, 5/5 |
| 18FB4-G41 | Final Report completed after CI | PASS - this file, CI section filled after the run |
| 18FB4-G42 | the initial AS security work remains NOT STARTED | PASS |
