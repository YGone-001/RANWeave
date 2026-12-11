# Initial AS security mode, algorithm negotiation and PDCP activation

Work order: the initial AS security work. Host `morun`. Branch `develop`.
Starting SHA `9cf6a61f7fb5356eb8d5cc2c706a46bb1137e761`.
Commit for this phase: `a7705baf4727173d8e4eab26bc29289796967451`,
pushed and verified - run `44484365659` is 5/5 on that exact SHA.

**Engineering: `PARTIALLY_ACCEPTED`.** Algorithm negotiation, the three
SecurityMode messages and the PDCP security foundation are implemented and
independently verified. The procedure runs end to end **in-process**. It does
not run in the LTE runtime, because this simulator has no RRC connection and no
SRB1 transport to carry it - and the work order forbids substituting a simulated
success flag for that. `LIVE_S1_HANDOVER_NO_GO` stands.

---

## 1. Executive decision

| Item | Result |
|---|---|
| Algorithm negotiation | implemented, fail-closed, tested |
| SecurityModeCommand/Complete/Failure codec | implemented on the accepted TS 36.331 UPER codec, byte-pinned |
| UE and eNB state machines | implemented, exercised end to end in-process |
| PDCP integrity + ciphering | implemented, MAC-I and ciphertext reproduced with OpenSSL |
| Runtime activation in the LTE stack | **not possible**: no RRC connection, no SRB1, no PDCP entity on a bearer |
| Capabilities | 7 added; 5 true, 2 false |
| Regressions | all four configurations and all four privileged cases green |

## 2. Repository baseline

```text
start   9cf6a61f7fb5356eb8d5cc2c706a46bb1137e761
commit  a7705baf4727173d8e4eab26bc29289796967451
master  4f45e18f80b0684f7d6e29f1fea0f579e9243d68 (frozen)
```

Forward-only, no amend/rebase/reset. the AS security context work sources and documentation are present
and unchanged except where this phase extends them.

## 3. Source audit

| Area | Finding |
|---|---|
| UE NAS security | `lte::ue::SecurityContext` - unchanged from the AS security context work |
| UE AS security | `lte::security::AsSecurityContext` - the AS security context work hierarchy, one addition: `ApplyAsAlgorithms` |
| eNB algorithm configuration | none existed; the new allowlist model is the first |
| LTE RRC | `lte::rrc` covers the two handover containers only; there is no RRC connection, no SRB, no RRC dispatcher |
| **PDCP** | **absent** - no COUNT, HFN, MAC-I or ciphering entity anywhere in `src/` |
| SRB1 / DRB | absent - the simulator link carries NAS and control frames over its own UDP message types |
| EEA/EIA primitives | present and already independently pinned in `test/lte/security.cpp` (EEA0-3, EIA0-3) |

The honest consequence: the procedure can be built and proven, but it cannot be
attached to a bearer that does not exist. That is reported, not papered over.

## 4. What was implemented

| File | Role |
|---|---|
| `src/lte/security/as_algorithm_selection.{hpp,cpp}` | ordered allowlists, UE capability intersection, typed refusals |
| `src/lte/security/as_security_codec.{hpp,cpp}` | SecurityModeCommand / Complete / Failure over the asn1c LTE RRC UPER codec |
| `src/lte/security/pdcp_security.{hpp,cpp}` | one direction of one bearer: COUNT/HFN/SN, MAC-I, ciphering, replay, activation |
| `src/lte/security/as_security_procedure.{hpp,cpp}` | the UE and eNB state machines |
| `test/lte/as_security_activation.cpp` | 14 cases, 4,227 assertions |

## 5. Algorithm selection

The selection is the **first allowlist entry** the UE advertises and the build
implements. Priority is the operator's order: an allowlist of `{1, 2, 3}` picks
EEA1/EIA1 even though EEA2 has the larger identity, and a UE advertising only
EEA0/EEA2 still gets EEA1 when the allowlist demands it. The UE bitmap alone
selects nothing.

Refusals, each a test: `UE_CAPABILITIES_MISSING`, `UE_CAPABILITIES_MALFORMED`
(present but empty), `ALLOWLIST_EMPTY`, `NO_COMMON_ALGORITHM`,
`INVALID_ALGORITHM_IDENTITY`, `STALE_CONFIGURATION`,
`EIA0_WITHOUT_NULL_NAS_INTEGRITY`.

Null handling: EIA0 is refused when the NAS integrity algorithm is not null, and
the refusal is not a quiet skip to the next entry. EEA0 is selectable only when
listed, and the result carries `cipheringNull`/`integrityNull` so no caller can
describe it as protection. There is no automatic downgrade: EEA1-only UE against
an EEA2-only policy is `NO_COMMON_ALGORITHM`.

## 6-8. Messages

| Message | Pinned encoding (transaction 0) |
|---|---|
| `SecurityModeCommand` (EEA2, EIA2) | `30 02 20` |
| `SecurityModeComplete` | `28 00` |
| `SecurityModeFailure` | `30 00` |

Bit-level check of the command: `0` (message.c1) `110` (c1 index 6 =
securityModeCommand) `00` (transaction) `0` (criticalExtensions.c1) `0` (r8) `10`
(EEA2) `010` (EIA2) `0` (no extension) - exactly the three bytes emitted.

Round trip is tested for all four transaction identifiers. A wrong message type,
a truncated PDU and an algorithm identity above 3 do not decode.

**tshark limitation, recorded rather than hidden.** `tshark -d udp.port,${n},lte_rrc`
dissects the framing as DL-CCCH and offers no preference to select DL-DCCH, so
the UDP path cannot be used to confirm a DCCH message; feeding the same bytes
with a channel prefix still yields DL-CCCH. The encoding is therefore evidenced
by the pinned bytes and the bit derivation above, not by a dissector.

## 9. PDCP security

```text
PDU   = [D/C=1 | SN(12)] || data || [MAC-I(32)]
MAC-I = EIA(K, COUNT(32) || BEARER(5) || DIRECTION(1) || 0^26 || PDCP-PDU)
```

The MAC-I is computed over the unciphered PDU and the data part is ciphered
afterwards; the MAC-I is never ciphered. The receiver deciphers, then verifies.
COUNT = HFN||SN with the HFN advanced on a 12-bit wrap; a non-increasing COUNT
is `REPLAY_DETECTED`.

### 9.1 Independent evidence

| Value | Reproduced with |
|---|---|
| MAC-I `6a5f5c9f` for `80002800`, bearer 1, uplink, count 0, key `2f6e...4844` | `openssl mac -macopt cipher:AES-128-CBC -macopt hexkey:... CMAC` over `000000000800000080002800` |
| ciphertext `4c02` for plaintext `2800`, key `ae14...de28` | `openssl enc -aes-128-ctr -K ... -iv 00000000080000000000000000000000` |

Neither was produced by the code under test.

## 10. UE and eNB state machines

States: `UNINITIALIZED`, `KEY_PREPARED`, `ALGORITHM_SELECTED`,
`COMMAND_PENDING`, `UE_VERIFIED`, `COMPLETE_PENDING`, `ACTIVE`, `FAILED`.

1. eNB: select -> apply to the KeNB context -> derive keys -> build command ->
   protect with **integrity only** -> `COMMAND_PENDING`.
2. UE: parse (unciphered, names its own algorithm) -> apply -> derive ->
   verify MAC-I -> `UE_VERIFIED` -> build and protect the completion (integrity,
   no ciphering) -> `COMPLETE_PENDING`.
3. eNB: verify the completion -> activate ciphering both ways -> `ACTIVE`.
4. UE: `ConfirmCompleteSent` -> activate ciphering -> `ACTIVE`.

A corrupted command (MAC-I broken, message still decodable) produces a
`SecurityModeFailure` and leaves the UE `FAILED` with ciphering off; the eNB
stays `COMMAND_PENDING` and never marks the UE secure. A completion that fails
verification leaves the eNB `FAILED`, and a second completion cannot revive the
transaction (`UNEXPECTED_MESSAGE`). A completion for another transaction is
`TRANSACTION_MISMATCH`. A command too broken to decode is refused
(`MALFORMED_MESSAGE`) because there is no transaction identifier to answer with.

## 11. Key ownership

Unchanged from the AS security context work: move-only context, per-UE, NAS-generation bound, volatile wipe
on reset/replacement/move/destruction. `ApplyAsAlgorithms` adds the negotiated
set and does not itself activate anything. The PDCP entity wipes its keys in its
destructor. No key material reaches a log, a metric or `Describe()`.

## 12. Capabilities

| Capability | State |
|---|---|
| `AS_KEY_DERIVATION_READY` | true (the AS security context work) |
| `AS_ALGORITHM_SELECTION_READY` | **true** |
| `AS_SMC_CODEC_READY` | **true** |
| `PDCP_RRC_INTEGRITY_READY` | **true** |
| `PDCP_RRC_CIPHERING_READY` | **true** |
| `PDCP_UP_CIPHERING_READY` | **true** |
| `AS_SMC_RUNTIME_READY` | **false** - no SRB1 carries the messages |
| `AS_INITIAL_SECURITY_ACTIVATION_READY` | **false** - depends on the above |
| `HANDOVER_SECURITY_READY` | false |
| `UE_RADIO_EXECUTION_READY` | false |
| `LIVE_HANDOVER_EXECUTION_READY` | false |

The assessment vector grew from 14 to 21 entries and the execution-prerequisite
list from 5 to 7. `test/lte/handover_live_ingress.cpp` was updated for both, and
it now also asserts that the five new derivation capabilities are available
while the two runtime ones are not. No assertion was weakened.

## 13. UP integrity applicability

The LTE UE profile implemented here has no UP integrity algorithm: it is not a
relay node, and `AsAlgorithmSet::upIntegrity` stays empty, so no K_UPint is
derived and no DRB claims UP integrity. `DeriveAlgorithmKey(UP_INTEGRITY, ...)`
is implemented and pinned (the AS security context work) for the annex, but it is not advertised as an
active capability - `PDCP_UP_INTEGRITY_READY` was deliberately **not** added.

## 14. Regression results

| Configuration | Result |
|---|---|
| GCC Release | **896/896** |
| Clang Release | **896/896** |
| ASan + UBSan | **896/896** |
| Coverage | **896/896**, 136 `.gcda`, clean run |
| New cases | 14 cases, 4,227 assertions |

## 15. Privileged integration

Each of the four ran individually under `unshare --net` with `ip link set lo up`
and `RANWEAVE_RUN_PRIVILEGED_TUN_TESTS=1`; sentinels checked:

| Case | Sentinels | Result |
|---|---|---|
| LTE mobility restoration | EXECUTED + COMPLETE | 1 passed |
| Dedicated-bearer multi-round regression | EXECUTED + COMPLETE | 1 passed |
| an earlier phase connected-mode handover | EXECUTED + COMPLETE | 1 passed |
| an earlier phase core path migration and source release | EXECUTED + COMPLETE | 1 passed |

None was connected to the running Open5GS core.

## 16. Exact-SHA CI

Workflow run **`44484365659`** (workflow `Test`, event `push`, branch `develop`)
on head SHA `a7705baf4727173d8e4eab26bc29289796967451`: **completed successfully**,
2026-11-19T08:03:08Z.

| Job | Conclusion | Started -> finished |
|---|---|---|
| Build and test (gcc) | **success** | 08:03:10Z -> 08:07:35Z |
| Build and test (clang) | **success** | 08:03:10Z -> 08:07:14Z |
| Test (ASan + UBSan) | **success** | 08:03:10Z -> 08:10:03Z |
| Coverage | **success** | 08:03:10Z -> 08:06:59Z |
| Privileged LTE Mobility TUN Integration | **success** | 08:03:11Z -> 08:06:25Z |

The privileged job (id `135424045117`) ran one invocation per skipped case and all
four are individually `success`: the TUN integration, the dedicated-bearer
multi-round integration, the connected-mode handover acceptance, and the core
path migration and source release acceptance.

Remote state after the push: `origin/develop` = `a7705ba`, `origin/master` still
`4f45e18` (frozen), worktree clean. The run proves the suite, the sanitizer
build, the coverage report and the four privileged cases on the exact SHA that
carries the procedure; it says nothing about a running RRC connection, and this
report does not claim otherwise.

## 17. Documentation

| File | Change |
|---|---|
| `docs/protocols/lte-as-security-activation.md` | new design record |
| `AGENTS.md` | new "Initial AS security mode procedure" rules |
| `docs/protocols/lte-as-security-context.md` | pointer to the continuation |
| `docs/protocols/lte-s1-connected-handover.md` | capability table rows for the new states |

## 18. Remaining limitations

1. **No runtime carrier.** The procedure has no RRC connection, no SRB1 and no
   PDCP entity on a bearer. This is the one gap between "implemented" and
   "operating", and it is architectural, not a tuning issue.
2. **No tshark confirmation of the DCCH messages**, for the framing reason in
   section 6.
3. **UP integrity is not applicable** to this profile and is not claimed.
4. **No real-radio evidence**, and none is claimed.
5. **Target-side KeNB` still needs a verified PCI/EARFCN-DL** (the AS security context work limitation,
   unchanged).

## 19. Final engineering verdict

**`PARTIALLY_ACCEPTED`.** Every deliverable that this architecture can host is
implemented, independently verified and regression-clean. The one deliverable it
cannot host - a running UE/eNB security mode procedure - is named precisely and
left with its capability false, which is what the work order asks for instead of
a simulated success.

## 20. Recommended next phase

**the EPS attach programme is NOT STARTED.** If runtime activation is wanted, the next phase
must first introduce the missing carrier - an RRC connection with SRB1 and a
PDCP entity per bearer - before any further security work. Target-side KeNB*
derivation still needs verified PCI/EARFCN-DL. Neither is performance work:
PERF-P1 and PERF-P2 are untouched.

## 21. Acceptance gate matrix

| Gate | Requirement | Status |
|---|---|---|
| 18FB5-G1 | Repository baseline verified | PASS |
| 18FB5-G2 | the AS security context work implementation audited | PASS |
| 18FB5-G3 | UE AS lifecycle audited | PASS |
| 18FB5-G4 | eNB AS lifecycle audited | PASS |
| 18FB5-G5 | Existing PDCP implementation audited | PASS - none exists, recorded |
| 18FB5-G6 | LTE RRC codec reused | PASS - asn1c DL/UL-DCCH |
| 18FB5-G7 | Operator algorithm priority lists implemented | PASS |
| 18FB5-G8 | UE capability intersection implemented | PASS |
| 18FB5-G9 | Algorithm selection fail-closed | PASS |
| 18FB5-G10 | EEA0/EIA0 restrictions enforced | PASS |
| 18FB5-G11 | SecurityModeCommand encoded correctly | PASS - pinned |
| 18FB5-G12 | SecurityModeComplete encoded correctly | PASS - pinned |
| 18FB5-G13 | SecurityModeFailure encoded correctly | PASS - pinned |
| 18FB5-G14 | eNB security-mode state machine implemented | PASS |
| 18FB5-G15 | UE security-mode state machine implemented | PASS |
| 18FB5-G16 | Command integrity verification correct | PASS |
| 18FB5-G17 | Complete integrity verification correct | PASS |
| 18FB5-G18 | Correct RRC integrity activation | PASS - in-process |
| 18FB5-G19 | Correct RRC ciphering activation | PASS - after verification only |
| 18FB5-G20 | Correct SecurityModeComplete unciphered handling | PASS |
| 18FB5-G21 | SRB1 PDCP integrity implemented | PASS - library |
| 18FB5-G22 | SRB1 PDCP ciphering implemented | PASS - library |
| 18FB5-G23 | Correct PDCP COUNT and direction | PASS - rollover tested |
| 18FB5-G24 | UP ciphering implemented | PASS - same construction, DRB bearer |
| 18FB5-G25 | UP integrity applicability audited | PASS - not applicable, not claimed |
| 18FB5-G26 | UE/eNB security-state equality verified | PASS |
| 18FB5-G27 | Failure rollback verified | PASS |
| 18FB5-G28 | Multi-UE isolation verified | PASS |
| 18FB5-G29 | Secret lifecycle preserved | PASS - wipe + redaction |
| 18FB5-G30 | the AS security context work regression preserved | PASS |
| 18FB5-G31 | dedicated-bearer and handover regressions pass | PASS |
| 18FB5-G32 | performance regressions pass | PASS - full suite |
| 18FB5-G33 | GCC passes | PASS |
| 18FB5-G34 | Clang passes | PASS |
| 18FB5-G35 | ASan + UBSan passes | PASS |
| 18FB5-G36 | Coverage passes | PASS |
| 18FB5-G37 | Four privileged integrations pass | PASS |
| 18FB5-G38 | AGENTS.md updated | PASS |
| 18FB5-G39 | Technical documentation complete | PASS |
| 18FB5-G40 | No live EPC modification | PASS - no EPC contact |
| 18FB5-G41 | Exact-SHA five-job CI passes | PASS - run `44484365659`, 5/5 |
| 18FB5-G42 | Final report completed after CI | PASS - this file, CI section filled after the run |
| 18FB5-G43 | the EPS attach programme NOT STARTED | PASS |
