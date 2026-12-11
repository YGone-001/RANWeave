# LTE PDCP SRB/DRB profile conformance correction

Work order: the PDCP profile correction. Host `morun`. Branch `develop`.
Starting SHA `a7705baf4727173d8e4eab26bc29289796967451`.
Commit for this phase: c5e5cd5794169481a44ac928f3561fc9978538e1, pushed and
verified - run 44494355652 is 5/5 on that exact SHA.

**Engineering: `ACCEPTED` for the correction.** The initial AS security work PDCP foundation now
represents LTE SRB and DRB by their actual normative formats, the BEARER input
follows the RB-identity mapping, and the algorithm-selection contradiction in the
the initial AS security work prose is resolved. Runtime availability is unchanged and still absent: there
is no RRC connection, no SRB1 transport and no PDCP entity on a bearer.

---

## 1. Executive decision

| Item | Result |
|---|---|
| SRB profile | one-octet 5-bit-SN header, no D/C, MAC-I always present and **ciphered** |
| DRB profile | two-octet D/C + 12-bit-SN header, **no MAC-I**, data-only ciphering |
| BEARER input | RB identity minus one; SRB1 = 0 |
| Algorithm selection | already intersection-correct; the initial AS security work *prose* was wrong and is corrected |
| UP integrity | claim corrected: no capability information exists, stays false |
| Independent vectors | SRB UL/DL and DRB recomputed with OpenSSL; two of my own vector errors were caught |
| Regressions | 899/899 in all four configurations; four privileged cases green |

## 2. Repository baseline

```text
start   a7705baf4727173d8e4eab26bc29289796967451
commit  c5e5cd5794169481a44ac928f3561fc9978538e1
master  4f45e18f80b0684f7d6e29f1fea0f579e9243d68 (frozen)
```

Forward-only; no amend, rebase, reset or force push. the AS security context work and the initial AS security work sources are
present and preserved.

## 3. Source-to-standard discrepancy table

| # | the initial AS security work source behaviour | TS 36.323 R18 | Correction |
|---|---|---|---|
| 1 | one 12-bit D/C header for every bearer | 6.2.2 SRB: 1 octet, 5-bit SN, three reserved bits, **no D/C** | separate `PdcpProfile::SRB` |
| 2 | 12-bit COUNT for SRB | 6.3.2/6.3.5 SRB: SN 5 bits, HFN 27 | profile-specific SN/HFN |
| 3 | MAC-I left in the clear | 6.2.2: MAC-I is ciphered with the data | cipher data **and** MAC-I |
| 4 | DRB PDU carried a MAC-I when integrity was configured | 6.2.3 ordinary UE DRB has no MAC-I | DRB refuses an integrity algorithm (`UNSUPPORTED_PROFILE`) |
| 5 | BEARER passed as 1 for SRB1 | 6.3.5 / 33.401 5.1.3.2: BEARER = RB identity - 1 | `RadioBearerIdentity` + `BearerField()` |
| 6 | reserved bits not checked | header rules reject them | `MALFORMED_HEADER` on any reserved bit |
| 7 | report claimed EEA1 selectable when the UE lacked it | selection is an intersection | implementation was right; the prose is corrected |

## 4. SRB profile

```text
header = [reserved 3 bits = 0][SN 5 bits]                 1 octet, no D/C
PDU    = header || data || MAC-I(32)
MAC-I  = EIA(K, COUNT || BEARER || DIRECTION || 0^26 || header||data)
```

* MAC-I present even when integrity is inactive (zero, and still ciphered).
* Ciphering covers `data || MAC-I`; the header stays clear.
* Receiver: clear header -> COUNT -> decipher data and MAC-I -> recompute MAC-I
  over the clear header and recovered data -> deliver only on success.
* Reserved bits set -> `MALFORMED_HEADER`; the PDU is discarded and no state
  advances.

## 5. DRB profile

```text
header = [D/C = 1][reserved 3 bits = 0][SN 12 bits]        2 octets
PDU    = header || data
```

* No MAC-I; `Create` with an integrity algorithm is `UNSUPPORTED_PROFILE`.
* Ciphering over the data field only.
* Unsupported SN lengths are refused rather than half-implemented; only the
  12-bit profile is claimed.

## 6. Bearer identity

| RB | identity | BEARER field |
|---|---:|---:|
| SRB1 | 1 | **0** |
| SRB2 | 2 | 1 |
| DRB 3 | 3 | 2 |

`RadioBearerIdentity::BearerField()` is the only conversion, and the SRB profile
refuses a DRB identity (and vice versa) at construction.

## 7. Independent vectors

All values below were produced with OpenSSL from the TS 33.401 inputs; none by
the code under test.

| Vector | Input | Expected | Verified |
|---|---|---|---|
| SRB1 UL MAC-I | COUNT 0, BEARER 0, DIR 0, PDU `00 2800` | `7527c93b` | CMAC over `00000000 00 000000 002800` |
| SRB1 UL PDU | data+MAC-I ciphered | `00 2b39107a6b9d` | AES-128-CTR, IV octet `00` |
| SRB1 DL MAC-I | DIR 1 | `c159e70a` | CMAC over `00000000 04 000000 002800` |
| SRB1 DL PDU | data+MAC-I ciphered | `00 803d834dcc49` | AES-128-CTR, IV octet `04` |
| DRB UL ciphertext | BEARER 2, DIR 0, data `2800` | `f81f` | AES-128-CTR, IV octet `10` |

The IV octet is `(BEARER << 3) | (DIRECTION << 2)`. **Two errors of mine were
caught by insisting on independent values**: I first used `0x02` for BEARER 2
(instead of `0x10`, which is BEARER 2 shifted into the 5-bit field), and I first
computed the downlink ciphertext with the uplink MAC-I. Both vectors in the initial AS security work
material were wrong for those reasons; both are corrected here.

## 8. Algorithm selection

The implementation was already an intersection: `Advertises(ueBitmap, identity)`
is checked before anything else, so an algorithm absent from the UE capability is
never selected. The initial AS security work report's sentence "a UE advertising only EEA0/EEA2 still
gets EEA1 when the allowlist demands it" was therefore false, and section 7.1's
expected results are now explicit tests:

* UE {EEA0, EEA2} against allowlist {1,2,3} -> **EEA2**;
* policy {1} against that UE -> `NO_COMMON_ALGORITHM`;
* UE advertising everything -> the first allowlist entry, whatever its number;
* empty allowlist, empty bitmap, stale generation, identity > 15 -> typed refusals.

EEA0/EIA0 policy, the NAS-integrity restriction and the explicit null
classification are unchanged and still tested.

## 9. UP integrity audit

the initial AS security work justified having no K_UPint with "this profile is not a Relay Node". That is
insufficient under TS 36.331 R18, which also carries a UE capability for
user-plane integrity protection.

Audit finding: the simulator has **no capability information at all**. The UE's
`networkCapability` is a two-octet NAS algorithm bitmap, not a
`UE-EUTRA-Capability`, and nothing in `src/lte` models user-plane integrity or
relay-node operation. The profile is therefore case (3) - no information - and
cannot claim UP integrity.

Consequences: `upIntegrity` stays empty, no K_UPint is derived at runtime, no
DRB accepts an integrity algorithm, and `PDCP_UP_INTEGRITY_READY` remains
**false** with the missing input named (a `UE-EUTRA-Capability`-derived UP
integrity indication).

## 10. Security mode procedure

Unchanged in structure, corrected in carrier: the command now travels on an SRB1
PDU (1-octet header, 3-byte message, 4-byte MAC-I), which the tests assert. The
protection boundary is unchanged and re-verified: command integrity-only,
completion integrity-only and unciphered, ciphering only after verification,
failed transaction leaves the previous configuration.

`ExtractPdcpPayload` is profile-aware, so the UE still parses the command before
it can verify it.

## 11. Regression results

| Configuration | Result |
|---|---|
| GCC Release | **899/899** |
| Clang Release | **899/899** |
| ASan + UBSan | **899/899** |
| Coverage | **899/899**, clean gcov run |
| New/updated cases | 17 cases, 4,271 assertions |

## 12. Privileged integration

| Case | Sentinels | Result |
|---|---|---|
| LTE mobility restoration | EXECUTED + COMPLETE | 1 passed |
| Dedicated-bearer multi-round regression | EXECUTED + COMPLETE | 1 passed |
| an earlier phase connected-mode handover | EXECUTED + COMPLETE | 1 passed |
| an earlier phase core path migration and source release | EXECUTED + COMPLETE | 1 passed |

All four ran individually under `unshare --net` with `lo` up; none touched the
running core.

## 13. Exact-SHA CI

Workflow run **44494355652** (workflow Test, event push, branch develop) on head
SHA **c5e5cd5794169481a44ac928f3561fc9978538e1**: **completed successfully**,
2026-11-19T09:13:00Z.

| Job | Conclusion | Started -> finished |
|---|---|---|
| Build and test (gcc) | **success** | 09:13:02Z -> 09:17:26Z |
| Build and test (clang) | **success** | 09:13:02Z -> 09:17:02Z |
| Test (ASan + UBSan) | **success** | 09:13:02Z -> 09:20:23Z |
| Coverage | **success** | 09:13:02Z -> 09:16:09Z |
| Privileged LTE Mobility TUN Integration | **success** | 09:13:03Z -> 09:16:37Z |

The privileged job (id 135457652376) ran one invocation per skipped case and all
four are individually success: the TUN integration, the dedicated-bearer
multi-round integration, the connected-mode handover acceptance, and the core
path migration and source release acceptance.

Remote state after the push: origin/develop = c5e5cd5, origin/master still
4f45e18 (frozen), worktree clean. The run proves the corrected profiles and
everything built on them pass on the exact SHA; it says nothing about a running
RRC connection, which does not exist.

## 14. Documentation

| File | Change |
|---|---|
| `docs/protocols/lte-as-security-activation.md` | rewritten PDCP section: two profiles, bearer mapping, corrected vectors, UP integrity audit |
| `AGENTS.md` | PDCP rules replaced with the two-profile ones, MAC-I ciphering, BEARER mapping, UP integrity |
| `docs/protocols/lte-as-security-context.md` | unchanged - the key hierarchy did not change |

The historical the initial AS security work report was **not** rewritten. Its two incorrect statements
(the EEA1 example and "the MAC-I is never ciphered") are identified here and
resolved in code and documentation.

## 15. Remaining limitations

1. **No runtime carrier** - unchanged from the initial AS security work: no RRC connection, no SRB1.
2. **Only the 12-bit DRB profile** is implemented; 7/15/18-bit SNs are refused.
3. **No UP integrity capability input** exists to model.
4. **No real-radio evidence**, and none is claimed.

## 16. Final engineering verdict

**`ACCEPTED`** for the correction. Every discrepancy in section 3 is fixed in
code, covered by a test, and validated against an independent computation. The
runtime gaps are the same ones the initial AS security work named, and they are still named rather than
flag-flipped.

## 17. Recommended next phase

**the EPS attach programme remains NOT STARTED.** The next phase, if any, is the runtime
carrier (RRC connection, SRB1, PDCP entities on bearers), which this correction
was required to precede.

## 18. Acceptance gate matrix

| Gate | Requirement | Status |
|---|---|---|
| B5R1-G1 | Repository baseline verified | PASS |
| B5R1-G2 | Actual the initial AS security work PDCP implementation audited | PASS - section 3 |
| B5R1-G3 | Source/spec discrepancy table produced | PASS - 7 rows |
| B5R1-G4 | SRB 5-bit SN profile implemented | PASS |
| B5R1-G5 | SRB header contains no D/C | PASS |
| B5R1-G6 | SRB MAC-I placement correct | PASS |
| B5R1-G7 | SRB integrity input correct | PASS |
| B5R1-G8 | SRB MAC-I ciphering correct | PASS |
| B5R1-G9 | SRB header remains unciphered | PASS |
| B5R1-G10 | SRB COUNT/HFN correct | PASS - 5-bit rollover tested |
| B5R1-G11 | DRB 12-bit SN profile correct | PASS |
| B5R1-G12 | DRB D/C and header correct | PASS |
| B5R1-G13 | Ordinary DRB contains no MAC-I | PASS - integrity refused |
| B5R1-G14 | DRB data-only ciphering correct | PASS |
| B5R1-G15 | DRB COUNT/HFN correct | PASS - 12-bit rollover tested |
| B5R1-G16 | SRB/DRB profile separation verified | PASS |
| B5R1-G17 | BEARER mapping correct | PASS |
| B5R1-G18 | SRB1 BEARER value independently verified | PASS - BEARER 0, vector recomputed |
| B5R1-G19 | UL/DL direction correct | PASS - distinct vectors both ways |
| B5R1-G20 | Algorithm intersection corrected | PASS |
| B5R1-G21 | Contradictory the initial AS security work algorithm example resolved | PASS - prose corrected, tests added |
| B5R1-G22 | EEA0/EIA0 restrictions preserved | PASS |
| B5R1-G23 | UP integrity capability audit complete | PASS - no information exists |
| B5R1-G24 | Independent EEA/EIA vectors pass | PASS - OpenSSL |
| B5R1-G25 | Independent SRB PDCP vectors pass | PASS |
| B5R1-G26 | Independent DRB PDCP vectors pass | PASS |
| B5R1-G27 | SecurityMode protection boundary verified | PASS |
| B5R1-G28 | Multi-UE isolation passes | PASS |
| B5R1-G29 | the AS security context work key lifecycle preserved | PASS |
| B5R1-G30 | the initial AS security work algorithm/state-machine regressions pass | PASS |
| B5R1-G31 | Historical regression suites pass | PASS - 899/899 |
| B5R1-G32 | GCC passes | PASS |
| B5R1-G33 | Clang passes | PASS |
| B5R1-G34 | ASan + UBSan passes | PASS |
| B5R1-G35 | Coverage passes | PASS |
| B5R1-G36 | Four privileged integration cases pass | PASS |
| B5R1-G37 | Documentation corrected | PASS |
| B5R1-G38 | No live EPC modification | PASS |
| B5R1-G39 | Exact-SHA CI 5/5 passes | PASS - run 44494355652, 5/5 |
| B5R1-G40 | Final correction report completed | PASS - this file |
| B5R1-G41 | the EPS attach programme remains NOT STARTED | PASS |
