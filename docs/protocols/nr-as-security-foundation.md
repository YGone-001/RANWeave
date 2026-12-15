# NR access stratum security foundation

`nr-security` implements initial 3GPP-access key derivation and byte-aligned
NEA2/NIA2 for an isolated Uu bearer. It uses the existing common HMAC-SHA-256,
AES-CTR and AES-CMAC primitives. Support for NEA1/NIA1 and NEA3/NIA3 requires
independent NR vectors; their identifiers are rejected. The profile permits
explicitly absent ciphering or integrity where supported by the bearer.
Active NEA0/NIA0 and implicit fallback are outside the profile.

## Normative references

| Official Release 18 edition | Applicable basis |
|---|---|
| [TS 33.501 V18.8.0](https://www.etsi.org/deliver/etsi_ts/133500_133599/133501/18.08.00_60/ts_133501v180800p.pdf) | §6.2.3.1 key hierarchy; §§6.7 and 6.8 initial AS and connection security; Annex A.8/A.9 KDF; Annex D.2/D.3 AES and algorithm inputs |
| [TS 24.501 V18.8.0](https://www.etsi.org/deliver/etsi_ts/124500_124599/124501/18.08.00_60/ts_124501v180800p.pdf) | §4.4.3 5G NAS COUNT and §5.4.2 NAS security mode control |
| [TS 38.413 V18.4.0](https://www.etsi.org/deliver/etsi_ts/138400_138499/138413/18.04.00_60/ts_138413v180400p.pdf) | §8.3.1 Initial Context Setup and the mandatory Security Key IE in §9.2.2.1 |
| [TS 38.331 V18.4.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138331/18.04.00_60/ts_138331v180400p.pdf) | §5.3.4 initial AS security activation and §6.3.2 bearer/security configuration |
| [TS 33.401 V18.0.0](https://www.etsi.org/deliver/etsi_ts/133400_133499/133401/18.00.00_60/ts_133401v180000p.pdf) | Annex C.1.1 and C.2.2 published AES algorithm vectors, mapped by TS 33.501 Annex D |

## Key hierarchy and security input

K_gNB uses the 256-bit K_AMF and S = `6e || UL NAS COUNT (4 octets) || 0004 ||
01 || 0001`. The 24-bit NAS COUNT is zero-extended, in network byte order.
`01` is the 3GPP access distinguisher. Annex A.9 assigns `02` to other access
keys, and the K_gNB API rejects it. The four algorithm-specific keys take the
low 128 bits of the KDF from K_gNB with `69 || purpose || 0001 || 02 || 0001`.
Purposes `03`, `04`, `05`, `06` select RRC encryption, RRC integrity, UP
encryption and UP integrity respectively. The profile selects algorithm ID 2.

The security prefix is 32-bit big-endian PDCP COUNT, five bits of RRC radio
bearer identity minus one, direction (0 UL, 1 DL), then 26 zero bits. NIA2
computes AES-CMAC over the prefix and the complete clear header and SDU and
uses its first four bytes. NEA2 takes a 128-bit initial AES counter consisting
of the prefix and 64 zeros. PDCP leaves the header outside the ciphered span
and includes MAC-I. RRC and UP have separate purpose-validated key domains,
even when their radio bearer number is the same.

## Activation and lifetime

The UE NAS owner must select the applicable K_AMF and UL NAS COUNT from the
procedure. For example, a new NAS SMC before initial AS SMC uses the related
NAS Security Mode Complete COUNT. A protected Registration Request for
reactivation may supply its own count when no intervening NAS SMC applies.
The UE implementation under `src/nr/ue/nas/mm/security.cpp` already handles
NAS keys and NAS security mode; it hands only K_gNB (never the NAS keys or NAS
security mode) to the AS layers. The gNB receives K_gNB via the NGAP Initial
Context Setup Security Key IE. The deterministic peer provides the IE. The gNB
does hand that key into a production AS bearer: `GnbRrcTask::startSecurity`
(`src/nr/gnb/rrc/bearer.cpp`) moves it into the move-only `Radio::initialKey`
(`AsKey`) and derives K_RRCint to seal the SecurityModeCommand; on the verified
SecurityModeComplete, `receiveSrb1` promotes the directional K_RRCenc/K_RRCint
SRB1 contexts and, in Profile 2, `UpKeys::establish` derives K_UPenc/K_UPint for
the DRBs, after which the initial root is cleared. The UE mirrors this through
`m_initialAsKey` and `UeRrcTask::receiveSrb1` (`src/nr/ue/rrc/bearer.cpp`). The
gNB does not need K_AMF and PDCP receives only the two applicable algorithm keys.
The retirement and radio-epoch lifecycle around these keys is documented in
[nr-as-security-retirement-and-radio-epoch.md](nr-as-security-retirement-and-radio-epoch.md).

The bearer context fixes the generation, RRC identity, direction, selected
algorithms and per-function activation when imported. It validates the domain
of each key and independently tests ciphering and integrity enablement.
The isolated SRB accepts explicit inactive, integrity-only and
cipher-plus-integrity configurations. There is no in-place midstream security
promotion API. On move the old context is invalidated, and on release or
destruction the context overwrites the two key arrays. Local copies passed to
the byte-oriented adapters are also overwritten. Upstream owners remain
responsible for their own key material and lifetimes. The engine emits no
security keys or credentials.

Production RRC must decode an unciphered SecurityModeCommand to discover the
algorithms and verify the integrity of that command using the selected
security context before accepting it. SecurityModeComplete is integrity
protected and unciphered in the uplink. Subsequent ciphering and integrity
follow the successful procedure and direction-specific PDCP boundary.
Synthetic per-function activation tests do not execute any RRC security
message. NH, NCC, mobility key derivation, key refresh and same-key COUNT
continuation require their respective procedure and owner before production
use.

## Vector evidence

`nr/security/kdf:*` records exact Python HMAC-SHA-256 expectations for
synthetic K_AMF bytes 00–1f with UL NAS COUNT `00a1b2c3` and zero. It verifies
K_gNB and all four 128-bit keys. `nr/security/adapters:*` checks the first 248
whole bits of TS 33.401 C.1.1 (253-bit AES-CTR vector) and the complete
64-bit C.2.2 AES-CMAC message. Python serialization and OpenSSL CTR/CMAC
independently produce the complete PDCP vectors in `nr/pdcp/entity:*`.
The vectors cover both directions, SRB and DRB key domains, RB 32 and the
32-bit COUNT limit. Protected negative cases vary both keys, direction,
bearer ID, COUNT, header, payload, MAC-I and length. The cipher-only vector
intentionally shows that modified data can be delivered without integrity.

## Production user-plane key ownership

The full bearer-aware RRC owners derive K_UPenc and K_UPint after
authenticated initial AS activation. NAS provides K_gNB to UE RRC, and
NGAP provides K_gNB to gNB RRC. Further user-plane setup passes typed
identities, with no root key or credential in SDAP, RLS, GTP or NAS
exchange messages. Each DRB owns two directional PDCP contexts. The RRC
context retires each used DRB ID for the lifetime of its K_gNB, and
destroys the derived keys on release. See the [DRB runtime](nr-drb-runtime.md).
