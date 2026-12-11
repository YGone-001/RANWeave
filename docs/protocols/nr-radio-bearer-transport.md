# Simulated NR radio bearer transport

Legacy NR configuration keeps existing RLS wire format. The bearer-aware
profile is enabled independently in both the UE and gNB YAML files.

```yaml
rlsBearerAware: true
```

With both opt-in fields omitted or false the radio profile is legacy.
A bearer-aware heartbeat and its acknowledgement append one profile octet
with value 1. Legacy messages keep their original length. Unknown profiles
and peer-profile mismatches stop association, with a diagnostic at reception.
The simulator never negotiates a fallback to raw dedicated RRC.

## Dedicated transport

The existing RLS PDU-transmission envelope uses a new type, BEARER (3).
Its usual payload selector and PDU ID are zero. RLS transmission ACK never
applies to these frames. A dedicated bearer header contains the following
fields in network byte order.

| Field | Width | Accepted values |
|---|---:|---|
| Profile | 1 octet | 1 |
| Direction | 1 octet | UL 0, DL 1 |
| Signaling bearer | 1 octet | SRB0 0, SRB1 1 |
| Simulated logical channel | 1 octet | SRB0 CCCH 0, SRB1 DCCH 1 |
| Bearer epoch | 8 octets | Nonzero number scoped to the UE STI association |
| RLC extent | 2 octets | 1 through 1024, exactly matching the remaining bytes |

The UDP tasks admit frames only for associated endpoints. In bearer-aware
mode the gNB pins the heartbeat association to its source address and port,
and the UE checks the configured search endpoint and cell STI. The first
valid SRB0 RRCSetupRequest supplies the UE-originated epoch. The gNB echoes
it in SRB0 and binds SRB1 to the same epoch. Replacing a bearer under the same
STI requires a newer epoch. A retired epoch is remembered until that STI
association disappears. PDCP and RLC sequence numbers cannot identify an
old radio connection.

MIB, SIB1 and Paging keep the broadcast/paging RLS transport. Only the gNB
originates those channels. Dedicated CCCH/DCCH of an aware peer enters the
RLC decoder. A raw dedicated PDU is rejected. Legacy and profile 1 carry
IPv4 in the existing DATA type with PSI and N3 GTP-U. Profile 2 uses
protected DRB frames and rejects raw user DATA.

The test-only loopback relay lives in `tools/nr_fixture_bearer.py` and is
started only in a new harness-owned network namespace. Production
executables have no relay dependency or fault option.

## Full bearer-aware data transport

Set `rlsFullBearer: true` on both peers to advertise profile 2. The existing
profile-1 SRB envelope is used for CCCH/DCCH in profile 2. DRB envelopes have
version 2, direction, DRB and LCID octets, an eight-octet epoch, a four-octet
generation and a two-octet extent. The following bytes are one complete RLC
PDU. The RRC bearer checks all binding fields before consuming any RLC state.
The test relay validates received production bytes in both directions.
See the [DRB runtime](nr-drb-runtime.md).
