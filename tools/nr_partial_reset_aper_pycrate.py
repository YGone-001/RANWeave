#!/usr/bin/env python3
"""Independent NGAP APER reference for the Partial NG Reset gate, built on Pycrate.

This uses the *external* Pycrate NGAP ASN.1 implementation (not the repository's C asn1c, and not any re-implementation
of the project's own encoding branch) to:
  * encode a complete, legal NG Reset PDU carrying the mandatory Cause and ResetType (partOfNG-Interface), and
  * decode the candidate gNB's actual NG Reset Acknowledge PDU.

Pycrate is not vendored in the repository. Provide it on PYTHONPATH, e.g.:

    PYTHONPATH=/path/to/pycrate python3 tools/nr_partial_reset_aper_pycrate.py --encode-request
    PYTHONPATH=/path/to/pycrate python3 tools/nr_partial_reset_aper_pycrate.py --decode-ack <hex>
    PYTHONPATH=/path/to/pycrate python3 tools/nr_partial_reset_aper_pycrate.py --selftest

Wire semantics follow ITU-T X.691 §11.9.3: the UE-associatedLogicalNG-connectionList (SEQUENCE OF, SIZE(1..65536), whose
upper bound is not < 64K) uses the general length determinant for its length (not a fixed 16-bit constrained count).
"""

import argparse
import importlib
import json
import sys


def _ngap():
    return importlib.import_module("pycrate_asn1dir.NGAP")


def _pdu():
    return _ngap().NGAP_PDU_Descriptions.NGAP_PDU


def encode_ngreset(items, cause=("radioNetwork", "unspecified")):
    """Encode a complete NG Reset (Cause + ResetType partOfNG-Interface) with Pycrate and APER."""
    ies = [
        {"id": 15, "criticality": "ignore", "value": ("Cause", cause)},
        {"id": 88, "criticality": "reject", "value": ("ResetType", ("partOfNG-Interface", items))},
    ]
    pdu = _pdu()
    pdu.set_val(("initiatingMessage", {
        "procedureCode": 20, "criticality": "reject",
        "value": ("NGReset", {"protocolIEs": ies}),
    }))
    data = pdu.to_aper()
    pdu.from_aper(data)  # self-validate with the independent decoder
    return data


def encode_ngreset_full(cause=("radioNetwork", "unspecified")):
    """Encode a complete Full NG Reset (Cause + ResetType nG-Interface/reset-all) with Pycrate and APER."""
    ies = [
        {"id": 15, "criticality": "ignore", "value": ("Cause", cause)},
        {"id": 88, "criticality": "reject", "value": ("ResetType", ("nG-Interface", "reset-all"))},
    ]
    pdu = _pdu()
    pdu.set_val(("initiatingMessage", {
        "procedureCode": 20, "criticality": "reject",
        "value": ("NGReset", {"protocolIEs": ies}),
    }))
    data = pdu.to_aper()
    pdu.from_aper(data)
    return data


def decode_ngreset_ack(data):
    """Decode a candidate NG Reset Acknowledge PDU with Pycrate and return its ordered UE-associated list."""
    pdu = _pdu()
    pdu.from_aper(data)
    v = pdu.get_val()
    tag, body = v
    if tag != "successfulOutcome" or body.get("procedureCode") != 20:
        raise ValueError(f"not an NGReset successfulOutcome: {v}")
    value = body.get("value")
    if not value or value[0] != "NGResetAcknowledge":
        raise ValueError(f"not an NGResetAcknowledge: {value}")
    for ie in value[1].get("protocolIEs", []):
        if ie.get("id") == 111:
            return ie["value"][1]
    return []


def decode_ngreset_ack_presence(data):
    """Decode a candidate NG Reset Acknowledge and report the list IE's *presence*, which distinguishes a Full ACK
    (no list IE at all, or a present-but-empty list) from a present non-empty Partial list. Returning [] alone cannot
    tell "absent" from "present but empty", so this mode makes that distinction explicit for the evidence."""
    pdu = _pdu()
    pdu.from_aper(data)
    v = pdu.get_val()
    tag, body = v
    if tag != "successfulOutcome" or body.get("procedureCode") != 20:
        raise ValueError(f"not an NGReset successfulOutcome: {v}")
    value = body.get("value")
    if not value or value[0] != "NGResetAcknowledge":
        raise ValueError(f"not an NGResetAcknowledge: {value}")
    present = False
    count = 0
    items = []
    for ie in value[1].get("protocolIEs", []):
        if ie.get("id") == 111:
            present = True
            items = ie["value"][1] or []
            count = len(items)
            break
    return {
        "pdu": "NGResetAcknowledge",
        "procedure": 20,
        "successfulOutcome": True,
        "list_ie_present": present,
        "full_ack_valid": (not present) or count == 0,  # Full ACK: absent OR present-empty acceptable; non-empty = Partial
        "list_count": count,
        "items": items,
    }


def decode_ngreset_request(data):
    """Independently decode a real NG Reset initiating message with Pycrate; report cause presence and the ResetType so
    an on-wire gNB-generated Full (nG-Interface/reset-all) request can be validated by the external implementation."""
    pdu = _pdu()
    pdu.from_aper(data)
    v = pdu.get_val()
    tag, body = v
    if tag != "initiatingMessage" or body.get("procedureCode") != 20:
        raise ValueError(f"not an NGReset initiatingMessage: {v}")
    value = body.get("value")
    if not value or value[0] != "NGReset":
        raise ValueError(f"not a NGReset: {value}")
    cause = None
    reset_type = None
    for ie in value[1].get("protocolIEs", []):
        if ie.get("id") == 15:
            cause = ie["value"]
        if ie.get("id") == 88:
            reset_type = ie["value"]
    # Pycrate wraps an IE value in its CHOICE label, e.g. ("ResetType", ("nG-Interface", "reset-all")); unwrap it so the
    # Full (nG-Interface/reset-all) shape is judged on the actual choice.
    choice = reset_type[1] if isinstance(reset_type, tuple) and len(reset_type) == 2 and reset_type[0] == "ResetType" \
        else reset_type
    return {
        "pdu": "NGReset",
        "procedure": 20,
        "initiatingMessage": True,
        "cause_present": cause is not None,
        "cause": cause,
        "reset_type": reset_type,
        "full_reset_all": choice == ("nG-Interface", "reset-all"),
    }


def _items_hex(items):
    return "[" + ", ".join(
        "{" + ",".join(f"{k}={v}" for k, v in it.items()) + "}" for it in items) + "]"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--encode-request", action="store_true")
    ap.add_argument("--encode-full-request", action="store_true")
    ap.add_argument("--decode-ack")
    ap.add_argument("--decode-ack-presence")
    ap.add_argument("--decode-request")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.encode_full_request:
        print(encode_ngreset_full().hex())
        return 0

    if args.encode_request:
        one = encode_ngreset([{"rAN-UE-NGAP-ID": 10}])
        multi_items = [{"aMF-UE-NGAP-ID": 777}, {"aMF-UE-NGAP-ID": 301, "rAN-UE-NGAP-ID": 10},
                       {"rAN-UE-NGAP-ID": 10}, {"rAN-UE-NGAP-ID": 4242}]
        multi = encode_ngreset(multi_items)
        print(one.hex())
        print(multi.hex())
        return 0

    if args.decode_ack is not None:
        print(_items_hex(decode_ngreset_ack(bytes.fromhex(args.decode_ack))))
        return 0

    if args.decode_ack_presence is not None:
        print(json.dumps(decode_ngreset_ack_presence(bytes.fromhex(args.decode_ack_presence)), sort_keys=True))
        return 0

    if args.decode_request is not None:
        print(json.dumps(decode_ngreset_request(bytes.fromhex(args.decode_request)), sort_keys=True))
        return 0

    if args.selftest:
        items = [{"aMF-UE-NGAP-ID": 777}, {"aMF-UE-NGAP-ID": 301, "rAN-UE-NGAP-ID": 10},
                 {"rAN-UE-NGAP-ID": 10}, {"rAN-UE-NGAP-ID": 4242}]
        data = encode_ngreset(items)
        # Re-decode the ResetType list back out of the encoded PDU and compare semantics.
        pdu = _pdu()
        pdu.from_aper(data)
        got = None
        for ie in pdu.get_val()[1]["value"][1].get("protocolIEs", []):
            if ie.get("id") == 88:
                got = ie["value"][1][1]
        ok = got == items
        print("SELFTEST", "PASS" if ok else f"FAIL got={got}", "hex=" + data.hex())
        return 0 if ok else 1

    ap.error("nothing to do")


if __name__ == "__main__":
    sys.exit(main())
