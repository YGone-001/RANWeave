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
    PYTHONPATH=/path/to/pycrate python3 tools/nr_partial_reset_aper_pycrate.py --verify-gnb-partial \
        --request-hex <gNB NGReset hex> --ack-hex <AMF NGResetAcknowledge hex>
    PYTHONPATH=/path/to/pycrate python3 tools/nr_partial_reset_aper_pycrate.py --verify-gnb-full --ack-hex <hex>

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


def encode_ngreset_ack(items=None):
    """Encode an NG Reset Acknowledge with Pycrate. items=None omits the UE-associated list IE (the only legal Full
    acknowledge shape); a list must satisfy the APER SIZE(1..65536) constraint."""
    ies = []
    if items is not None:
        ies = [{"id": 111, "criticality": "ignore",
                "value": ("UE-associatedLogicalNG-connectionList", items)}]
    pdu = _pdu()
    pdu.set_val(("successfulOutcome", {
        "procedureCode": 20, "criticality": "reject",
        "value": ("NGResetAcknowledge", {"protocolIEs": ies}),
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
        # TS 38.413 §8.7.4.2.2: a Full NG Reset Acknowledge carries NO UE-associated logical NG-connection list IE at
        # all. A present-but-empty list IE is not a legal Full acknowledge shape; a present non-empty list is Partial.
        "full_ack_valid": not present,
        "partial_ack_shape_valid": present and count > 0,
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
    cause_choice = cause[1] if isinstance(cause, tuple) and len(cause) == 2 and cause[0] == "Cause" else cause
    partial = isinstance(choice, tuple) and len(choice) == 2 and choice[0] == "partOfNG-Interface"
    partial_items = choice[1] if partial else None
    return {
        "pdu": "NGReset",
        "procedure": 20,
        "initiatingMessage": True,
        "cause_present": cause is not None,
        "cause": cause,
        "cause_valid": cause_choice == ("radioNetwork", "release-due-to-ngran-generated-reason"),
        "reset_type": reset_type,
        "full_reset_all": choice == ("nG-Interface", "reset-all"),
        "partial_reset": partial,
        "items": partial_items,
        "item_count": len(partial_items) if partial_items is not None else 0,
    }


def _normalize_item(item):
    """Return the ordered {amf_present, amf, ran_present, ran} view of one UE-associated logical NG-connection item."""
    if not isinstance(item, dict):
        raise ValueError(f"unexpected UE-associated item shape: {item!r}")
    return {
        "amf_present": 1 if "aMF-UE-NGAP-ID" in item else 0,
        "amf": item.get("aMF-UE-NGAP-ID"),
        "ran_present": 1 if "rAN-UE-NGAP-ID" in item else 0,
        "ran": item.get("rAN-UE-NGAP-ID"),
    }


def verify_gnb_partial(request_data, ack_data):
    """Independently verify a gNB-initiated NG Reset request and the AMF's acknowledge with Pycrate.

    Request: initiating NGReset (procedure 20), Cause present with radioNetwork/release-due-to-ngran-generated-reason,
    ResetType partOfNG-Interface with a legal non-empty list.
    Acknowledge: successfulOutcome NGResetAcknowledge (procedure 20) with a present non-empty list having the same
    number of items, in the same order, and with matching AMF/RAN UE NGAP ID presence+value for every item."""
    request = decode_ngreset_request(request_data)
    ack = decode_ngreset_ack_presence(ack_data)
    req_items = [_normalize_item(it) for it in (request.get("items") or [])]
    ack_items = [_normalize_item(it) for it in (ack.get("items") or [])]
    count_ok = len(req_items) == len(ack_items) and len(req_items) >= 1
    mismatches = []
    if count_ok:
        for index, (want, got) in enumerate(zip(req_items, ack_items)):
            if want != got:
                mismatches.append({"index": index, "request": want, "ack": got})
    else:
        mismatches.append({"index": -1, "request_count": len(req_items), "ack_count": len(ack_items)})
    passed = bool(request["initiatingMessage"] and request["cause_present"] and request["cause_valid"]
                  and request["partial_reset"] and request["item_count"] >= 1
                  and ack["successfulOutcome"] and ack["partial_ack_shape_valid"]
                  and count_ok and not mismatches)
    return {
        "pdu": "gNB Partial NG Reset request + NGResetAcknowledge",
        "procedure": 20,
        "request": {
            "initiatingMessage": request["initiatingMessage"],
            "cause_present": request["cause_present"],
            "cause": request["cause"],
            "cause_valid": request["cause_valid"],
            "partial_reset": request["partial_reset"],
            "full_reset_all": request["full_reset_all"],
            "item_count": request["item_count"],
            "items": req_items,
        },
        "ack": {
            "successfulOutcome": ack["successfulOutcome"],
            "list_ie_present": ack["list_ie_present"],
            "list_count": ack["list_count"],
            "items": ack_items,
        },
        "ordered_presence_value_match": count_ok and not mismatches,
        "mismatches": mismatches,
        "pass": passed,
    }


def verify_gnb_full(ack_data):
    """Independently verify a gNB-initiated Full NG Reset Acknowledge: successfulOutcome NGResetAcknowledge with the UE
    associated list IE strictly ABSENT (present-empty is rejected as well, TS 38.413 §8.7.4.2.2)."""
    ack = decode_ngreset_ack_presence(ack_data)
    passed = bool(ack["successfulOutcome"] and ack["list_ie_present"] is False and ack["list_count"] == 0)
    return {
        "pdu": "NGResetAcknowledge",
        "procedure": 20,
        "ack": {
            "successfulOutcome": ack["successfulOutcome"],
            "list_ie_present": ack["list_ie_present"],
            "list_count": ack["list_count"],
        },
        "full_ack_requires_absent_list_ie": True,
        "pass": passed,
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
    ap.add_argument("--verify-gnb-partial", action="store_true")
    ap.add_argument("--verify-gnb-full", action="store_true")
    ap.add_argument("--request-hex")
    ap.add_argument("--ack-hex")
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

    if args.verify_gnb_partial:
        if not args.request_hex or not args.ack_hex:
            ap.error("--verify-gnb-partial requires --request-hex and --ack-hex")
        result = verify_gnb_partial(bytes.fromhex(args.request_hex), bytes.fromhex(args.ack_hex))
        print(json.dumps(result, sort_keys=True))
        return 0 if result["pass"] else 1

    if args.verify_gnb_full:
        if not args.ack_hex:
            ap.error("--verify-gnb-full requires --ack-hex")
        result = verify_gnb_full(bytes.fromhex(args.ack_hex))
        print(json.dumps(result, sort_keys=True))
        return 0 if result["pass"] else 1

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
        # Partial request/ack strict verification (ordered, presence+value), and negative cases.
        partial_req = encode_ngreset([{"aMF-UE-NGAP-ID": 301, "rAN-UE-NGAP-ID": 10}],
                                     cause=("radioNetwork", "release-due-to-ngran-generated-reason"))
        good_ack = encode_ngreset_ack([{"aMF-UE-NGAP-ID": 301, "rAN-UE-NGAP-ID": 10}])
        good = verify_gnb_partial(partial_req, good_ack)["pass"]
        wrong_value = encode_ngreset_ack([{"aMF-UE-NGAP-ID": 301, "rAN-UE-NGAP-ID": 11}])
        wrong_presence = encode_ngreset_ack([{"aMF-UE-NGAP-ID": 301}])
        wrong_order_req = encode_ngreset([{"aMF-UE-NGAP-ID": 301, "rAN-UE-NGAP-ID": 10},
                                          {"aMF-UE-NGAP-ID": 302, "rAN-UE-NGAP-ID": 11}],
                                         cause=("radioNetwork", "release-due-to-ngran-generated-reason"))
        wrong_order_ack = encode_ngreset_ack([{"aMF-UE-NGAP-ID": 302, "rAN-UE-NGAP-ID": 11},
                                             {"aMF-UE-NGAP-ID": 301, "rAN-UE-NGAP-ID": 10}])
        neg = (not verify_gnb_partial(partial_req, wrong_value)["pass"]
               and not verify_gnb_partial(partial_req, wrong_presence)["pass"]
               and not verify_gnb_partial(wrong_order_req, wrong_order_ack)["pass"])
        # Full acknowledge must have the list IE strictly absent; partial-shaped ACK is rejected as Full.
        full_ok = verify_gnb_full(encode_ngreset_ack(None))["pass"]
        full_absent_if_partial = not verify_gnb_full(good_ack)["pass"]
        full_presence = decode_ngreset_ack_presence(encode_ngreset_ack(None))
        ok_all = ok and good and neg and full_ok and full_absent_if_partial and full_presence["list_ie_present"] is False
        print("SELFTEST", "PASS" if ok_all else "FAIL",
              f"items={ok} partial={good} negatives={neg} full={full_ok} full_rejects_partial={full_absent_if_partial}",
              "hex=" + data.hex())
        return 0 if ok_all else 1

    ap.error("nothing to do")


if __name__ == "__main__":
    sys.exit(main())
