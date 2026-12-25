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
    PYTHONPATH=/path/to/pycrate python3 tools/nr_partial_reset_aper_pycrate.py --encode-overload-start <action>
    PYTHONPATH=/path/to/pycrate python3 tools/nr_partial_reset_aper_pycrate.py --encode-overload-stop
    PYTHONPATH=/path/to/pycrate python3 tools/nr_partial_reset_aper_pycrate.py --decode-overload <hex>
    PYTHONPATH=/path/to/pycrate python3 tools/nr_partial_reset_aper_pycrate.py --verify-gnb-overload \
        --start-hex <actual Start hex> --stop-hex <actual Stop hex>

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



# --- AMF Overload Start / Stop (TS 38.413 §8.7.7) ---------------------------------------------------------------
# Pycrate's NGAP PDU description has procedure codes 22 (OverloadStart, criticality ignore) and 23 (OverloadStop,
# criticality reject). Both are initiatingMessage-only procedures: there is NO OverloadStart/OverloadStop acknowledge
# PDU. These helpers independently encode and decode the normal non-UE-associated messages so the harness can validate
# the actual bytes produced by the synthetic AMF without using the repository's local encoder/decoder.
_OVERLOAD_ACTION_ALIASES = {
    "reject-non-emergency-mo-dt": "reject-non-emergency-mo-dt",
    "reject_non_emergency_mo_data": "reject-non-emergency-mo-dt",
    "reject_non_emergency_mo_dt": "reject-non-emergency-mo-dt",
    "reject-non-emergency-mo-data": "reject-non-emergency-mo-dt",
    "reject_non_emergency_mo_dt": "reject-non-emergency-mo-dt",
    "reject-rrc-cr-signalling": "reject-rrc-cr-signalling",
    "reject_rrc_cr_signalling": "reject-rrc-cr-signalling",
    "permit-emergency-sessions-and-mobile-terminated-services-only":
        "permit-emergency-sessions-and-mobile-terminated-services-only",
    "permit_emergency_sessions_and_mobile_terminated_services_only":
        "permit-emergency-sessions-and-mobile-terminated-services-only",
    "permit-high-priority-sessions-and-mobile-terminated-services-only":
        "permit-high-priority-sessions-and-mobile-terminated-services-only",
    "permit_high_priority_sessions_and_mobile_terminated_services_only":
        "permit-high-priority-sessions-and-mobile-terminated-services-only",
}
_OVERLOAD_KNOWN_ACTIONS = (
    "reject-non-emergency-mo-dt",
    "reject-rrc-cr-signalling",
    "permit-emergency-sessions-and-mobile-terminated-services-only",
    "permit-high-priority-sessions-and-mobile-terminated-services-only",
)


def _normalize_overload_action(action):
    name = _OVERLOAD_ACTION_ALIASES.get(action)
    if name is None:
        raise ValueError(f"unknown AMF Overload Action: {action!r}")
    return name


def encode_overload_start(action, traffic_load_reduction=None, nssai_list=None):
    """Independently encode an AMF-wide OverloadStart initiating message (procedure 22, criticality ignore).

    The production supported shape carries only AMFOverloadResponse (IE id 2). Optional IE id 9
    (AMFTrafficLoadReductionIndication) and id 49 (OverloadStartNSSAIList) are encoded only when explicitly requested
    so negative/unsupported test inputs can also be produced."""
    action_name = _normalize_overload_action(action)
    ies = [{"id": 2, "criticality": "reject",
            "value": ("OverloadResponse", ("overloadAction", action_name))}]
    if traffic_load_reduction is not None:
        ies.append({"id": 9, "criticality": "ignore",
                    "value": ("TrafficLoadReductionIndication", int(traffic_load_reduction))})
    if nssai_list is not None:
        ies.append({"id": 49, "criticality": "ignore", "value": ("OverloadStartNSSAIList", nssai_list)})
    pdu = _pdu()
    pdu.set_val(("initiatingMessage", {
        "procedureCode": 22, "criticality": "ignore",
        "value": ("OverloadStart", {"protocolIEs": ies}),
    }))
    data = pdu.to_aper()
    pdu.from_aper(data)
    return data


def encode_overload_stop():
    """Independently encode an OverloadStop initiating message (procedure 23, criticality reject, no IEs)."""
    pdu = _pdu()
    pdu.set_val(("initiatingMessage", {
        "procedureCode": 23, "criticality": "reject",
        "value": ("OverloadStop", {"protocolIEs": []}),
    }))
    data = pdu.to_aper()
    pdu.from_aper(data)
    return data


def decode_overload(data):
    """Independently decode an actual OverloadStart or OverloadStop PDU with Pycrate and expose every relevant field.

    This distinguishes initiating OverloadStart (procedure 22) / OverloadStop (procedure 23) from any
    successfulOutcome (there is no Overload ACK procedure) and reports presence/value of IE id 2 (OverloadResponse),
    id 9 (TrafficLoadReductionIndication), id 49 (OverloadStartNSSAIList), and any unknown/extra IE."""
    pdu = _pdu()
    pdu.from_aper(data)
    v = pdu.get_val()
    tag, body = v
    procedure = body.get("procedureCode")
    criticality = body.get("criticality")
    value = body.get("value")
    if tag != "initiatingMessage" or procedure not in (22, 23):
        raise ValueError(f"not an OverloadStart/Stop initiatingMessage: {v}")
    result = {
        "pdu": value[0] if value else None,
        "procedure": procedure,
        "criticality": criticality,
        "initiatingMessage": True,
        "successfulOutcome": False,
        "ack_expected": False,
    }
    if procedure == 22:
        action_present = False
        action = None
        action_choice_valid = False
        load_reduction_present = False
        load_reduction = None
        nssai_list_present = False
        nssai_items = []
        extra_ids = []
        protocol_ies = value[1].get("protocolIEs", []) if value and value[0] == "OverloadStart" else []
        for ie in protocol_ies:
            ie_id = ie.get("id")
            if ie_id == 2:
                action_present = True
                raw = ie.get("value")
                if isinstance(raw, tuple) and len(raw) == 2 and raw[0] == "OverloadResponse":
                    resp = raw[1]
                    if isinstance(resp, tuple) and len(resp) == 2 and resp[0] == "overloadAction":
                        action_choice_valid = True
                        action = resp[1]
            elif ie_id == 9:
                load_reduction_present = True
                raw = ie.get("value")
                if isinstance(raw, tuple) and len(raw) == 2 and raw[0] == "TrafficLoadReductionIndication":
                    load_reduction = raw[1]
                else:
                    load_reduction = raw
            elif ie_id == 49:
                nssai_list_present = True
                raw = ie.get("value")
                nssai_items = raw[1] if isinstance(raw, tuple) and len(raw) == 2 and raw[0] == "OverloadStartNSSAIList" else raw
            else:
                extra_ids.append(ie_id)
        known = action in _OVERLOAD_KNOWN_ACTIONS
        supported_shape = bool(action_present and action_choice_valid and known
                               and not load_reduction_present and not nssai_list_present)
        result.update({
            "pdu": "OverloadStart",
            "overload_response_present": action_present,
            "overload_action_choice_valid": action_choice_valid,
            "overload_action": action,
            "overload_action_known": known,
            "traffic_load_reduction_present": load_reduction_present,
            "traffic_load_reduction": load_reduction,
            "nssai_list_present": nssai_list_present,
            "nssai_item_count": len(nssai_items) if isinstance(nssai_items, list) else None,
            "extra_ie_ids": extra_ids,
            "supported_amf_wide_shape": supported_shape,
        })
    else:
        protocol_ies = value[1].get("protocolIEs", []) if value and value[0] == "OverloadStop" else []
        extra_ids = [ie.get("id") for ie in protocol_ies]
        result.update({
            "pdu": "OverloadStop",
            "protocol_ie_count": len(protocol_ies),
            "extra_ie_ids": extra_ids,
            "empty_shape": len(protocol_ies) == 0,
        })
    return result


def verify_gnb_overload(start_data, stop_data, expected_action="reject-rrc-cr-signalling"):
    """Independently verify the actual Start/Stop wire pair from the isolated overload scenario.

    Both must be initiatingMessage PDUs (no successfulOutcome/ACK); Start must be the AMF-wide supported shape
    with only the expected action and no load-reduction/NSSAI IE; Stop must be the empty OverloadStop shape.
    Source/stream/owner/attempt are established from the synthetic AMF's actual transport evidence and are not
    inferred from ASN.1 (an NGAP PDU does not encode its SCTP stream or association owner)."""
    expected = _normalize_overload_action(expected_action)
    start = decode_overload(start_data)
    stop = decode_overload(stop_data)
    passed = bool(start["pdu"] == "OverloadStart" and start["initiatingMessage"]
                  and start["supported_amf_wide_shape"] and start["overload_action"] == expected
                  and stop["pdu"] == "OverloadStop" and stop["initiatingMessage"]
                  and stop["empty_shape"])
    return {
        "pdu": "AMF OverloadStart + OverloadStop",
        "start": start,
        "stop": stop,
        "expected_action": expected,
        "no_ngap_ack_procedure": True,
        "source_stream_owner_from_transport_evidence": True,
        "pass": passed,
    }



_RRC_ESTABLISHMENT_CAUSE_ORDINALS = {
    "emergency": 0, "highPriorityAccess": 1, "mt-Access": 2, "mo-Signalling": 3, "mo-Data": 4,
    "mo-VoiceCall": 5, "mo-VideoCall": 6, "mo-SMS": 7, "mps-PriorityAccess": 8, "mcs-PriorityAccess": 9,
    "spare6": 10, "spare5": 11, "spare4": 12, "spare3": 13, "spare2": 14, "spare1": 15,
}


def decode_rrc_setup_request(data):
    """Independently decode an actual UL-CCCH RRCSetupRequest with Pycrate RRCNR (UPER), returning its actual
    establishmentCause (TS 38.331 RRCSetupRequest-IEs.establishmentCause) and identity kind. The gNB admission rule
    consumes this actual cause; no fixture-inferred or hard-coded cause is used."""
    from pycrate_asn1dir import RRCNR
    m = RRCNR.NR_RRC_Definitions.UL_CCCH_Message
    m.from_uper(data)
    v = m.get_val()
    if not v or "message" not in v:
        raise ValueError(f"not an UL-CCCH-Message: {v}")
    msg_type, payload = v["message"]
    if msg_type != "c1" or payload[0] != "rrcSetupRequest":
        raise ValueError(f"not an RRCSetupRequest: {v}")
    ies = payload[1].get("rrcSetupRequest", {})
    cause = ies.get("establishmentCause")
    identity = ies.get("ue-Identity")
    identity_kind = identity[0] if isinstance(identity, tuple) and identity else None
    identity_value = identity[1] if isinstance(identity, tuple) and len(identity) == 2 else None
    return {
        "message": "UL-CCCH-Message",
        "type": "rrcSetupRequest",
        "establishmentCause": cause,
        "establishmentCauseOrdinal": _RRC_ESTABLISHMENT_CAUSE_ORDINALS.get(cause),
        "identity_kind": identity_kind,
        "identity_present": identity is not None,
        "identity_value": identity_value,
    }

def decode_rrc_reject(data):
    """Independently decode an actual DL-CCCH-Message carrying RRCReject with Pycrate RRCNR (UPER).

    Reports the actual message type and optional RejectWaitTime (1..16 seconds) presence/value. The candidate UE's
    timer/backoff behavior is verified separately from real UE logs; this only validates the over-the-air RRC bytes."""
    from pycrate_asn1dir import RRCNR
    m = RRCNR.NR_RRC_Definitions.DL_CCCH_Message
    m.from_uper(data)
    v = m.get_val()
    if not v or "message" not in v:
        raise ValueError(f"not a DL-CCCH-Message: {v}")
    msg_type, payload = v["message"]
    if msg_type != "c1" or payload[0] != "rrcReject":
        raise ValueError(f"not an RRCReject: {v}")
    crit = payload[1].get("criticalExtensions")
    wait_time = None
    present = False
    if isinstance(crit, tuple) and len(crit) == 2 and crit[0] == "rrcReject":
        ies = crit[1] or {}
        present = "waitTime" in ies and ies.get("waitTime") is not None
        wait_time = ies.get("waitTime")
    return {
        "message": "DL-CCCH-Message",
        "type": "rrcReject",
        "waitTime_present": present,
        "waitTime": wait_time,
        "waitTime_valid": (not present) or (isinstance(wait_time, int) and 1 <= wait_time <= 16),
    }

def _items_hex(items):
    return "[" + ", ".join(
        "{" + ",".join(f"{k}={v}" for k, v in it.items()) + "}" for it in items) + "]"



# --- AMF Configuration Update independent reference (TS 38.413 §8.7.3 / §9.2.6.7-.9) ---
def _plmn_bytes(mcc, mnc, long_mnc):
    mcc1, mcc2, mcc3 = (mcc // 100) % 10, (mcc // 10) % 10, mcc % 10
    mnc1, mnc2, mnc3 = (mnc // 100) % 10, (mnc // 10) % 10, mnc % 10
    b0 = ((mcc2 << 4) | mcc1) & 0xff
    if long_mnc:
        b1 = ((mnc1 << 4) | mcc3) & 0xff
        b2 = ((mnc3 << 4) | mnc2) & 0xff
    else:
        b1 = ((0x0f << 4) | mcc3) & 0xff
        b2 = ((mnc3 << 4) | mnc2) & 0xff
    return bytes([b0, b1, b2])


def _amf_config_requests():
    """Fixed synthetic fixture updates: full metadata replacement, capacity-only, unsupported TNL add."""
    full = [
        {"id": 1, "criticality": "reject", "value": ("AMFName", "config-amf")},
        {"id": 96, "criticality": "reject", "value": ("ServedGUAMIList", [
            {"gUAMI": {"pLMNIdentity": _plmn_bytes(999, 70, False),
                       "aMFRegionID": (1, 8), "aMFSetID": (1, 10), "aMFPointer": (1, 6)}},
            {"gUAMI": {"pLMNIdentity": _plmn_bytes(310, 260, True),
                       "aMFRegionID": (2, 8), "aMFSetID": (300, 10), "aMFPointer": (12, 6)},
             "backupAMFName": "backup-amf"},
        ])},
        {"id": 80, "criticality": "reject", "value": ("PLMNSupportList", [
            {"pLMNIdentity": _plmn_bytes(999, 70, False),
             "sliceSupportList": [{"s-NSSAI": {"sST": b"\x01"}}]},
            {"pLMNIdentity": _plmn_bytes(310, 260, True),
             "sliceSupportList": [{"s-NSSAI": {"sST": b"\x02", "sD": b"\x01\x02\x03"}},
                                  {"s-NSSAI": {"sST": b"\x07"}}]},
        ])},
    ]
    capacity = [{"id": 86, "criticality": "ignore", "value": ("RelativeAMFCapacity", 42)}]
    tnl = [
        {"id": 1, "criticality": "reject", "value": ("AMFName", "tnl-should-not-apply")},
        {"id": 86, "criticality": "ignore", "value": ("RelativeAMFCapacity", 9)},
        {"id": 6, "criticality": "ignore", "value": ("AMF-TNLAssociationToAddList", [
            {"aMF-TNLAssociationAddress": ("endpointIPAddress", (0x7f000001, 32)),
             "tNLAddressWeightFactor": 1}]),
        },
    ]
    return {"full": full, "capacity": capacity, "tnl": tnl}


def encode_amf_config_update(kind):
    if kind not in _amf_config_requests():
        raise ValueError(f"unknown AMF configuration fixture kind: {kind}")
    pdu = _pdu()
    pdu.set_val(("initiatingMessage", {
        "procedureCode": 0, "criticality": "reject",
        "value": ("AMFConfigurationUpdate", {"protocolIEs": _amf_config_requests()[kind]}),
    }))
    return pdu.to_aper()


def _bits(v):
    return [int(v[0]), int(v[1])] if isinstance(v, tuple) and len(v) == 2 else v


def _decode_amf_config_request(data):
    pdu = _pdu()
    pdu.from_aper(data)
    val = pdu.get_val()
    require_ngap = val[0] == "initiatingMessage" and val[1]["procedureCode"] == 0 and \
        val[1]["criticality"] == "reject" and val[1]["value"][0] == "AMFConfigurationUpdate"
    if not require_ngap:
        raise ValueError(f"not an initiating AMFConfigurationUpdate: {val[0]}")
    ies = val[1]["value"][1].get("protocolIEs", [])
    out = {"pdu": "AMFConfigurationUpdate", "procedureCode": 0, "category": val[0],
           "criticality": val[1]["criticality"], "criticality_diagnostics": False,
           "unknown_ies": [], "ie_ids": [ie["id"] for ie in ies],
           "ie_criticalities": {str(ie["id"]): ie["criticality"] for ie in ies},
           "name_present": False, "name": None, "capacity_present": False, "capacity": None,
           "served_present": False, "served": [], "plmn_present": False, "plmn": [],
           "tnl_present": [], "tnl": []}
    for ie in ies:
        iid = ie["id"]
        crit = ie["criticality"]
        vname, value = ie["value"]
        if iid == 1:
            out.update(name_present=True, name=value)
        elif iid == 86:
            out.update(capacity_present=True, capacity=int(value))
        elif iid == 96:
            out["served_present"] = True
            for item in value:
                guami = item["gUAMI"]
                out["served"].append({
                    "plmn_hex": guami["pLMNIdentity"].hex(),
                    "region": _bits(guami["aMFRegionID"]),
                    "set": _bits(guami["aMFSetID"]),
                    "pointer": _bits(guami["aMFPointer"]),
                    "backup_present": "backupAMFName" in item,
                    "backup": item.get("backupAMFName"),
                })
        elif iid == 80:
            out["plmn_present"] = True
            for item in value:
                supports = []
                for s in item["sliceSupportList"]:
                    sn = s["s-NSSAI"]
                    supports.append({"sst_hex": sn["sST"].hex(),
                                     "sd_present": "sD" in sn,
                                     "sd_hex": sn["sD"].hex() if "sD" in sn else None})
                out["plmn"].append({"plmn_hex": item["pLMNIdentity"].hex(), "slices": supports})
        elif iid in (6, 7, 8):
            kind = {6: "add", 7: "remove", 8: "update"}[iid]
            out["tnl_present"].append(kind)
            for item in value:
                addr = item["aMF-TNLAssociationAddress"]
                addr_val = addr[1] if isinstance(addr, tuple) and len(addr) == 2 else addr
                entry = {"kind": kind, "address_kind": addr[0] if isinstance(addr, tuple) else None,
                         "address": _bits(addr_val)}
                for key in ("tNLAddressWeightFactor", "tNLAssociationUsage"):
                    if key in item:
                        entry[key] = int(item[key]) if key == "tNLAddressWeightFactor" else item[key]
                out["tnl"].append(entry)
        elif iid == 274:
            raise ValueError("Extended AMFName not part of the fixed acceptance fixture")
        elif iid == 19:
            out["criticality_diagnostics"] = True
        else:
            out["unknown_ies"].append({"id": iid, "criticality": crit})
    return out


def decode_amf_config_update(data):
    return _decode_amf_config_request(data)


def _decode_amf_config_outcome(data):
    pdu = _pdu()
    pdu.from_aper(data)
    val = pdu.get_val()
    category, body = val[0], val[1]
    if body["procedureCode"] != 0:
        raise ValueError(f"wrong AMFConfigurationUpdate procedure code: {body['procedureCode']}")
    if category == "successfulOutcome" and body["value"][0] == "AMFConfigurationUpdateAcknowledge":
        ies = body["value"][1].get("protocolIEs", [])
        ids = [ie["id"] for ie in ies]
        return {"category": category, "pdu": body["value"][0], "procedureCode": 0,
                "criticality": body["criticality"], "ie_ids": ids,
                "tnl_setup_list_present": 5 in ids, "tnl_result_list_present": 4 in ids,
                "criticality_diagnostics_present": 19 in ids, "ie_count": len(ies)}
    if category == "unsuccessfulOutcome" and body["value"][0] == "AMFConfigurationUpdateFailure":
        ies = body["value"][1].get("protocolIEs", [])
        ids = [ie["id"] for ie in ies]
        cause = None
        for ie in ies:
            if ie["id"] == 15:
                cause = ie["value"][1] if isinstance(ie["value"], tuple) else ie["value"]
        return {"category": category, "pdu": body["value"][0], "procedureCode": 0,
                "criticality": body["criticality"], "ie_ids": ids, "cause": cause,
                "cause_present": cause is not None,
                "time_to_wait_present": 107 in ids,
                "tnl_setup_list_present": 5 in ids, "tnl_result_list_present": 4 in ids,
                "criticality_diagnostics_present": 19 in ids, "ie_count": len(ies)}
    raise ValueError(f"not an AMFConfigurationUpdate outcome: {category} / {body.get('value', (None,))[0]}")


def decode_amf_config_response(data):
    return _decode_amf_config_outcome(data)


def _expected_config_request(kind):
    if kind == "full":
        return {
            "ie_ids": [1, 96, 80], "name_present": True, "name": "config-amf",
            "capacity_present": False, "capacity": None,
            "served": [
                {"plmn_hex": "99f907", "region": [1, 8], "set": [1, 10], "pointer": [1, 6],
                 "backup_present": False, "backup": None},
                {"plmn_hex": "132006", "region": [2, 8], "set": [300, 10], "pointer": [12, 6],
                 "backup_present": True, "backup": "backup-amf"},
            ],
            "plmn": [
                {"plmn_hex": "99f907", "slices": [{"sst_hex": "01", "sd_present": False, "sd_hex": None}]},
                {"plmn_hex": "132006", "slices": [
                    {"sst_hex": "02", "sd_present": True, "sd_hex": "010203"},
                    {"sst_hex": "07", "sd_present": False, "sd_hex": None},
                ]},
            ],
            "tnl_present": [], "tnl": [],
        }
    if kind == "capacity":
        return {"ie_ids": [86], "name_present": False, "name": None,
                "capacity_present": True, "capacity": 42,
                "served": [], "plmn": [], "tnl_present": [], "tnl": []}
    if kind == "tnl":
        return {"ie_ids": [1, 86, 6], "name_present": True, "name": "tnl-should-not-apply",
                "capacity_present": True, "capacity": 9, "served": [], "plmn": [],
                "tnl_present": ["add"],
                "tnl": [{"kind": "add", "address_kind": "endpointIPAddress",
                         "address": [0x7f000001, 32], "tNLAddressWeightFactor": 1}]}
    raise ValueError(kind)



def encode_amf_config_ack():
    pdu = _pdu()
    pdu.set_val(("successfulOutcome", {
        "procedureCode": 0, "criticality": "reject",
        "value": ("AMFConfigurationUpdateAcknowledge", {"protocolIEs": []}),
    }))
    return pdu.to_aper()


def encode_amf_config_failure(cause=("transport", "unspecified"), extra_ies=None):
    ies = [{"id": 15, "criticality": "ignore", "value": ("Cause", cause)}]
    ies += list(extra_ies or [])
    pdu = _pdu()
    pdu.set_val(("unsuccessfulOutcome", {
        "procedureCode": 0, "criticality": "reject",
        "value": ("AMFConfigurationUpdateFailure", {"protocolIEs": ies}),
    }))
    return pdu.to_aper()


def verify_amf_config_exchange(kind, request_hex, response_hex, expected_outcome):
    request = decode_amf_config_update(bytes.fromhex(request_hex))
    response = decode_amf_config_response(bytes.fromhex(response_hex))
    expected = _expected_config_request(kind)
    checks = []
    def check(cond, label):
        checks.append({"check": label, "pass": bool(cond)})
        return bool(cond)

    for key, want in expected.items():
        check(request.get(key) == want, f"request.{key} exact")
    check(request["served_present"] == bool(expected["served"]), "request.served_present exact")
    check(request["plmn_present"] == bool(expected["plmn"]), "request.plmn_present exact")
    ok = all(c["pass"] for c in checks)
    if expected_outcome == "success":
        c2 = [
            check(response["category"] == "successfulOutcome", "response successfulOutcome"),
            check(response["pdu"] == "AMFConfigurationUpdateAcknowledge", "response ACK message"),
            check(response["procedureCode"] == 0, "response procedureCode 0"),
            check(response["ie_count"] == 0, "plain ACK carries no IE including no present-empty TNL result list"),
            check(response["tnl_setup_list_present"] is False, "ACK AMF-TNLAssociationSetupList absent"),
            check(response["tnl_result_list_present"] is False, "ACK TNLAssociationList absent"),
            check(response["criticality_diagnostics_present"] is False, "ACK diagnostics absent for metadata-only"),
        ]
        ok = ok and all(c2)
    elif expected_outcome == "failure":
        cause = response.get("cause")
        check(response["category"] == "unsuccessfulOutcome", "response unsuccessfulOutcome")
        check(response["pdu"] == "AMFConfigurationUpdateFailure", "response Failure message")
        check(response["procedureCode"] == 0, "response procedureCode 0")
        check(response["cause_present"], "Failure mandatory Cause present")
        check(cause == ("transport", "unspecified") if isinstance(cause, tuple) else cause == ["transport", "unspecified"],
              "Failure Cause transport/unspecified (ASN.1 ENUMERATED unspecified)")
        check(response["ie_ids"] == [15], "Failure has exactly Cause and no TNL result/diagnostic/TimeToWait IE")
        check(response["time_to_wait_present"] is False, "Failure TimeToWait absent")
        check(response["tnl_setup_list_present"] is False, "Failure TNL setup list absent")
        check(response["tnl_result_list_present"] is False, "Failure TNL result list absent")
        ok = ok and all(c["pass"] for c in checks)
    else:
        raise ValueError(expected_outcome)
    return {"pass": ok, "kind": kind, "expected_outcome": expected_outcome,
            "request": request, "response": response, "checks": checks}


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
    ap.add_argument("--encode-overload-start", metavar="ACTION")
    ap.add_argument("--encode-overload-stop", action="store_true")
    ap.add_argument("--decode-overload", metavar="HEX")
    ap.add_argument("--verify-gnb-overload", action="store_true")
    ap.add_argument("--start-hex")
    ap.add_argument("--stop-hex")
    ap.add_argument("--expected-action", default="reject-rrc-cr-signalling")
    ap.add_argument("--decode-rrc-reject", metavar="HEX")
    ap.add_argument("--decode-rrc-setup-request", metavar="HEX")
    ap.add_argument("--encode-amf-config-update", metavar="KIND")
    ap.add_argument("--decode-amf-config-update", metavar="HEX")
    ap.add_argument("--decode-amf-config-response", metavar="HEX")
    ap.add_argument("--verify-amf-config", action="store_true")
    ap.add_argument("--config-kind", choices=("full", "capacity", "tnl"))
    ap.add_argument("--response-hex")
    ap.add_argument("--expected-outcome", choices=("success", "failure"))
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

    if args.encode_overload_start is not None:
        print(encode_overload_start(args.encode_overload_start).hex())
        return 0

    if args.encode_overload_stop:
        print(encode_overload_stop().hex())
        return 0

    if args.decode_overload is not None:
        print(json.dumps(decode_overload(bytes.fromhex(args.decode_overload)), sort_keys=True))
        return 0

    if args.decode_rrc_reject is not None:
        print(json.dumps(decode_rrc_reject(bytes.fromhex(args.decode_rrc_reject)), sort_keys=True))
        return 0

    if args.decode_rrc_setup_request is not None:
        print(json.dumps(decode_rrc_setup_request(bytes.fromhex(args.decode_rrc_setup_request)), sort_keys=True))
        return 0

    if args.verify_gnb_overload:
        if not args.start_hex or not args.stop_hex:
            ap.error("--verify-gnb-overload requires --start-hex and --stop-hex")
        result = verify_gnb_overload(bytes.fromhex(args.start_hex), bytes.fromhex(args.stop_hex),
                                     args.expected_action)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["pass"] else 1

    if args.encode_amf_config_update is not None:
        print(encode_amf_config_update(args.encode_amf_config_update).hex())
        return 0

    if args.decode_amf_config_update is not None:
        print(json.dumps(decode_amf_config_update(bytes.fromhex(args.decode_amf_config_update)), sort_keys=True))
        return 0

    if args.decode_amf_config_response is not None:
        print(json.dumps(decode_amf_config_response(bytes.fromhex(args.decode_amf_config_response)), sort_keys=True))
        return 0

    if args.verify_amf_config:
        if not (args.config_kind and args.request_hex and args.response_hex and args.expected_outcome):
            ap.error("--verify-amf-config requires --config-kind --request-hex --response-hex --expected-outcome")
        result = verify_amf_config_exchange(args.config_kind, args.request_hex, args.response_hex,
                                            args.expected_outcome)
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
        # AMF Overload Start/Stop: independently encode/decode each supported action, absence/presence of optional
        # IEs, and the negative unsupported shapes; verify the Start+Stop pair and no-ACK shape.
        overload_actions_ok = True
        for action in _OVERLOAD_KNOWN_ACTIONS:
            enc = encode_overload_start(action)
            dec = decode_overload(enc)
            if not (dec["pdu"] == "OverloadStart" and dec["overload_action"] == action
                    and dec["overload_action_known"] and dec["supported_amf_wide_shape"]
                    and not dec["traffic_load_reduction_present"] and not dec["nssai_list_present"]):
                overload_actions_ok = False
        overload_start = encode_overload_start("reject_rrc_cr_signalling")
        overload_stop = encode_overload_stop()
        overload_pair = verify_gnb_overload(overload_start, overload_stop)
        start_dec = decode_overload(overload_start)
        stop_dec = decode_overload(overload_stop)
        with_reduction = decode_overload(encode_overload_start("reject-rrc-cr-signalling",
                                                               traffic_load_reduction=50))
        with_nssai = decode_overload(encode_overload_start("reject-rrc-cr-signalling", nssai_list=[{"sliceOverloadList": [{"s-NSSAI": {"sST": b"\x01"}}]}]))
        overload_negatives = (not with_reduction["supported_amf_wide_shape"]
                              and with_reduction["traffic_load_reduction_present"]
                              and with_reduction["traffic_load_reduction"] == 50
                              and not with_nssai["supported_amf_wide_shape"]
                              and with_nssai["nssai_list_present"])
        overload_no_ack = (start_dec["initiatingMessage"] and not start_dec["successfulOutcome"]
                           and stop_dec["initiatingMessage"] and not stop_dec["successfulOutcome"]
                           and overload_pair["pass"] and overload_pair["no_ngap_ack_procedure"])
        # RRCNR independent RRCReject waitTime decode (UPER) positive and absent.
        from pycrate_asn1dir import RRCNR
        rrc = RRCNR.NR_RRC_Definitions.DL_CCCH_Message
        rrc.set_val({"message": ("c1", ("rrcReject", {"criticalExtensions": ("rrcReject", {"waitTime": 5})}))})
        reject_5 = decode_rrc_reject(rrc.to_uper())
        rrc.set_val({"message": ("c1", ("rrcReject", {"criticalExtensions": ("rrcReject", {})}))})
        reject_absent = decode_rrc_reject(rrc.to_uper())
        rrc_ok = (reject_5["type"] == "rrcReject" and reject_5["waitTime_present"]
                  and reject_5["waitTime"] == 5 and reject_5["waitTime_valid"]
                  and reject_absent["waitTime_present"] is False and reject_absent["waitTime_valid"])
        setup = RRCNR.NR_RRC_Definitions.UL_CCCH_Message
        setup.set_val({"message": ("c1", ("rrcSetupRequest", {
            "rrcSetupRequest": {"ue-Identity": ("ng-5G-S-TMSI-Part1", (0x123, 39)),
                                "establishmentCause": "mo-Signalling", "spare": (0, 1)}}))})
        setup_dec = decode_rrc_setup_request(setup.to_uper())
        setup_ok = (setup_dec["type"] == "rrcSetupRequest"
                    and setup_dec["establishmentCause"] == "mo-Signalling"
                    and setup_dec["establishmentCauseOrdinal"] == 3
                    and setup_dec["identity_kind"] == "ng-5G-S-TMSI-Part1"
                    and setup_dec["identity_present"])
        # AMF Configuration Update independent reference: fixture requests decode exactly, plain ACK has no TNL
        # result-list IE, TNL request gets a legal Failure Cause (cause transport/unspecified), and wrong outcome/cause fails.
        cfg_full = verify_amf_config_exchange("full", encode_amf_config_update("full").hex(),
                                              encode_amf_config_ack().hex(), "success")
        cfg_cap = verify_amf_config_exchange("capacity", encode_amf_config_update("capacity").hex(),
                                             encode_amf_config_ack().hex(), "success")
        cfg_tnl = verify_amf_config_exchange("tnl", encode_amf_config_update("tnl").hex(),
                                             encode_amf_config_failure().hex(), "failure")
        cfg_cross_bad = not verify_amf_config_exchange("full", encode_amf_config_update("full").hex(),
                                                       encode_amf_config_failure().hex(), "success")["pass"]
        cfg_tnl_wrong_cause = not verify_amf_config_exchange(
            "tnl", encode_amf_config_update("tnl").hex(),
            encode_amf_config_failure(("radioNetwork", "unspecified")).hex(), "failure")["pass"]
        cfg_ok = (cfg_full["pass"] and cfg_cap["pass"] and cfg_tnl["pass"] and
                  cfg_cross_bad and cfg_tnl_wrong_cause)
        ok_all = (ok and good and neg and full_ok and full_absent_if_partial
                  and full_presence["list_ie_present"] is False
                  and overload_actions_ok and overload_pair["pass"] and overload_negatives
                  and overload_no_ack and rrc_ok and setup_ok and cfg_ok)
        print("SELFTEST", "PASS" if ok_all else "FAIL",
              f"items={ok} partial={good} negatives={neg} full={full_ok} full_rejects_partial={full_absent_if_partial}"
              f" overload_actions={overload_actions_ok} overload_pair={overload_pair['pass']}"
              f" overload_negatives={overload_negatives} overload_no_ack={overload_no_ack} rrc_reject={rrc_ok}"
              f" rrc_setup_request={setup_ok} amf_config={cfg_ok}",
              "hex=" + data.hex())
        return 0 if ok_all else 1

    ap.error("nothing to do")


if __name__ == "__main__":
    sys.exit(main())
