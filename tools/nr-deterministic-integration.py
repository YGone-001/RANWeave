#!/usr/bin/env python3
"""Run the production NR acceptance scenario in fresh anonymous Linux namespaces."""

import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

from nr_fixture_bearer import RLS_BODY, RRC_CONFIG_FAULTS, Relay, verify_barred
from dual_stack_fixture import (Tunnel, process_sample, rate_window, record_wire, require, soak_windows,
                                tun_for, udp_packet, v6_packet, verify_rate_window)

GNB = """mcc: '999'
mnc: '70'
nci: '0x000000010'
idLength: 32
tac: 1
linkIp: 127.0.0.2
ngapIp: 127.0.0.2
gtpIp: 127.0.0.2
amfConfigs:
  - address: 127.0.0.3
    port: 38412
slices:
  - sst: 1
ignoreStreamIds: false
"""

# Two-AMF gNB profile for the association-isolation fixture: same cell, but two NG associations so the fixture can prove
# that a UE-associated message on one association cannot operate a UE owned by the other.
GNB_MULTI = GNB.replace(
    "amfConfigs:\n  - address: 127.0.0.3\n    port: 38412\n",
    "amfConfigs:\n  - address: 127.0.0.3\n    port: 38412\n  - address: 127.0.0.3\n    port: 38413\n",
)
MULTI_AF_SCENARIOS = ("multi-amf-isolation",)
RELEASE_SCENARIOS = ("release-duplicate",)
LEGACY_RELEASE_SCENARIOS = ("release-legacy",)
SEQ_SCENARIOS = ("release-sequential-context-isolation",)
PENDING_ACTIVITY_SCENARIOS = ("release-during-pending-activity",)
# Negative control: the old "setup fails first, then release" ordering must be rejected by the pending oracle.
NEGATIVE_ORDER_SCENARIOS = ("release-after-setup-failure",)
# D06 GTP configuration-transaction seam scenarios (need the default-OFF RANWEAVE_D06_SEAM build).
D06_SCENARIOS = ("d06-a", "d06-b")
# Dedicated dual-UE concurrent baseline (explicit peer entry via RANWEAVE_NR_DUAL_UE; no production change).
D10_BASELINE = ("d10-baseline",)
D10_RELEASE = ("d10-release",)
D10_CONTROL = ("d10-control",)
D10_PARTIAL = ("d10-partial-reset", "d10-partial-reset-control")
D10_FULL = ("d10-full-reset", "d10-full-reset-control")
# gNB-INITIATED Full NG Reset: the gNB's own management entry (driven via nr-cli) launches the reset; the peer only
# receives it and answers. Uses the same dual-UE full-bearer fixtures as D10_FULL for pre/post protected traffic.
GNB_RESET = ("gnb-full-reset",)
# gNB-INITIATED Partial NG Reset + its no-Reset control: real CLI management entry selects one UE (A); synthetic AMF
# retires only A's actual resource-table entry, answers a standard ordered-list Partial ACK, and B stays untouched.
GNB_PARTIAL = ("gnb-partial-reset", "gnb-partial-reset-control")
# AMF Overload Start/Stop positive and no-Start/Stop control on the same single-AMF dual-UE full-bearer fixture.
OVERLOAD = ("overload-start-stop", "overload-no-start-control")
CONFIG_UPDATE = ("amf-config-update",)
CONFIG_CONTROL = ("amf-config-update-control",)
D10_ALL = (D10_BASELINE + D10_RELEASE + D10_CONTROL + D10_PARTIAL + D10_FULL + GNB_RESET + GNB_PARTIAL
           + OVERLOAD + CONFIG_UPDATE + CONFIG_CONTROL)
# R07: single-AMF restart then a NEW UE end-to-end on the SAME gNB process (reuses the full-bearer success verify).
AMF_RESTART = ("amf-restart-r07",)
UE = """supi: 'imsi-999700000070001'
mcc: '999'
mnc: '70'
protectionScheme: 0
routingIndicator: '0000'
key: '00112233445566778899aabbccddeeff'
op: 'ffeeddccbbaa99887766554433221100'
opType: 'OPC'
amf: '8000'
imei: '356938035643803'
imeiSv: '4370816125816151'
tunName: nrtest
tunNetmask: '255.255.255.0'
useNamespace: false
gnbSearchList: [127.0.0.2]
uacAic: {mps: false, mcs: false}
uacAcc: {normalClass: 0, class11: false, class12: false, class13: false, class14: false, class15: false}
sessions:
  - {type: 'IPv4', apn: 'alpha', slice: {sst: 1}}
  - {type: 'IPv4', apn: 'beta', slice: {sst: 1}}
configured-nssai: [{sst: 1}]
default-nssai: [{sst: 1}]
integrity: {IA1: false, IA2: true, IA3: false}
ciphering: {EA1: false, EA2: true, EA3: false}
integrityMaxRate: {uplink: 'full', downlink: 'full'}
"""

DATA_CONTROL_FAULTS = ("drb-timeout", "drb-transaction", "drb-release-config", "drb-nas-qfi") + RRC_CONFIG_FAULTS
DATA_FAULTS = ("drb-loss", "drb-tamper", "drb-pressure", "drb-profile-mismatch") + DATA_CONTROL_FAULTS
IDLE_SCENARIOS = ("service-request-ul", "service-request-paging", "service-request-wrong-identity",
                  "service-request-repeat", "service-request-duplicate",
                  "service-request-timeout", "service-request-reject")
FAILURE_SCENARIOS = ("service-request-rrc-reject", "radio-link-failure-recovery")
REGISTRATION_SCENARIOS = ("registration-periodic", "registration-mobility", "registration-in-list")
IP_SCENARIOS = ("ipv6", "ipv4v6")
SAME_RATE_SCENARIOS = ("qos-rate-qfi-128", "qos-rate-dual-128", "qos-rate-dual-rebuild")
RATE_SCENARIOS = ("qos-rate-ipv4", "qos-rate-ipv4v6") + SAME_RATE_SCENARIOS
QOS_SCENARIOS = ("qos-ipv4", "qos-ipv4v6", "qos-wrong-transaction", "qos-release-pending") + RATE_SCENARIOS
BINARIES = ("nr-gnb", "nr-ue", "nr-integration-peer")


def read_log(path):
    return path.read_text(errors="replace")


def _log_tail(path, lines=20):
    try:
        return "\n".join(read_log(path).splitlines()[-lines:])
    except OSError as exc:
        return f"<log unavailable: {exc}>"


def wait_for(producer, path, marker, timeout):
    started = time.monotonic()
    while time.monotonic() - started < timeout:
        if marker in read_log(path):
            return
        if producer.poll() is not None:
            raise RuntimeError(
                f"{path.name} exited rc={producer.returncode} while waiting for {marker} "
                f"after {time.monotonic() - started:.1f}s\n--- {path.name} tail ---\n{_log_tail(path)}")
        time.sleep(0.02)
    raise TimeoutError(
        f"{path.name} did not emit {marker} after {timeout}s\n--- {path.name} tail ---\n{_log_tail(path)}")


def wait_for_count(producer, path, marker, count, timeout):
    started = time.monotonic()
    while time.monotonic() - started < timeout:
        if read_log(path).count(marker) >= count:
            return
        if producer.poll() is not None:
            raise RuntimeError(
                f"{path.name} exited rc={producer.returncode} while waiting for {marker} x{count} "
                f"after {time.monotonic() - started:.1f}s\n--- {path.name} tail ---\n{_log_tail(path)}")
        time.sleep(0.02)
    raise TimeoutError(
        f"{path.name} did not emit {marker} x{count} after {timeout}s\n--- {path.name} tail ---\n{_log_tail(path)}")


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)
            raise
    if child.returncode:
        raise RuntimeError(f"{Path(child.args[0]).name} exited {child.returncode}")


def verify_registration_run(build, runtime, scenario, peer, peer_log, ue, ue_log, gnb):
    wait_for(peer, peer_log, "NR-PRODUCTION-REGISTRATION", 15)
    wait_for(peer, peer_log, "NR-REGISTRATION-IDLE-READY", 30)

    if scenario in ("registration-mobility", "registration-in-list"):
        wait_for(peer, peer_log, "NR-REGISTRATION-CHANGE-TAI tac=2", 15)
        subprocess.run(
            [build / "nr-cli", "imsi-999700000070001", "-e", "simulate-cell-change 2"],
            cwd=runtime, check=True, timeout=8,
        )

    marker = {
        "registration-periodic": "NR-REGISTRATION-PERIODIC-CONFIRMED",
        "registration-mobility": "NR-REGISTRATION-MOBILITY-CONFIRMED",
        "registration-in-list": "NR-REGISTRATION-IN-LIST-NO-UPDATE",
    }[scenario]
    wait_for(peer, peer_log, marker, 45)

    if scenario in ("registration-mobility", "registration-in-list"):
        status = subprocess.run(
            [build / "nr-cli", "imsi-999700000070001", "-e", "status"],
            cwd=runtime, check=True, timeout=8, capture_output=True, text=True,
        ).stdout
        if "current-tac: 2" not in status:
            raise RuntimeError("fixture TAI change did not reach the UE status")

    expected = {
        "registration-periodic": "Periodic Registration is successful",
        "registration-mobility": "Mobility Registration is successful",
        "registration-in-list": None,
    }[scenario]
    # The peer confirms right after sending the accept; the UE processes it asynchronously, so wait for the UE's own
    # completion line instead of sampling its log once (a one-shot read races the accept delivery).
    if expected is not None:
        wait_for(ue, ue_log, expected, 20)

    ue_evidence = read_log(ue_log)
    if ue_evidence.count("Initial Registration is successful") != 1:
        raise RuntimeError("registration update re-registered the UE")
    if scenario == "registration-in-list":
        if "Mobility Registration is successful" in ue_evidence or "Periodic Registration is successful" in ue_evidence:
            raise RuntimeError("in-list TAI change produced a registration update")
    else:
        wait_for(peer, peer_log, "NR-REGISTRATION-CLEANUP", 15)
        if "NR-REGISTRATION-REQUEST" not in read_log(peer_log):
            raise RuntimeError("peer did not receive the protected Registration Update")

    peer_evidence = read_log(peer_log)
    if peer_evidence.count("NR-PDU-SESSION psi=1") != 1:
        raise RuntimeError("registration update changed the PDU session count")
    if "NR-PDU-SESSION psi=2" in peer_evidence:
        raise RuntimeError("registration update created a duplicate PDU session")
    tun_for("10.70.1.2", present=True)

    stop(ue)
    stop(gnb)
    peer.stdin.write(b"q")
    peer.stdin.close()
    if peer.wait(timeout=8):
        raise RuntimeError("registration update cleanup acknowledgement failed")
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("registration update scenario leaked a TUN")
    print(f"RANWEAVE-NR-REGISTRATION-UPDATE-COMPLETE {scenario}", flush=True)


def verify_rrc_reject_run(build, runtime, output, peer, peer_log, ue, ue_log, gnb, gnb_log, relay):
    """A real RRC Reject aborts the UE Service Request and the production path later restores the same PDU session."""
    wait_for(peer, peer_log, "NR-CM-IDLE-READY n=1", 90)
    wait_for_count(ue, ue_log, "RRC Release received", 1, 20)
    wait_for_count(gnb, gnb_log, "NR signalling bearer resources cleared", 1, 20)
    peer.stdin.write(b"i")
    peer.stdin.flush()
    wait_for(ue, ue_log, "RRC Reject received", 20)
    wait_for(ue, ue_log, "RRC Establishment failure", 15)
    wait_for(ue, ue_log, "Service Request aborted by lower-layer failure", 15)
    require(relay.reject_injections >= 1, "relay did not inject any RRCReject")
    require(relay.blackout_drops == 0, "RRC Reject scenario unexpectedly suppressed heartbeats")
    relay.reject_active = False
    peer.stdin.write(b"r")
    peer.stdin.flush()
    wait_for(peer, peer_log, "NR-IDLE-SERVICE-RESTORED n=1", 120)
    peer_evidence = read_log(peer_log)
    if peer_evidence.count("NR-PDU-SESSION psi=1") != 1:
        raise RuntimeError("RRC Reject recovery changed the PDU session count")
    if "NR-PDU-SESSION-RESTORED psi=1" not in peer_evidence:
        raise RuntimeError("RRC Reject recovery did not restore the original PDU session")
    if ("NR-N3-UPLINK psi=1 payload=after-rrc-reject" not in peer_evidence or
            "NR-N3-DOWNLINK psi=1 payload=after-rrc-reject" not in peer_evidence):
        raise RuntimeError("RRC Reject recovery did not carry bidirectional user-plane traffic")
    ue_evidence = read_log(ue_log)
    if ue_evidence.count("Initial Registration is successful") != 1:
        raise RuntimeError("RRC Reject recovery re-registered the UE")
    if "Service Accept received" not in ue_evidence:
        raise RuntimeError("RRC Reject recovery never completed a real Service Request")
    stop(ue)
    stop(gnb)
    peer.stdin.write(b"q")
    peer.stdin.close()
    if peer.wait(timeout=8):
        raise RuntimeError("RRC Reject cleanup acknowledgement failed")
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("RRC Reject scenario leaked a TUN")
    print("RANWEAVE-NR-RRC-REJECT-RECOVERY-COMPLETE service-request-rrc-reject", flush=True)
    print("RANWEAVE-NR-INTEGRATION-COMPLETE: RRC Reject aborted the Service Request and restored the session",
          flush=True)


def verify_rlf_run(build, runtime, output, peer, peer_log, ue, ue_log, gnb, gnb_log, relay):
    """Run a real RLF, reconnect on a fresh radio epoch, replay stale SRB/DRB frames and restore the session."""
    wait_for(peer, peer_log, "NR-RLF-ARM", 90)
    wait_for(peer, peer_log, "NR-N3-UPLINK psi=1 payload=before-idle", 30)
    wait_for(peer, peer_log, "NR-N3-DOWNLINK psi=1 payload=before-idle", 30)

    # The relay captured genuine old-epoch SRB1 and DRB frames in both directions before the failure.
    expected_captures = {"srb-ul", "srb-dl", "drb-ul", "drb-dl"}
    require(set(relay.captured) == expected_captures,
            f"relay captured {sorted(relay.captured)}, expected {sorted(expected_captures)}")
    old_epoch = relay.old_epoch

    detected_before = read_log(ue_log).count("New signal detected for cell")
    relay.blackout = True
    wait_for(ue, ue_log, "Radio link failure detected", 30)
    wait_for(gnb, gnb_log, "NR signalling bearer resources cleared", 25)
    relay.blackout = False
    wait_for_count(ue, ue_log, "New signal detected for cell", detected_before + 1, 30)
    peer.stdin.write(b"r")
    peer.stdin.flush()
    wait_for(peer, peer_log, "NR-RLF-RESTORED-ARMED", 120)
    # The restored DRB must exist on the new epoch before the old DRB frames can be admitted to its ingress.
    wait_for_count(ue, ue_log, "NR UE DRB active PSI=1", 2, 30)

    # Replay the captured old-epoch frames through the current association envelope and observe the production
    # bearer ingress reject each of them by radio epoch.
    ue_srb_reject0 = read_log(ue_log).count("NR RLS rejected stale or misbound bearer frame")
    ue_drb_reject0 = read_log(ue_log).count("NR UE rejected DRB PDU")
    gnb_srb_reject0 = read_log(gnb_log).count("NR RLS rejected stale or misbound SRB1 frame")
    gnb_drb_reject0 = read_log(gnb_log).count("NR gNB rejected DRB PDU")
    injected = relay.inject_stale()
    require(set(injected) == expected_captures, f"stale injection incomplete: {injected}")
    wait_for_count(ue, ue_log, "NR RLS rejected stale or misbound bearer frame", ue_srb_reject0 + 1, 15)
    wait_for_count(ue, ue_log, "NR UE rejected DRB PDU", ue_drb_reject0 + 1, 15)
    wait_for_count(gnb, gnb_log, "NR RLS rejected stale or misbound SRB1 frame", gnb_srb_reject0 + 1, 15)
    wait_for_count(gnb, gnb_log, "NR gNB rejected DRB PDU", gnb_drb_reject0 + 1, 15)

    peer.stdin.write(b"s")
    peer.stdin.flush()
    wait_for(peer, peer_log, "NR-IDLE-SERVICE-RESTORED n=1", 120)
    peer_evidence = read_log(peer_log)
    if peer_evidence.count("NR-PDU-SESSION psi=1") != 1:
        raise RuntimeError("RLF recovery changed the PDU session count")
    if "NR-PDU-SESSION-RESTORED psi=1" not in peer_evidence:
        raise RuntimeError("RLF recovery did not restore the original PDU session")
    if ("NR-N3-UPLINK psi=1 payload=after-rlf" not in peer_evidence or
            "NR-N3-DOWNLINK psi=1 payload=after-rlf" not in peer_evidence):
        raise RuntimeError("RLF recovery did not carry fresh bidirectional user-plane traffic after stale injection")
    if read_log(ue_log).count("Initial Registration is successful") != 1:
        raise RuntimeError("RLF recovery re-registered the UE")
    if relay.blackout_drops == 0:
        raise RuntimeError("RLF scenario did not suppress heartbeats")
    if relay.stale_injections != 4:
        raise RuntimeError("RLF scenario did not replay all four stale frames")

    # Independent cryptographic verification of the restored epoch: new K_UPenc/K_UPint for DRB, new K_RRCenc/K_RRCint
    # for SRB, both discovered from the peer's own Annex A.9 serialization of the actual Service Request NAS COUNT.
    restored_keys = sorted(runtime.glob("as-reference-restored-*.key"))
    require(len(restored_keys) == 1, f"expected exactly one restored AS key, found {len(restored_keys)}")
    restored_epochs = sorted(relay.data.epoch_keys)
    require(len(restored_epochs) == 1, f"restored DRB epoch discovery failed: {restored_epochs}")
    new_epoch = restored_epochs[0]
    require(new_epoch > old_epoch, f"restored epoch {new_epoch} did not advance past {old_epoch}")
    # The strongest regression: the restored DRB reuses the old DRB/LCID/generation; only the epoch differs.
    old_drb = relay.captured["drb-ul"][RLS_BODY:]
    old_drb_id, old_lcid = old_drb[2], old_drb[3]
    old_generation = int.from_bytes(old_drb[12:16], "big")
    new_binding = relay.data.bindings.get(old_drb_id)
    require(new_binding is not None and new_binding[0] == new_epoch and
            new_binding[1] == old_generation and new_binding[2] == old_lcid,
            f"restored DRB binding {new_binding} did not reuse DRB={old_drb_id} LCID={old_lcid} "
            f"generation={old_generation} on epoch {new_epoch}")
    relay.data.verify_idle(runtime / "as-reference.key", peer_evidence)
    relay.verify_srb_epoch(restored_keys[0], new_epoch)
    if not any(s[0] in ("stale-injected",) for s in relay.events):
        raise RuntimeError("relay did not record stale-frame injection evidence")

    stop(ue)
    stop(gnb)
    peer.stdin.write(b"q")
    peer.stdin.close()
    if peer.wait(timeout=8):
        raise RuntimeError("RLF cleanup acknowledgement failed")
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("RLF scenario leaked a TUN")
    print("RANWEAVE-NR-RLF-RECOVERY-COMPLETE radio-link-failure-recovery", flush=True)
    print(f"RANWEAVE-NR-STALE-REJECTION-COMPLETE old-epoch={old_epoch} new-epoch={new_epoch} "
          f"frames={sorted(relay.stale_keys)}", flush=True)
    print("RANWEAVE-NR-INTEGRATION-COMPLETE: RLF detected by UE and gNB, stale SRB/DRB rejected, session restored",
          flush=True)


def verify_multi_amf_run(build, runtime, output, peer, peer_log, ue, ue_log, gnb, gnb_log):
    """Two AMF associations: a UE-associated release on the non-owning association must be refused by the gNB, and the
    original UE on its own association must be unaffected (it still releases normally)."""
    wait_for(peer, peer_log, "NR-MULTI-AMF-REGISTERED", 90)
    wait_for(peer, peer_log, "NR-MULTI-AMF-WRONG-ASSOCIATION-REJECTED", 30)
    wait_for(peer, peer_log, "NR-MULTI-AMF-ORIGINAL-INTACT", 30)
    wait_for(peer, peer_log, "NR-MULTI-AMF-ISOLATION-COMPLETE", 20)
    if read_log(ue_log).count("Initial Registration is successful") != 1:
        raise RuntimeError("multi-AMF isolation changed the UE registration count")
    stop(ue)
    stop(gnb)
    peer.stdin.write(b"q")
    peer.stdin.close()
    if peer.wait(timeout=8):
        raise RuntimeError("multi-AMF cleanup acknowledgement failed")
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("multi-AMF scenario leaked a TUN")
    print("RANWEAVE-NR-MULTI-AMF-ISOLATION-COMPLETE multi-amf-isolation", flush=True)


def verify_release_run(build, runtime, output, peer, peer_log, ue, ue_log, gnb, gnb_log, scenario):
    """UE Context Release lifecycle campaign: barrier ordering + exactly one Release Complete. The duplicate campaign
    additionally proves a repeated pending command is ignored and a late command does not resurrect the context."""
    markers = {
        "release-duplicate": "NR-RELEASE-DUPLICATE-COMPLETE",
        "release-legacy": "NR-RELEASE-LEGACY-COMPLETE",
    }
    if scenario == "release-duplicate":
        wait_for(peer, peer_log, "NR-RELEASE-DUPLICATE-SINGLE-CLEANUP", 60)
    wait_for(peer, peer_log, markers[scenario], 30)
    if read_log(ue_log).count("Initial Registration is successful") != 1:
        raise RuntimeError("release scenario changed the UE registration count")
    stop(ue)
    stop(gnb)
    peer.stdin.write(b"q")
    peer.stdin.close()
    if peer.wait(timeout=8):
        raise RuntimeError("release scenario cleanup acknowledgement failed")
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("release scenario leaked a TUN")
    tag = "DUPLICATE" if scenario == "release-duplicate" else "LEGACY"
    print(f"RANWEAVE-NR-RELEASE-{tag}-COMPLETE {scenario}", flush=True)


def _peer_fields(line):
    marker, _, tail = line.partition(" ")
    return marker, dict(field.split("=", 1) for field in tail.split() if "=" in field)


def _peer_records(text, markers):
    out = []
    for line in text.splitlines():
        marker, values = _peer_fields(line)
        if marker in markers:
            out.append((marker, values, line))
    return out


def _sessions_by_teid(text):
    sessions = {}
    for _marker, values, _line in _peer_records(text, ("NR-PDU-SESSION",)):
        entry = {"psi": int(values["psi"]), "qfi": int(values["qfi"]),
                 "ul_teid": int(values["ul-teid"]), "dl_teid": int(values["dl-teid"]),
                 "dnn": values.get("dnn")}
        sessions[(entry["ul_teid"], entry["dl_teid"])] = entry
    return sessions


def _n3_records_by_payload(text):
    records = {}
    for marker, values, _line in _peer_records(text, ("NR-N3-UPLINK", "NR-N3-DOWNLINK")):
        payload = values["payload"]
        require(payload not in records, f"duplicate N3 application receipt for {payload}")
        records[payload] = {
            "payload": payload, "psi": int(values["psi"]), "wire": bytes.fromhex(values["wire"]),
            "direction": "ul" if marker == "NR-N3-UPLINK" else "dl", "marker": marker,
        }
    return records


def _ipv4_checksum_ok(header):
    words = [int.from_bytes(header[i:i + 2], "big") for i in range(0, len(header), 2)]
    total = sum(words)
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return total == 0xffff


def _validate_n3_gpdu(record, session, direction, ue_ip, remote_ip):
    """Independently validate the real N3 G-PDU bytes for one direction: TEID, QFI/PDU-session container, inner IPv4
    addresses/ports, UDP payload and IPv4 checksum must all match the expected role."""
    wire = record["wire"]
    require(record["psi"] == session["psi"], f"{record['payload']}: N3 psi mismatch")
    require(record["direction"] == direction, f"{record['payload']}: N3 direction mismatch")
    require(len(wire) > 16, f"{record['payload']}: truncated N3 wire")
    total = len(wire) - 8
    require(wire[:2] == b"\x34\xff" and int.from_bytes(wire[2:4], "big") == total,
            f"{record['payload']}: unexpected N3 G-PDU header")
    teid = session["dl_teid"] if direction == "dl" else session["ul_teid"]
    qfi = session["qfi"]
    expected = (b"\x34\xff" + total.to_bytes(2, "big") + teid.to_bytes(4, "big")
                + bytes([0, 0, 0, 0x85, 1, 0x00 if direction == "dl" else 0x10, qfi, 0]))
    require(wire[:16] == expected, f"{record['payload']}: N3 TEID/QFI/PDU-session-container mismatch")
    ip = wire[16:]
    require(len(ip) >= 28 and ip[0] == 0x45 and ip[9] == 17 and
            int.from_bytes(ip[2:4], "big") == len(ip) and _ipv4_checksum_ok(ip[:20]),
            f"{record['payload']}: invalid inner IPv4 packet")
    src, dst = str(ipaddress.ip_address(ip[12:16])), str(ipaddress.ip_address(ip[16:20]))
    sport, dport = int.from_bytes(ip[20:22], "big"), int.from_bytes(ip[22:24], "big")
    udp_len = int.from_bytes(ip[24:26], "big")
    if direction == "ul":
        require(src == ue_ip and dst == remote_ip and sport == 41000 + session["psi"]
                and dport == 42000 + session["psi"],
                f"{record['payload']}: N3 uplink inner IP/ports do not match the UE role")
    else:
        require(src == remote_ip and dst == ue_ip and sport == 42000 + session["psi"]
                and dport == 41000 + session["psi"],
                f"{record['payload']}: N3 downlink inner IP/ports do not match the UE role")
    payload = ip[28:]
    require(udp_len == 8 + len(payload) and payload == record["payload"].encode(),
            f"{record['payload']}: N3 inner UDP payload mismatch")
    return ip, teid


def _decode_inner_payload(ip):
    require(len(ip) >= 28 and ip[0] == 0x45 and ip[9] == 17, "protected DRB plaintext is not IPv4/UDP")
    return ip[28:].decode()


def _sealed_epochs(oracle, gen, direction, drb, sn):
    return sorted({key[3] for key in oracle.sealed_gen
                   if key[0] == gen and key[1] == direction and key[2] == drb and key[4] == sn})


def _bind_ue_lifecycle(oracle, key_path, gen, tag, expected_payloads, n3_records, session, ue_ip, remote_ip,
                       optional_prefix=None):
    """STRICT per-UE/per-lifecycle/per-direction binding: every expected real N3 application receipt must correspond to
    an independently decrypted DRB SDU under this UE lifecycle key/capture-generation, with the exact direction, SDAP
    QFI, inner IP/UDP payload; no aggregate plaintext substring search is used."""
    hard = set(expected_payloads)
    frames = oracle.decode_packets_gen(key_path, gen)
    matched = {}
    for (direction, drb, sn), (qfi, ip) in sorted(frames.items()):
        payload = _decode_inner_payload(ip)
        if payload not in hard and not (optional_prefix and payload.startswith(optional_prefix)):
            raise RuntimeError(f"{tag} gen={gen}: unexpected protected payload {payload!r} in this lifecycle")
        require(payload not in matched, f"{tag} gen={gen}: duplicate protected frame for {payload!r}")
        want_direction = "ul" if direction == 0 else "dl"
        require(payload.endswith("-" + want_direction),
                f"{tag} gen={gen}: protected payload {payload!r} appeared in the wrong direction {want_direction}")
        require(qfi == session["qfi"], f"{tag} gen={gen}: protected payload {payload!r} QFI={qfi} != {session['qfi']}")
        epochs = _sealed_epochs(oracle, gen, direction, drb, sn)
        require(len(epochs) == 1, f"{tag} gen={gen}: ambiguous protected radio epoch for {payload!r}")
        matched[payload] = {
            "payload": payload, "direction": want_direction, "drb": drb, "sn": sn, "qfi": qfi,
            "capture_generation": gen, "radio_epoch": epochs[0], "key": key_path.name,
        }
    entries = []
    for payload in sorted(hard):
        direction = "ul" if payload.endswith("-ul") else "dl"
        require(payload in n3_records, f"{tag}: missing real N3 application receipt for {payload}")
        ip, teid = _validate_n3_gpdu(n3_records[payload], session, direction, ue_ip, remote_ip)
        require(payload in matched, f"{tag} gen={gen}: no protected DRB counterpart for {payload}")
        entry = dict(matched[payload])
        entry.update({
            "psi": session["psi"], "teid": teid, "ue_ip": ue_ip, "remote_ip": remote_ip,
            "n3_wire_sha256": hashlib.sha256(n3_records[payload]["wire"]).hexdigest(),
            "inner_ip_sha256": hashlib.sha256(ip).hexdigest(),
        })
        entries.append(entry)
    require({"ul", "dl"} <= {e["direction"] for e in entries}, f"{tag}: lifecycle lacks bidirectional binding")
    return entries, sorted({e["radio_epoch"] for e in entries}), sorted({e["drb"] for e in entries})


def _validate_single_bearer_unchanged(oracle, capture_generation, label):
    gens = sorted({key[0] for key in oracle.sealed_gen})
    drbs = sorted({key[2] for key in oracle.sealed_gen})
    epochs = sorted({key[3] for key in oracle.sealed_gen})
    require(gens == [capture_generation],
            f"{label}: expected only capture generation {capture_generation}, saw {gens}")
    require(drbs == [1], f"{label}: expected the single original DRB 1, saw {drbs}")
    require(len(epochs) == 1, f"{label}: multiple radio epochs on one unchanged bearer: {epochs}")
    binding = oracle.bindings.get(1)
    require(binding is not None and binding[0] == epochs[0],
            f"{label}: DRB binding {binding} does not match the single radio epoch {epochs[0]}")
    return {"capture_generations": gens, "drbs": drbs, "radio_epochs": epochs,
            "drb1_binding": [binding[0], binding[1], binding[2]]}


def _pycrate_overload_tool(args, timeout=20):
    """Invoke the independent Pycrate NGAP/RRC verifier script (PYTHONPATH must provide Pycrate 0.8.1)."""
    script = Path(__file__).resolve().with_name("nr_partial_reset_aper_pycrate.py")
    proc = subprocess.run([sys.executable, str(script), *args], capture_output=True, text=True, timeout=timeout,
                          env=os.environ.copy())
    if proc.returncode != 0:
        raise RuntimeError(f"Pycrate verifier {' '.join(args[:2])} failed rc={proc.returncode}: "
                           f"out={proc.stdout!r} err={proc.stderr!r}")
    text = proc.stdout.strip()
    if args and (args[0].startswith("--decode-") or args[0].startswith("--verify-")):
        return json.loads(text)
    return text


def _overload_marker(text, prefix):
    lines = [ln for ln in text.splitlines() if ln.startswith(prefix)]
    require(len(lines) == 1, f"expected exactly one {prefix!r} marker, saw {len(lines)}")
    return lines[0]


def _overload_kv(line):
    """Parse one overload marker line's whitespace key=value fields (no spaces in values expected)."""
    fields = {}
    for token in line.split()[1:]:
        if "=" in token:
            key, value = token.split("=", 1)
            fields[key] = value
    return fields



def _amf_info_fields(text):
    require("served-guami:" in text and "served-plmn:" in text,
            f"amf-info output lacks served-guami/served-plmn sections: {text!r}")
    head, served = text.split("served-guami:", 1)
    served_raw, plmn_raw = served.split("served-plmn:", 1)
    def one(raw, key):
        found = re.findall(rf"(?m)^\s*{key}:\s*(.*?)\s*$", raw)
        require(len(found) == 1, f"amf-info expected one {key}, saw {found!r} in {raw!r}")
        return found[0]
    def many(raw, key):
        return [v.strip() for v in re.findall(rf"(?m)^\s*(?:-\s+)?{key}:\s*(.*?)\s*$", raw)]
    def norm_null(values):
        return [None if v == "null" else v for v in values]
    return {
        "name": one(head, "name"), "capacity": int(one(head, "capacity")),
        "guami_plmns": many(served_raw, "plmn"),
        "regions": [int(v, 0) for v in many(served_raw, "region-id")],
        "sets": [int(v, 0) for v in many(served_raw, "set-id")],
        "pointers": [int(v, 0) for v in many(served_raw, "pointer")],
        "backups": norm_null(many(served_raw, "backup-amf")),
        "support_plmns": many(plmn_raw, "plmn"),
        "ssts": [int(v, 0) for v in many(plmn_raw, "sst")],
        "sds": norm_null(many(plmn_raw, "sd")),
    }


def _require_amf_state(fields, name, capacity, guami_plmns, regions, sets, pointers, backups,
                       support_plmns, ssts, sds, where):
    expected = {"name": name, "capacity": capacity, "guami_plmns": guami_plmns, "regions": regions,
                "sets": sets, "pointers": pointers, "backups": backups,
                "support_plmns": support_plmns, "ssts": ssts, "sds": sds}
    require(fields == expected, f"production amf-info mismatch {where}: got={fields!r} expected={expected!r}")

def run_isolated(build, output, parent_namespace, runtime, bearer_aware, scenario, full):
    # One unique run id per isolated run; the gNB witness sink and the peer both stamp it so the validator can join the
    # acceptance-point events with the peer-decoded N2 records of the same run (never by wall-clock ordering).
    run_id = f"{scenario}-{os.getpid()}-{output.name}"
    if scenario in (*PENDING_ACTIVITY_SCENARIOS, *NEGATIVE_ORDER_SCENARIOS, *D06_SCENARIOS, *D10_ALL, *AMF_RESTART):
        # Versioned run manifest for the strict witness validator: states the case/mode/run and the target the four
        # evidence packages are judged against. Only the witness-ON CI step consumes it; OFF runs keep their marker
        # checks and remain unchanged.
        witness_mode = "negative" if scenario in NEGATIVE_ORDER_SCENARIOS else "positive"
        (output / "manifest.json").write_text(json.dumps({
            "schema": "ngap-release-witness/4", "case": scenario, "mode": witness_mode, "slot": output.name,
            "run_id": run_id, "target_psi": 1, "target_amf_id": 301}, indent=2))
        if scenario in D06_SCENARIOS:
            # Structured D06 run manifest for the causal validator/batch (schema ngap-d06/1).
            (output / "d06-manifest.json").write_text(json.dumps({
                "schema": "ngap-d06/1", "case": scenario, "mode": "b" if scenario == "d06-b" else "a",
                "slot": output.name, "run_id": run_id, "target_psi": 1}, indent=2))
    if os.geteuid() or parent_namespace == os.readlink("/proc/self/ns/net"):
        raise RuntimeError("requires root in a new network namespace")
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("expected only loopback in the acceptance namespace")
    if not stat.S_ISCHR(os.stat("/dev/net/tun").st_mode):
        raise RuntimeError("/dev/net/tun is not a character device")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP):
        pass
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, timeout=5)
    print(f"RANWEAVE-NR-INTEGRATION-EXECUTED {os.readlink('/proc/self/ns/net')}", flush=True)
    ipv6_case = scenario in (*IP_SCENARIOS, *QOS_SCENARIOS)
    establish_via_cli = full and (scenario in ("success", "amf-restart-r07") or ipv6_case)
    # The gNB-initiated Full Reset is launched through the real management entry (nr-cli), so that scenario needs the
    # private CLI process table even though its UEs are driven by the peer (establish_via_cli stays false for it).
    enable_cli = (establish_via_cli or scenario in REGISTRATION_SCENARIOS or scenario in GNB_RESET
                  or scenario in GNB_PARTIAL or scenario in OVERLOAD or scenario in CONFIG_UPDATE
                  or scenario in CONFIG_CONTROL)
    if enable_cli:
        # nr-cli prunes entries unknown to its PID namespace. Give it a private table.
        table = Path("/tmp/RANWEAVE.proc-table")
        table.mkdir(exist_ok=True)
        if table.is_symlink():
            raise RuntimeError("CLI process table must be a directory")
        private_table = runtime / "proc-table"
        private_table.mkdir(mode=0o700)
        subprocess.run(["mount", "--bind", private_table, table], check=True, timeout=5)
    for kind, config in (("gnb", GNB), ("ue", UE)):
        if establish_via_cli and kind == "ue":
            config = config.replace("  - {type: 'IPv4', apn: 'beta', slice: {sst: 1}}\n", "")
        if ipv6_case and kind == "ue":
            config = config.replace("sessions:\n  - {type: 'IPv4', apn: 'alpha', slice: {sst: 1}}", "sessions: []")
        if scenario in (*IDLE_SCENARIOS, *REGISTRATION_SCENARIOS, *FAILURE_SCENARIOS) and kind == "ue":
            config = config.replace("  - {type: 'IPv4', apn: 'beta', slice: {sst: 1}}\n", "")
        if scenario in (*PENDING_ACTIVITY_SCENARIOS, *NEGATIVE_ORDER_SCENARIOS, *D06_SCENARIOS) and kind == "ue":
            # Only Alpha: Beta is never established in this campaign, so drop it to avoid an unrelated pending session
            # retrying after the release (Alpha is established and deliberately retained in CM-IDLE).
            config = config.replace("  - {type: 'IPv4', apn: 'beta', slice: {sst: 1}}\n", "")
        if kind == "gnb" and scenario in MULTI_AF_SCENARIOS:
            config = GNB_MULTI
        path = runtime / f"{kind}.yaml"
        if bearer_aware and kind == "ue":
            config = config.replace("gnbSearchList: [127.0.0.2]", "gnbSearchList: [127.0.0.4]")
        enabled = bearer_aware and not (kind == "ue" and scenario == "mismatch")
        profile = "rlsFullBearer" if full else "rlsBearerAware"
        if kind == "ue" and scenario == "drb-profile-mismatch":
            profile = "rlsBearerAware"
        path.write_text(config + (f"{profile}: true\n" if enabled else ""))
        path.chmod(0o600)
    children = []

    def start(binary, log, *args, input_pipe=False):
        environment = os.environ.copy()
        environment["RANWEAVE_NR_RUN_ID"] = run_id
        if scenario in D06_SCENARIOS:
            environment["RANWEAVE_D06_GATE_DIR"] = str(output)
            environment["RANWEAVE_D06_GATE_MODE"] = "b" if scenario == "d06-b" else "a"
        if scenario in D10_ALL and binary == "nr-integration-peer":
            environment["RANWEAVE_NR_DUAL_UE"] = "1"
            environment["RANWEAVE_NR_DUAL_MODE"] = {
                "d10-baseline": "baseline", "d10-release": "release",
                "d10-partial-reset": "partial-reset", "d10-full-reset": "full-reset",
                "gnb-full-reset": "gnb-full-reset",
                "gnb-partial-reset": "gnb-partial-reset",
                "gnb-partial-reset-control": "gnb-partial-reset-control",
                "overload-start-stop": "overload-start-stop",
                "overload-no-start-control": "overload-no-start-control",
                "amf-config-update": "amf-config-update",
                "amf-config-update-control": "amf-config-update-control"}.get(scenario, "control")
        if scenario in CONFIG_UPDATE and binary == "nr-integration-peer":
            environment["RANWEAVE_NR_CONFIG_UPDATE_FULL_HEX"] = _pycrate_overload_tool(
                ["--encode-amf-config-update", "full"])
            environment["RANWEAVE_NR_CONFIG_UPDATE_CAPACITY_HEX"] = _pycrate_overload_tool(
                ["--encode-amf-config-update", "capacity"])
            environment["RANWEAVE_NR_CONFIG_UPDATE_TNL_HEX"] = _pycrate_overload_tool(
                ["--encode-amf-config-update", "tnl"])
        if binary == "nr-gnb":
            environment["RANWEAVE_NGAP_WITNESS_FILE"] = str(output / "ngap-witness.jsonl")
        environment.pop("RANWEAVE_NR_FIXTURE_PROFILE", None)
        environment.pop("RANWEAVE_NR_FIXTURE_DATA_SCENARIO", None)
        environment.pop("RANWEAVE_NR_FIXTURE_CELL_CHANGE", None)
        if binary == "nr-ue" and scenario in REGISTRATION_SCENARIOS:
            environment["RANWEAVE_NR_FIXTURE_CELL_CHANGE"] = "1"
        if binary == "nr-integration-peer" and bearer_aware:
            environment["RANWEAVE_NR_FIXTURE_PROFILE"] = "success" if scenario in (
                "success", "loss", "release-pending", "mismatch") else scenario
            if full:
                environment["RANWEAVE_NR_FIXTURE_PROFILE"] = "full"
                environment["RANWEAVE_NR_FIXTURE_DATA_SCENARIO"] = scenario
            if scenario in MULTI_AF_SCENARIOS:
                environment["RANWEAVE_NR_MULTI_AMF"] = "1"
        if binary == "nr-integration-peer" and scenario in (*RELEASE_SCENARIOS, *LEGACY_RELEASE_SCENARIOS):
            environment["RANWEAVE_NR_RELEASE_SCENARIO"] = (
                "duplicate" if scenario == "release-duplicate" else "legacy")
        if binary == "nr-integration-peer" and scenario in SEQ_SCENARIOS:
            environment["RANWEAVE_NR_SEQUENTIAL"] = "1"
        with (output / log).open("xb") as stream:
            child = subprocess.Popen(
                [build / binary, *args], cwd=runtime, stdout=stream,
                stderr=subprocess.STDOUT, stdin=subprocess.PIPE if input_pipe else subprocess.DEVNULL,
                env=environment,
            )
        children.append(child)
        return child

    with contextlib.ExitStack() as cleanup:
        cleanup.callback(cleanup_children, children)
        # The relay keys its behaviour off the scenario name. The pending-activity campaign needs the relay to hold the
        # gNB's RRCReconfiguration (touching rrc-config-pending) so the setup transaction stays genuinely pending while
        # the peer injects the UE Context Release Command.
        relay_scenario = scenario
        relearn_scenarios = ("d10-partial-reset", "d10-full-reset", "gnb-full-reset", "gnb-partial-reset")
        relay = cleanup.enter_context(Relay(output, relay_scenario, full,
                                            runtime / "as-reference.key", build / "nr-integration-peer",
                                            relearn_ue=(scenario in relearn_scenarios))) if bearer_aware else None
        ip_socket = None
        if ipv6_case:
            ip_socket = cleanup.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            ip_socket.bind(("127.0.0.3", 2152))
        peer_log = output / "peer.log"
        peer = start("nr-integration-peer", peer_log.name, input_pipe=True)
        wait_for(peer, peer_log, "NR-CORE-PEER-READY", 4)
        gnb_log = output / "gnb.log"
        # The gNB-initiated Full Reset drives the real gNB management entry, so its CLI must be enabled for that scenario
        # (do NOT pass -l/--disable-cmd). Every other scenario keeps the CLI disabled as before.
        gnb = start("nr-gnb", gnb_log.name,
                    *(("-c", "gnb.yaml") if scenario in (*GNB_RESET, *GNB_PARTIAL, *OVERLOAD, *CONFIG_UPDATE, *CONFIG_CONTROL) else ("-l", "-c", "gnb.yaml")))
        if scenario == "barred":
            wait_for(peer, peer_log, "NG-SETUP-HELD", 8)
            result = verify_barred()
            (output / "rrc-reject.json").write_text(json.dumps(result) + "\n")
            stop(gnb)
            peer.stdin.write(b"q")
            peer.stdin.close()
            if peer.wait(timeout=5):
                raise RuntimeError("barred fixture cleanup failed")
            print("RANWEAVE-NR-BEARER-NEGATIVE-COMPLETE barred", flush=True)
            return
        wait_for(peer, peer_log, "NG-SETUP", 8)
        if scenario in AMF_RESTART:
            # R07: same configured endpoint goes down, the gNB (same process) observes the loss and auto-reconnects; only
            # after a fresh (generation 2) NG Setup is decoded do we start a NEW UE through the otherwise-normal path.
            peer.terminate()
            try:
                peer.wait(timeout=5)
            except subprocess.TimeoutExpired:
                peer.kill()
            wait_for(gnb, gnb_log, "Association terminated", 20)
            peer_log = output / "peer2.log"
            peer = start("nr-integration-peer", peer_log.name, input_pipe=True)
            wait_for_count(gnb, gnb_log, "NG Setup procedure is successful", 2, 40)
            wait_for(peer, peer_log, "NG-SETUP", 20)
            print("RANWEAVE-NR-AMF-RESTART-RECONNECTED", flush=True)
        if scenario in D10_ALL:
            mode = {"d10-baseline": "baseline", "d10-release": "release",
                    "d10-partial-reset": "partial-reset", "d10-full-reset": "full-reset",
                    "gnb-full-reset": "gnb-full-reset",
                    "gnb-partial-reset": "gnb-partial-reset",
                    "gnb-partial-reset-control": "gnb-partial-reset-control",
                    "overload-start-stop": "overload-start-stop",
                    "overload-no-start-control": "overload-no-start-control",
                    "amf-config-update": "amf-config-update",
                "amf-config-update-control": "amf-config-update-control"}.get(scenario, "control")
            # Dual-UE: two real UEs on one gNB, each via its own relay; probes are time-sliced (single UPF reader).
            ue_a = UE.replace("  - {type: 'IPv4', apn: 'beta', slice: {sst: 1}}\n", "").replace(
                "gnbSearchList: [127.0.0.2]", "gnbSearchList: [127.0.0.4]")
            (runtime / "ue.yaml").write_text(ue_a + "rlsFullBearer: true\n")
            (runtime / "ue.yaml").chmod(0o600)
            ue_b = (UE.replace("imsi-999700000070001", "imsi-999700000070002")
                    .replace("tunName: nrtest", "tunName: nrtest2")
                    .replace("gnbSearchList: [127.0.0.2]", "gnbSearchList: [127.0.0.5]")
                    .replace("  - {type: 'IPv4', apn: 'beta', slice: {sst: 1}}\n", ""))
            (runtime / "ue2.yaml").write_text(ue_b + "rlsFullBearer: true\n")
            (runtime / "ue2.yaml").chmod(0o600)
            if scenario in CONFIG_UPDATE + CONFIG_CONTROL:
                for cfg_name in ("gnb.yaml", "ue.yaml", "ue2.yaml"):
                    text = (runtime / cfg_name).read_text()
                    text = re.sub(r"(?m)^(key|op):.*$", r"\1: 'REDACTED_SYNTHETIC_FIXTURE'", text)
                    (output / f"sanitized-{cfg_name}").write_text(text)
            relay2 = cleanup.enter_context(Relay(output, scenario, True, runtime / "as-reference-ue2.key",
                                        build / "nr-integration-peer", bind=("127.0.0.5", 4997),
                                        wire_name="bearer-wire-ue2.json",
                                        relearn_ue=(scenario in ("d10-full-reset", "gnb-full-reset"))))
            ue_a_proc = start("nr-ue", "ue.log", "-l", "-r", "-c", "ue.yaml")
            wait_for(peer, peer_log, "NR-DUAL-UE-A-READY", 90)
            ue_b_log = output / "ue2.log"
            ue_b_proc = None
            _cli_state = {}

            def _gnb_cli(*args):
                if "node" not in _cli_state:
                    # Discover the gNB's registered CLI node name (derived from PLMN/gNB-ID at config load) rather than
                    # hard-coding it; --dump lists the nodes visible in this private PID/net namespace.
                    dump = subprocess.run([build / "nr-cli", "--dump"], cwd=runtime, timeout=10,
                                          capture_output=True, text=True)
                    gnb_names = [ln.strip() for ln in dump.stdout.splitlines()
                                 if ln.strip().startswith("RANWeave-gnb")]
                    require(gnb_names, f"no gNB node in nr-cli --dump: out={dump.stdout!r} err={dump.stderr!r}")
                    _cli_state["node"] = gnb_names[0]
                node = _cli_state["node"]
                proc = subprocess.run([build / "nr-cli", node, *args], cwd=runtime, timeout=10,
                                      capture_output=True, text=True)
                if proc.returncode != 0:
                    raise RuntimeError(f"nr-cli {node} {' '.join(args)} failed rc={proc.returncode} "
                                       f"out={proc.stdout!r} err={proc.stderr!r}")
                return proc

            if scenario not in ("overload-start-stop", "amf-config-update", "amf-config-update-control"):
                ue_b_proc = start("nr-ue", "ue2.log", "-l", "-r", "-c", "ue2.yaml")

            if scenario == "amf-config-update-control":
                # No-update control: A's pre protected probes are already received; capture production readback
                # before allowing ordinary B registration, with no Configuration Update request or response.
                wait_for(peer, peer_log, "NR-DUAL-CONFIG-CONTROL-PRE-READY ", 90)
                pre_text = read_log(peer_log)
                require("NR-N3-UPLINK" in pre_text and "a-pre-ul" in pre_text and
                        "a-pre-dl" in pre_text, "config control pre-service A probes missing")
                listing = _gnb_cli("-e", "amf-list").stdout
                (output / "config-control-amf-list-before.txt").write_text(listing)
                amf_match = re.search(r"id:\s*(\d+)", listing)
                require(amf_match is not None, f"could not parse AMF id from amf-list: {listing!r}")
                control_amf_id = amf_match.group(1)
                before_yaml = _gnb_cli("-e", f"amf-info {control_amf_id}").stdout
                (output / "config-control-amf-info-before.yaml").write_text(before_yaml)
                before_fields = _amf_info_fields(before_yaml)
                _require_amf_state(before_fields, "isolated-test-amf", 100,
                                   ["999/70"], [1], [1], [1], [None], ["999/70"], [1], [None],
                                   "before no-update control")
                peer.stdin.write(b"0")
                peer.stdin.flush()
                ue_b_log = output / "ue2.log"
                ue_b_proc = start("nr-ue", "ue2.log", "-l", "-r", "-c", "ue2.yaml")
                wait_for(peer, peer_log, "NR-DUAL-UE-B-READY ", 60)
                wait_for(peer, peer_log, "NR-DUAL-CONFIG-CONTROL-COMPLETE ", 90)
                after_yaml = _gnb_cli("-e", f"amf-info {control_amf_id}").stdout
                (output / "config-control-amf-info-after.yaml").write_text(after_yaml)
                after_fields = _amf_info_fields(after_yaml)
                require(after_fields == before_fields,
                        f"no-update control metadata changed: before={before_fields!r} after={after_fields!r}")
                (output / "config-control-amf-info-comparison.json").write_text(json.dumps({
                    "before": before_fields, "after": after_fields, "equal": True,
                    "note": "same nr-cli amf-info readback fields before and after ordinary B access; no config update",
                }, indent=2) + "\n")
            if scenario == "amf-config-update":
                # Production AMF Configuration Update positive. The peer sends independently Pycrate-encoded full,
                # capacity-only and unsupported TNL-bearing updates; production gNB ACKs/Fails on the same association,
                # and the harness verifies actual nr-cli amf-info readback before allowing each next phase.
                wait_for(peer, peer_log, "NR-DUAL-CONFIG-PRE-READY ", 90)
                pre_text = read_log(peer_log)
                require("NR-N3-UPLINK" in pre_text and "a-pre-ul" in pre_text and
                        "a-pre-dl" in pre_text, "config update pre-service A protected probes missing")
                listing = _gnb_cli("-e", "amf-list").stdout
                (output / "config-amf-list-before.txt").write_text(listing)
                amf_match = re.search(r"id:\s*(\d+)", listing)
                require(amf_match is not None, f"could not parse AMF id from amf-list: {listing!r}")
                config_amf_id = amf_match.group(1)
                before_yaml = _gnb_cli("-e", f"amf-info {config_amf_id}").stdout
                (output / "config-amf-info-before.yaml").write_text(before_yaml)
                _require_amf_state(_amf_info_fields(before_yaml), "isolated-test-amf", 100,
                                   ["999/70"], [1], [1], [1], [None], ["999/70"], [1], [None],
                                   "before any AMF Configuration Update")
                peer.stdin.write(b"0")
                peer.stdin.flush()
                # Causal handshake 1: peer already received ACK for full update; capture production readback.
                wait_for(peer, peer_log, "NR-DUAL-CONFIG-AFTER-FULL ", 30)
                after_full_yaml = _gnb_cli("-e", f"amf-info {config_amf_id}").stdout
                (output / "config-amf-info-after-full.yaml").write_text(after_full_yaml)
                _require_amf_state(_amf_info_fields(after_full_yaml), "config-amf", 100,
                                   ["999/70", "310/260"], [1, 2], [1, 300], [1, 12], [None, "backup-amf"],
                                   ["999/70", "310/260"], [1, 2, 7], [None, "0x010203", None],
                                   "after full metadata update and actual ACK")
                peer.stdin.write(b"1")
                peer.stdin.flush()
                # Causal handshake 2: capacity-only update ACK consumed; lists/scalars omitted must remain exact.
                wait_for(peer, peer_log, "NR-DUAL-CONFIG-AFTER-CAPACITY ", 30)
                after_cap_yaml = _gnb_cli("-e", f"amf-info {config_amf_id}").stdout
                (output / "config-amf-info-after-capacity.yaml").write_text(after_cap_yaml)
                _require_amf_state(_amf_info_fields(after_cap_yaml), "config-amf", 42,
                                   ["999/70", "310/260"], [1, 2], [1, 300], [1, 12], [None, "backup-amf"],
                                   ["999/70", "310/260"], [1, 2, 7], [None, "0x010203", None],
                                   "after capacity-only update and actual ACK")
                peer.stdin.write(b"2")
                peer.stdin.flush()
                # Causal handshake 3: unsupported TNL Failure actually received; readback must be last accepted state.
                wait_for(peer, peer_log, "NR-DUAL-CONFIG-READY-FOR-B ", 30)
                after_fail_yaml = _gnb_cli("-e", f"amf-info {config_amf_id}").stdout
                (output / "config-amf-info-after-failure.yaml").write_text(after_fail_yaml)
                _require_amf_state(_amf_info_fields(after_fail_yaml), "config-amf", 42,
                                   ["999/70", "310/260"], [1, 2], [1, 300], [1, 12], [None, "backup-amf"],
                                   ["999/70", "310/260"], [1, 2, 7], [None, "0x010203", None],
                                   "after unsupported TNL rejection")
                require("tnl-should-not-apply" not in after_fail_yaml, "TNL-proposed name leaked into state")
                (output / "config-tnl-should-not-apply.txt").write_text("tnl-should-not-apply\n")
                peer.stdin.write(b"b")
                peer.stdin.flush()
                # Start the second real independent UE process only after accepted readback + explicit Failure.
                ue_b_log = output / "ue2.log"
                ue_b_proc = start("nr-ue", "ue2.log", "-l", "-r", "-c", "ue2.yaml")
                wait_for(peer, peer_log, "NR-DUAL-UE-B-READY ", 60)
                wait_for(peer, peer_log, "NR-DUAL-CONFIG-COMPLETE ", 90)
            if scenario == "overload-start-stop":
                # Positive AMF Overload Start/Stop. Order is enforced causally by real protocol/log receipts and stdin
                # handshakes, never by fixed sleeps:
                #   A pre-service -> real Start (stream 0) -> gNB NGAP/RRC enforce=1 log -> launch B first attempt ->
                #   real B RRCReject(waitTime=5) + UE T302 started -> A during probes -> T302 expired (no forced retry)
                #   -> real Stop (stream 0) -> gNB policy cleared -> B's lawful T3511 retry reaches InitialUEMessage.
                # B is not started when OverloadStart is sent; no artificial rejection or restart is injected.
                initial_peer_text = read_log(peer_log)
                a_ready_line = _overload_marker(initial_peer_text, "NR-DUAL-UE-A-READY ")
                am = re.search(r"ran=(\d+) amf=(\d+) stream=(\d+) ul-teid=(\d+) dl-teid=(\d+)", a_ready_line)
                require(am is not None, f"cannot parse UE A ready marker: {a_ready_line!r}")
                ran_a, amf_a, stream_a, ul_teid_a, dl_teid_a = (int(x) for x in am.groups())
                (runtime / "a-overload-initial.key").write_bytes((runtime / "as-reference.key").read_bytes())

                wait_for(peer, peer_log, "NR-DUAL-OVERLOAD-START-SENT ", 40)
                text = read_log(peer_log)
                start_line = _overload_marker(text, "NR-DUAL-OVERLOAD-START-SENT ")
                sm = re.search(
                    r"hex=([0-9a-fA-F]+) stream=0 amf=301 action=reject_rrc_cr_signalling "
                    r"local=([0-9.]+):(\d+) peer=([0-9.]+):(\d+) pre=a-pre-ul,a-pre-dl", start_line)
                require(sm is not None, f"malformed Start marker: {start_line!r}")
                start_hex = sm.group(1).lower()
                require(sm.group(2) == "127.0.0.3" and int(sm.group(3)) == 38412 and sm.group(4) == "127.0.0.2",
                        f"Start transport endpoints do not match the accepted synthetic AMF/gNB association: {start_line!r}")
                require("NR-N3-UPLINK psi=1 payload=a-pre-ul" in text and
                        "NR-N3-DOWNLINK psi=1 payload=a-pre-dl" in text,
                        "Overload Start was sent before A's real pre-service protected traffic")
                before_line = _overload_marker(text, "NR-DUAL-OVERLOAD-PEER-RESOURCES ")
                bm = re.search(r"phase=before (count=1\|[^ ]+) A=([^ ]+) B=absent hasB=0", before_line)
                require(bm is not None, f"malformed before-Start peer resource record: {before_line!r}")
                a_resource = bm.group(2)
                before_digest = bm.group(1)
                (output / "overload-start.hex").write_text(start_hex + "\n")

                # Actual production gNB policy readiness is a hard prerequisite for starting B's attempt.
                wait_for(gnb, gnb_log, "AMF overload start accepted owner=", 15)
                wait_for(gnb, gnb_log, "NR RRC AMF overload policy revision=", 15)
                g0 = read_log(gnb_log)
                acc_lines = [ln for ln in g0.splitlines() if "AMF overload start accepted owner=" in ln]
                require(len(acc_lines) == 1, "expected exactly one accepted AMF OverloadStart in the gNB log")
                am_acc = re.search(
                    r"AMF overload start accepted owner=(\d+) generation=(\d+) revision=(\d+) stream=0 "
                    r"action=reject_rrc_cr_signalling action_present=1 supported=1 has_load_reduction=0 "
                    r"load_reduction_perc=0 has_nssai_list=0 kind=supported_amf_wide", acc_lines[0])
                require(am_acc is not None, f"unexpected accepted Start shape: {acc_lines[0]!r}")
                owner, generation, start_rev = (int(x) for x in am_acc.groups())
                require(owner > 0 and generation > 0 and start_rev >= 1, "invalid owner/generation/revision on Start")
                ngap_policy_lines = [ln for ln in g0.splitlines()
                                     if "[ngap]" in ln and "NR AMF overload policy revision=" in ln]
                require(len(ngap_policy_lines) == 1, "expected exactly one NGAP overload policy publication at Start")
                require(f"NR AMF overload policy revision={start_rev} owner={owner} generation={generation} "
                        "enforce=1 action=reject_rrc_cr_signalling reason=single_ready_supported "
                        "trigger=overload-start" in ngap_policy_lines[0],
                        f"unexpected NGAP active policy line: {ngap_policy_lines[0]!r}")
                rrc_policy_lines = [ln for ln in g0.splitlines() if "NR RRC AMF overload policy revision=" in ln]
                require(len(rrc_policy_lines) == 1 and
                        f"NR RRC AMF overload policy revision={start_rev} owner={owner} generation={generation} "
                        "enforce=1 action=reject_rrc_cr_signalling reason=single_ready_supported wait_time_s=5"
                        in rrc_policy_lines[0],
                        f"gNB RRC did not establish the actual active policy before B starts: {rrc_policy_lines!r}")
                require(g0.count("NG Setup procedure is successful") == 1,
                        "overload positive did not keep exactly one NG Setup")
                require("NR RRC overload reject" not in g0 and "NGAP pre-InitialUEMessage overload reject" not in g0,
                        "unexpected overload rejection before B started")
                print(f"RANWEAVE-NR-OVERLOAD-POLICY-READY owner={owner} generation={generation} revision={start_rev} "
                      "action=reject_rrc_cr_signalling enforce=1", flush=True)

                # Now (and only now) launch B's first ordinary registration attempt in its own real process.
                ue_b_proc = start("nr-ue", "ue2.log", "-l", "-r", "-c", "ue2.yaml")
                wait_for(gnb, gnb_log, "NR RRC overload reject UE[", 20)
                wait_for(ue_b_proc, ue_b_log, "RRC Reject received waitTime=5 seconds", 15)
                wait_for(ue_b_proc, ue_b_log, "RRC Establishment failure", 15)
                wait_for(ue_b_proc, ue_b_log, "RRC T302 started waitTime=5", 15)
                g1 = read_log(gnb_log)
                u1 = read_log(ue_b_log)
                rej_lines = [ln for ln in g1.splitlines() if "NR RRC overload reject UE[" in ln]
                require(len(rej_lines) == 1, "expected exactly one real early RRC overload rejection for B")
                rm = re.search(
                    r"NR RRC overload reject UE\[(\d+)\] cause=3 action=reject_rrc_cr_signalling "
                    r"revision=(\d+) owner=(\d+) generation=(\d+) wait_time_s=5", rej_lines[0])
                require(rm is not None, f"malformed RRC overload reject decision: {rej_lines[0]!r}")
                rejected_ue_id = int(rm.group(1))
                require(int(rm.group(2)) == start_rev and int(rm.group(3)) == owner and
                        int(rm.group(4)) == generation,
                        "RRC rejection did not consume the actual Start owner/generation/revision snapshot")
                require(u1.count("RRC Reject received waitTime=5 seconds") == 1 and
                        u1.count("RRC T302 started waitTime=5") == 1,
                        "B did not receive the real RRCReject/waitTime or did not arm real T302")
                require("RRC connection established" not in u1 and "Initial Registration is successful" not in u1,
                        "rejected B attempt fabricated a successful RRC/NAS establishment")
                require(f"RRC Setup for UE[{rejected_ue_id}]" not in g1 and
                        "NGAP pre-InitialUEMessage overload reject" not in g1,
                        "rejected B attempt created an RRC UE context or reached the NGAP pre-InitialUEMessage guard")
                require(g1.count("RRC Setup for UE[") == 1,
                        "gNB RRC created a UE context beyond A during the rejected B attempt")

                tm_rejected = [ev for ev in relay2.events if len(ev) == 4 and ev[0] == "TM"]
                ul_rejected = [ev for ev in tm_rejected if ev[1] == 0]
                dl_rejected = [ev for ev in tm_rejected if ev[1] == 1]
                require(len(ul_rejected) == 1 and len(dl_rejected) == 1,
                        f"expected one actual B RRCSetupRequest/RRCReject TM pair, saw ul={len(ul_rejected)} "
                        f"dl={len(dl_rejected)}")
                reject_request_hex = ul_rejected[0][3]
                reject_hex = dl_rejected[0][3]
                reject_request_dec = _pycrate_overload_tool(["--decode-rrc-setup-request", reject_request_hex])
                reject_dec = _pycrate_overload_tool(["--decode-rrc-reject", reject_hex])
                require(reject_request_dec["type"] == "rrcSetupRequest" and
                        reject_request_dec["establishmentCause"] == "mo-Signalling" and
                        reject_request_dec["establishmentCauseOrdinal"] == 3,
                        f"actual B RRCSetupRequest cause was not mo-Signalling: {reject_request_dec}")
                require(reject_dec["type"] == "rrcReject" and reject_dec["waitTime_present"] and
                        reject_dec["waitTime"] == 5 and reject_dec["waitTime_valid"],
                        f"actual B DL-CCCH RRCReject bytes did not decode with waitTime=5: {reject_dec}")
                (output / "overload-b-setup-request.hex").write_text(reject_request_hex + "\n")
                (output / "overload-b-reject.hex").write_text(reject_hex + "\n")
                (output / "overload-b-rrc-rejected.json").write_text(json.dumps({
                    "request": reject_request_dec, "reject": reject_dec,
                }, indent=2) + "\n")

                rejected_list = _gnb_cli("-e", "ue-list").stdout
                (output / "overload-ue-list-rejected.txt").write_text(rejected_list)
                require(rejected_list.count("ue-id:") == 1 and
                        re.search(rf"ran-ngap-id:\s*{ran_a}\b", rejected_list) is not None,
                        f"gNB UE index during B rejection is not exactly A (possible orphan B): {rejected_list!r}")
                require("NGAP pre-InitialUEMessage overload reject" not in read_log(gnb_log),
                        "early RRC overload rejection unexpectedly reached the NGAP pre-InitialUEMessage guard")

                # A-during protected probes while B's attempt is rejected and T302 is running.
                peer.stdin.write(b"p")
                peer.stdin.flush()
                wait_for(peer, peer_log, "NR-DUAL-OVERLOAD-A-DURING-READY ", 20)
                peer_text = read_log(peer_log)
                require("NR-N3-UPLINK psi=1 payload=a-during-ul" in peer_text and
                        "NR-N3-DOWNLINK psi=1 payload=a-during-dl" in peer_text,
                        "A did not complete real protected UL/DL during B's rejected attempt")
                during_line = _overload_marker(peer_text, "NR-DUAL-OVERLOAD-A-DURING-READY ")
                dm = re.search(r"NR-DUAL-OVERLOAD-A-DURING-READY (count=1\|[^ ]+) A=([^ ]+) B=absent hasB=0 "
                               r"inboundPending=0 (local=[^ ]+ peer=[^ ]+)", during_line)
                require(dm is not None and dm.group(1) == before_digest and dm.group(2) == a_resource,
                        f"A during peer resource receipt changed or lacks no-inbound/none-B evidence: {during_line!r}")

                # Real T302 expiry (waitTime=5) must occur before the Stop request; T3511 (10 s) is the longer NAS retry
                # timer, so no immediate forced RRC request may appear at T302 expiry.
                wait_for(ue_b_proc, ue_b_log, "RRC T302 expired access eligible expiry_count=1", 15)
                tm_after_t302 = [ev for ev in relay2.events if len(ev) == 4 and ev[0] == "TM"]
                require(len([ev for ev in tm_after_t302 if ev[1] == 0]) == 1 and
                        len([ev for ev in tm_after_t302 if ev[1] == 1]) == 1,
                        "T302 expiry forced an immediate RRC retry instead of waiting for longer NAS T3511")
                require(read_log(gnb_log).count("NR RRC overload reject UE[") == 1 and
                        read_log(ue_b_log).count("Initial Registration is successful") == 0,
                        "another rejection or registration occurred before the Stop handshake")

                # Send real Stop only after the observed T302 expiry; peer then waits causally for B's real retry.
                peer.stdin.write(b"s")
                peer.stdin.flush()
                wait_for(peer, peer_log, "NR-DUAL-OVERLOAD-STOP-SENT ", 20)
                peer_text = read_log(peer_log)
                stop_line = _overload_marker(peer_text, "NR-DUAL-OVERLOAD-STOP-SENT ")
                stm = re.search(r"hex=([0-9a-fA-F]+) stream=0 amf=301 local=127\.0\.0\.3:38412 "
                                r"peer=127\.0\.0\.2:\d+", stop_line)
                require(stm is not None, f"malformed Stop marker/transport endpoints: {stop_line!r}")
                stop_hex = stm.group(1).lower()
                (output / "overload-stop.hex").write_text(stop_hex + "\n")

                wire_verify = _pycrate_overload_tool([
                    "--verify-gnb-overload", "--start-hex", start_hex, "--stop-hex", stop_hex,
                    "--expected-action", "reject-rrc-cr-signalling"])
                require(wire_verify["pass"] and wire_verify["start"]["supported_amf_wide_shape"] and
                        wire_verify["stop"]["empty_shape"] and wire_verify["no_ngap_ack_procedure"],
                        f"independent Pycrate wire verification failed: {wire_verify}")
                (output / "overload-wire-verify.json").write_text(json.dumps(wire_verify, indent=2) + "\n")

                wait_for(gnb, gnb_log, "AMF overload stop cleared owner=", 15)
                wait_for(gnb, gnb_log, "reason=none trigger=overload-stop", 15)
                wait_for_count(gnb, gnb_log, "NR RRC AMF overload policy revision=", 2, 15)
                g2 = read_log(gnb_log)
                stop_cleared_lines = [ln for ln in g2.splitlines() if "AMF overload stop cleared owner=" in ln]
                require(len(stop_cleared_lines) == 1, "expected exactly one Stop-cleared log")
                stop_rev = start_rev + 1
                require(f"AMF overload stop cleared owner={owner} generation={generation} previous_revision={start_rev} "
                        f"revision={stop_rev} stream=0 previous_action=reject_rrc_cr_signalling" in stop_cleared_lines[0],
                        f"Stop-cleared evidence mismatched the Start owner/revision: {stop_cleared_lines[0]!r}")
                require("AMF overload stop idempotent" not in g2,
                        "single Stop was unexpectedly treated as idempotent/no-active-policy")
                ngap_policy_final = [ln for ln in g2.splitlines()
                                     if "[ngap]" in ln and "NR AMF overload policy revision=" in ln]
                require(len(ngap_policy_final) == 2 and
                        f"NR AMF overload policy revision={stop_rev} owner=0 generation=0 enforce=0 "
                        "action=unspecified reason=none trigger=overload-stop" in ngap_policy_final[-1],
                        f"NGAP Stop policy publication incorrect: {ngap_policy_final!r}")
                rrc_policy_final = [ln for ln in g2.splitlines() if "NR RRC AMF overload policy revision=" in ln]
                require(len(rrc_policy_final) == 2 and
                        f"NR RRC AMF overload policy revision={stop_rev} owner=0 generation=0 enforce=0 "
                        "action=unspecified reason=none wait_time_s=5" in rrc_policy_final[-1],
                        f"RRC Stop policy publication incorrect: {rrc_policy_final!r}")

                # B's lawful T3511 retry (after Stop) now reaches InitialUEMessage and registers as a fresh lifecycle.
                wait_for(peer, peer_log, "NR-DUAL-OVERLOAD-B-RECOVERY-READY ", 45)
                wait_for(ue_b_proc, ue_b_log, "Initial Registration is successful", 20)
                wait_for(peer, peer_log, "NR-DUAL-OVERLOAD-COMPLETE ", 90)
                print("RANWEAVE-NR-OVERLOAD-REAL-RECOVERY-OBSERVED", flush=True)

            if scenario == "overload-no-start-control":
                # Same single-AMF fixture with no OverloadStart/Stop; B registers normally as the second ordinary UE.
                wait_for(peer, peer_log, "NR-DUAL-OVERLOAD-CONTROL-PRE-READY ", 90)

            if scenario == "gnb-partial-reset":
                # gNB-initialized Partial Reset: both UEs are registered with real pre traffic. The REAL local
                # management entry (nr-cli -> gnb-side CLI -> NGAP task FIFO) selects exactly UE A; the peer receives
                # and actually retires A from its resource table, answers an ordered-list Partial ACK. Only A is
                # restarted after the gNB logs recovery ready; B stays on its original process/bearer.
                wait_for(peer, peer_log, "NR-DUAL-GNB-PARTIAL-PRE-READY", 90)
                pre_lines = [ln for ln in read_log(peer_log).splitlines()
                             if ln.startswith("NR-DUAL-GNB-PARTIAL-PRE-READY ")]
                require(len(pre_lines) == 1, "gnb-partial-reset missing unique PRE-READY marker")
                _pre_marker, pre = _peer_fields(pre_lines[0])
                ran_a, amf_a = int(pre["ranA"]), int(pre["amfA"])
                ran_b, amf_b = int(pre["ranB"]), int(pre["amfB"])
                listing = _gnb_cli("-e", "amf-list").stdout
                match = re.search(r"id:\s*(\d+)", listing)
                require(match is not None, f"could not parse AMF id from amf-list: {listing!r}")
                amf_id = match.group(1)
                ue_listing = _gnb_cli("-e", "ue-list").stdout
                require(ue_listing.count("ue-id:") >= 2,
                        f"ue-list does not show both UEs before the targeted reset: {ue_listing!r}")
                for label, value in (("ran-ngap-id", ran_a), ("ran-ngap-id", ran_b),
                                     ("amf-ngap-id", amf_a), ("amf-ngap-id", amf_b)):
                    require(re.search(rf"{label}:\s*{value}\b", ue_listing) is not None,
                            f"ue-list missing {label}={value}: {ue_listing!r}")
                trigger_out = _gnb_cli("-e", f"gnb-partial-reset {amf_id} {ran_a} {amf_a}").stdout
                (output / "gnb-partial-reset-trigger.txt").write_text(
                    f"amf-list:\n{listing}\nue-list:\n{ue_listing}\n"
                    f"trigger(gnb-partial-reset {amf_id} {ran_a} {amf_a}):\n{trigger_out}\n")
                require("gNB Partial Reset accepted" in trigger_out,
                        f"gNB Partial Reset was not accepted by the local management entry: {trigger_out!r}")
                print(f"RANWEAVE-NR-GNB-PARTIAL-TRIGGERED amf_id={amf_id} ran={ran_a} amf={amf_a}", flush=True)

                wait_for(peer, peer_log, "NR-DUAL-GNB-PARTIAL-ACK-SENT", 60)
                wait_for(gnb, gnb_log, "gNB-initiated Partial NG Reset", 60)
                wait_for(gnb, gnb_log, "recovery ready", 60)
                status_out = _gnb_cli("-e", f"gnb-reset-status {amf_id}").stdout
                (output / "gnb-partial-reset-status.txt").write_text(status_out)
                require("gNB Partial Reset" in status_out and "phase=COMPLETED" in status_out
                        and "wire-acked=yes" in status_out and "local-settled=1/1" in status_out,
                        f"gNB Partial Reset status did not reach the bounded completed state: {status_out!r}")
                # Snapshot both old keys only for the independent offline protection oracle analysis (kept in the
                # ephemeral runtime dir; never copied to reports/evidence).
                for src, dst in (("as-reference.key", "a-old.key"), ("as-reference-ue2.key", "b-old.key")):
                    (runtime / dst).write_bytes((runtime / src).read_bytes())
                wait_for(peer, peer_log, "NR-DUAL-A-RESTART-READY", 60)
                stop(ue_a_proc)
                ue_a_proc = start("nr-ue", "ue-restart.log", "-l", "-r", "-c", "ue.yaml")
            if scenario == "gnb-partial-reset-control":
                # No-Reset control for the new Partial fixture: no management trigger, no Reset, both original UEs
                # (process/context/DRB) remain untouched; both do pre/post protected bidirectional traffic.
                wait_for(peer, peer_log, "NR-DUAL-GNB-PARTIAL-CONTROL-PRE-READY", 90)
            if scenario == "d10-partial-reset":
                # The peer has reset A and is waiting for a fresh registration; reboot UE-A (same config) so it
                # re-accesses the SAME gNB association with a fresh UE context.
                wait_for(peer, peer_log, "NR-DUAL-A-RESTART-READY", 90)
                stop(ue_a_proc)
                ue_a_proc = start("nr-ue", "ue-restart.log", "-l", "-r", "-c", "ue.yaml")
            if scenario == "d10-full-reset":
                # Wait until the peer has performed the Full Reset and is about to re-access A. At this point BOTH A and B
                # are registered and still on their ORIGINAL (pre-Reset) keys; snapshot both old keys before any restart so
                # pre-Reset DRB frames can be independently decrypted after the re-access overwrites the key files.
                wait_for(peer, peer_log, "NR-DUAL-A-RESTART-READY", 90)
                for src, dst in (("as-reference.key", "a-old.key"), ("as-reference-ue2.key", "b-old.key")):
                    (runtime / dst).write_bytes((runtime / src).read_bytes())
                stop(ue_a_proc)
                ue_a_proc = start("nr-ue", "ue-restart.log", "-l", "-r", "-c", "ue.yaml")
                wait_for(peer, peer_log, "NR-DUAL-B-RESTART-READY", 90)
                stop(ue_b_proc)
                ue_b_proc = start("nr-ue", "ue2-restart.log", "-l", "-r", "-c", "ue2.yaml")
            if scenario == "gnb-full-reset":
                # Both UEs are registered with pre-Reset traffic; now trigger the gNB's OWN Full Reset through the real
                # management entry (nr-cli), NOT by the peer. The peer only receives and acknowledges.
                wait_for(peer, peer_log, "NR-DUAL-GNB-FULL-RESET-PRE-READY", 90)

                listing = _gnb_cli("-e", "amf-list").stdout
                match = re.search(r"id:\s*(\d+)", listing)
                require(match is not None, f"could not parse AMF id from amf-list: {listing!r}")
                amf_id = match.group(1)
                trigger_out = _gnb_cli("-e", f"gnb-full-reset {amf_id}").stdout
                (output / "gnb-reset-trigger.txt").write_text(
                    f"amf-list:\n{listing}\ntrigger(gnb-full-reset {amf_id}):\n{trigger_out}\n")
                require("accepted" in trigger_out.lower(), f"gNB Full Reset was not accepted: {trigger_out!r}")
                print(f"RANWEAVE-NR-GNB-RESET-TRIGGERED amf_id={amf_id}", flush=True)

                wait_for(peer, peer_log, "NR-DUAL-GNB-FULL-RESET-ACK-SENT", 60)
                # Restart the UEs only AFTER the gNB confirms recovery (peer ACK accepted AND all old targets' NGAP/GTP/
                # RRC retired); the gNB logs "recovery ready" exactly once when the operation completes.
                wait_for(gnb, gnb_log, "recovery ready", 60)
                for src, dst in (("as-reference.key", "a-old.key"), ("as-reference-ue2.key", "b-old.key")):
                    (runtime / dst).write_bytes((runtime / src).read_bytes())
                wait_for(peer, peer_log, "NR-DUAL-A-RESTART-READY", 60)
                stop(ue_a_proc)
                ue_a_proc = start("nr-ue", "ue-restart.log", "-l", "-r", "-c", "ue.yaml")
                wait_for(peer, peer_log, "NR-DUAL-B-RESTART-READY", 90)
                stop(ue_b_proc)
                ue_b_proc = start("nr-ue", "ue2-restart.log", "-l", "-r", "-c", "ue2.yaml")
            done_marker = {"baseline": "NR-DUAL-UE-BASELINE-COMPLETE", "release": "NR-DUAL-UE-RELEASE-COMPLETE",
                           "control": "NR-DUAL-UE-CONTROL-COMPLETE",
                           "partial-reset": "NR-DUAL-UE-PARTIAL-RESET-COMPLETE",
                           "full-reset": "NR-DUAL-UE-FULL-RESET-COMPLETE",
                           "gnb-full-reset": "NR-DUAL-UE-GNB-FULL-RESET-COMPLETE",
                           "gnb-partial-reset": "NR-DUAL-UE-GNB-PARTIAL-RESET-COMPLETE",
                           "gnb-partial-reset-control": "NR-DUAL-UE-GNB-PARTIAL-CONTROL-COMPLETE",
                           "overload-start-stop": "NR-DUAL-OVERLOAD-COMPLETE",
                           "overload-no-start-control": "NR-DUAL-UE-OVERLOAD-CONTROL-COMPLETE",
                           "amf-config-update": "NR-DUAL-CONFIG-COMPLETE",
                           "amf-config-update-control": "NR-DUAL-CONFIG-CONTROL-COMPLETE"}[mode]
            wait_for(peer, peer_log, done_marker, 150)
            text = read_log(peer_log)
            require("NR-DUAL-UE-B-READY" in text and "concurrency=timesliced" in text,
                    "dual run missing per-UE attribution markers")
            if mode == "baseline":
                for marker in ("dual-a-ul", "dual-a-dl", "dual-b-ul", "dual-b-dl"):
                    require(marker in text, f"dual baseline missing payload {marker}")
            elif mode == "full-reset":
                for m in ("a-pre-ul", "a-pre-dl", "b-pre-ul", "b-pre-dl",
                          "NR-DUAL-FULL-RESET-SENT", "NR-DUAL-FULL-RESET-ACK-CONFIRMED",
                          "NR-DUAL-A-REACCESS-READY", "NR-DUAL-B-REACCESS-READY",
                          "a-post-ul", "a-post-dl", "b-post-ul", "b-post-dl"):
                    require(m in text, f"full-reset missing marker {m}")
                require(read_log(output / "ue-restart.log").count("Initial Registration is successful") == 1,
                        "A re-access did not register exactly once")
                require(read_log(output / "ue2-restart.log").count("Initial Registration is successful") == 1,
                        "B re-access did not register exactly once")
                require("NR-DUAL-A-RELEASE-COMPLETE" not in text, "full-reset produced a UE Context Release Complete")
                require(text.count("NR-N3-UPLINK") >= 4 and text.count("NR-N3-DOWNLINK") >= 4,
                        "full-reset missing bidirectional N3 evidence")
                # Protection is a HARD gate: pre-Reset frames decrypt with the snapshot old key, post-Reset frames with
                # the fresh key, for BOTH A and B, binding each direction's real payload.
                bound_all = []
                plan = (
                    (relay.data if relay is not None else None, runtime / "a-old.key", runtime / "as-reference.key",
                     ("a-pre-ul", "a-pre-dl"), ("a-post-ul", "a-post-dl"), "A"),
                    (relay2.data if relay2 is not None else None, runtime / "b-old.key", runtime / "as-reference-ue2.key",
                     ("b-pre-ul", "b-pre-dl"), ("b-post-ul", "b-post-dl"), "B"),
                )
                for data, old_key, new_key, pre_names, post_names, tag in plan:
                    require(data is not None, f"full-reset {tag} protection oracle missing")
                    gens = sorted({k[0] for k in data.sealed_gen})
                    # The relay deterministically bumps the capture generation on the genuine UE re-access, so exactly
                    # two lifecycles (pre=gen 0, post=gen 1) must be present; no epoch/STI guessing.
                    require(gens == [0, 1], f"full-reset {tag} expected capture generations [0,1], saw {gens}")
                    frames_old = data.decode_packets_gen(old_key, 0)  # pre-Reset lifecycle, old key
                    frames_new = data.decode_packets_gen(new_key, 1)  # post-Reset lifecycle, fresh key
                    plain_old = b"".join(ip for _k, (_q, ip) in sorted(frames_old.items()))
                    plain_new = b"".join(ip for _k, (_q, ip) in sorted(frames_new.items()))
                    for nm in pre_names:
                        require(nm.encode() in plain_old, f"{tag} pre-Reset protection missing {nm}")
                    for nm in post_names:
                        require(nm.encode() in plain_new, f"{tag} post-Reset protection missing {nm}")
                    bound_all.extend(list(pre_names) + list(post_names))
                (output / "d10-protection-bind.json").write_text(json.dumps({"bound_payloads": bound_all}) + "\n")
                print(f"RANWEAVE-NR-D10-FULL-PROTECTION-BOUND payloads={','.join(bound_all)}", flush=True)
            elif mode == "gnb-full-reset":
                for m in ("a-pre-ul", "a-pre-dl", "b-pre-ul", "b-pre-dl",
                          "NR-DUAL-GNB-FULL-RESET-PRE-READY", "NR-DUAL-GNB-FULL-RESET-RECEIVED",
                          "NR-DUAL-GNB-PEER-RESOURCES-RETIRED", "NR-DUAL-GNB-FULL-RESET-ACK-SENT",
                          "NR-DUAL-A-REACCESS-READY", "NR-DUAL-B-REACCESS-READY",
                          "a-post-ul", "a-post-dl", "b-post-ul", "b-post-dl"):
                    require(m in text, f"gnb-full-reset missing marker {m}")
                require(read_log(output / "ue-restart.log").count("Initial Registration is successful") == 1,
                        "A re-access did not register exactly once")
                require(read_log(output / "ue2-restart.log").count("Initial Registration is successful") == 1,
                        "B re-access did not register exactly once")
                require("NR-DUAL-A-RELEASE-COMPLETE" not in text,
                        "gnb-full-reset produced a UE Context Release Complete")
                require(text.count("NR-N3-UPLINK") >= 4 and text.count("NR-N3-DOWNLINK") >= 4,
                        "gnb-full-reset missing bidirectional N3 evidence")
                gnb_text = read_log(gnb_log)
                require(gnb_text.count("NG Setup procedure is successful") == 1,
                        "gnb-full-reset did not keep exactly one NG Setup on the same association")
                require("Association terminated" not in gnb_text,
                        "gnb-full-reset terminated/recreated the N2 association")
                require(gnb_text.count("UE[2] new signal detected") == 1,
                        "gnb-full-reset re-established B more than once")
                retired_lines = [ln for ln in text.splitlines()
                                 if ln.startswith("NR-DUAL-GNB-PEER-RESOURCES-RETIRED ")]
                require(len(retired_lines) == 1, "gnb-full-reset missing one peer resource retirement receipt")
                _r_marker, rvals = _peer_fields(retired_lines[0])
                require(rvals["after"].startswith("count=0") and rvals["receipt"].endswith("retired=2;after=0"),
                        f"peer Full resource retirement receipt is incomplete: {retired_lines[0]!r}")
                # The gNB (not the peer) sent the request; keep the real on-wire request/ACK hex for INDEPENDENT Pycrate
                # decode (the harness itself only records; the offline gate decodes with the external implementation).
                req = re.search(r"NR-DUAL-GNB-FULL-RESET-RECEIVED hex=([0-9a-fA-F]+)", text)
                ack = re.search(r"NR-DUAL-GNB-FULL-RESET-ACK-SENT hex=([0-9a-fA-F]+)", text)
                require(req is not None and ack is not None, "gnb-full-reset missing on-wire request/ACK hex")
                (output / "gnb-reset-request.hex").write_text(req.group(1) + "\n")
                (output / "gnb-reset-ack.hex").write_text(ack.group(1) + "\n")
                # STRICT per-UE/lifecycle/direction binding (no aggregate substring search): pre frames with the
                # snapshot old keys, post frames with the fresh keys, exact N3 G-PDU <-> DRB SDAP/PDCP match.
                require(len(_peer_records(text, ("NR-DUAL-UE-A-READY",))) == 1
                        and len(_peer_records(text, ("NR-DUAL-UE-B-READY",))) == 1
                        and len(_peer_records(text, ("NR-DUAL-A-REACCESS-READY",))) == 1
                        and len(_peer_records(text, ("NR-DUAL-B-REACCESS-READY",))) == 1,
                        "gnb-full-reset missing unique per-UE ready/reaccess markers")
                a_ready = _peer_records(text, ("NR-DUAL-UE-A-READY",))[0][1]
                b_ready = _peer_records(text, ("NR-DUAL-UE-B-READY",))[0][1]
                a_new = _peer_records(text, ("NR-DUAL-A-REACCESS-READY",))[0][1]
                b_new = _peer_records(text, ("NR-DUAL-B-REACCESS-READY",))[0][1]
                sessions = _sessions_by_teid(text)
                n3 = _n3_records_by_payload(text)
                a_old_key, a_new_key = runtime / "a-old.key", runtime / "as-reference.key"
                b_old_key, b_new_key = runtime / "b-old.key", runtime / "as-reference-ue2.key"
                require(a_old_key.read_bytes() != a_new_key.read_bytes(),
                        "gnb-full-reset A did not derive a fresh AS key on re-access")
                require(b_old_key.read_bytes() != b_new_key.read_bytes(),
                        "gnb-full-reset B did not derive a fresh AS key on re-access")
                a_old_e, a_old_eps, _ = _bind_ue_lifecycle(
                    relay.data, a_old_key, 0, "gnb-full A-old", ("a-pre-ul", "a-pre-dl"), n3,
                    sessions[(int(a_ready["ul-teid"]), int(a_ready["dl-teid"]))], "10.70.1.2", "10.70.1.9")
                a_new_e, a_new_eps, _ = _bind_ue_lifecycle(
                    relay.data, a_new_key, 1, "gnb-full A-new", ("a-post-ul", "a-post-dl"), n3,
                    sessions[(int(a_new["ul-teid"]), int(a_new["dl-teid"]))], "10.70.1.2", "10.70.1.9")
                b_old_e, b_old_eps, _ = _bind_ue_lifecycle(
                    relay2.data, b_old_key, 0, "gnb-full B-old", ("b-pre-ul", "b-pre-dl"), n3,
                    sessions[(int(b_ready["ul-teid"]), int(b_ready["dl-teid"]))], "10.71.1.2", "10.71.1.9")
                b_new_e, b_new_eps, _ = _bind_ue_lifecycle(
                    relay2.data, b_new_key, 1, "gnb-full B-new", ("b-post-ul", "b-post-dl"), n3,
                    sessions[(int(b_new["ul-teid"]), int(b_new["dl-teid"]))], "10.71.1.2", "10.71.1.9")
                # Fresh RRC contexts may reuse a numeric RLS radio epoch; require distinct fresh session/IDs and
                # capture-generation-bound old/new protection instead.
                require(int(a_new["ul-teid"]) != int(a_ready["ul-teid"])
                        and int(a_new["dl-teid"]) != int(a_ready["dl-teid"])
                        and int(b_new["ul-teid"]) != int(b_ready["ul-teid"])
                        and int(b_new["dl-teid"]) != int(b_ready["dl-teid"]),
                        "gnb-full-reset did not establish fresh per-UE session/TEID mappings for both UEs")
                require(sorted({k[0] for k in relay.data.sealed_gen}) == [0, 1]
                        and sorted({k[0] for k in relay2.data.sealed_gen}) == [0, 1],
                        "gnb-full-reset capture generations are not [0,1] for both UEs")
                bound_all = [e["payload"] for e in a_old_e + a_new_e + b_old_e + b_new_e]
                (output / "d10-protection-bind.json").write_text(json.dumps({
                    "mode": "gnb-full-reset", "scenario": scenario, "run_id": run_id,
                    "bound_payloads": bound_all,
                    "A_old": {"capture_generation": 0, "radio_epochs": a_old_eps, "bindings": a_old_e},
                    "A_new": {"capture_generation": 1, "radio_epochs": a_new_eps, "bindings": a_new_e},
                    "B_old": {"capture_generation": 0, "radio_epochs": b_old_eps, "bindings": b_old_e},
                    "B_new": {"capture_generation": 1, "radio_epochs": b_new_eps, "bindings": b_new_e},
                }, indent=2) + "\n")
                print(f"RANWEAVE-NR-GNB-RESET-PROTECTION-BOUND payloads={','.join(bound_all)}", flush=True)
            elif mode == "gnb-partial-reset":
                for m in ("a-pre-ul", "a-pre-dl", "b-pre-ul", "b-pre-dl",
                          "NR-DUAL-GNB-PARTIAL-PRE-READY", "NR-DUAL-GNB-PARTIAL-RECEIVED",
                          "NR-DUAL-GNB-PARTIAL-PEER-RECEIPT", "NR-DUAL-GNB-PARTIAL-PEER-A-RETIRED",
                          "NR-DUAL-GNB-PARTIAL-PEER-B-PRESERVED", "NR-DUAL-GNB-PARTIAL-ACK-SENT",
                          "NR-DUAL-A-REACCESS-READY", "a-post-ul", "a-post-dl", "b-post-ul", "b-post-dl"):
                    require(m in text, f"gnb-partial-reset missing marker {m}")
                require("NR-DUAL-B-REACCESS-READY" not in text,
                        "gnb-partial-reset re-registered/restarted UE B")
                require("NR-DUAL-A-RELEASE-COMPLETE" not in text,
                        "gnb-partial-reset produced a UE Context Release Complete")
                require(read_log(output / "ue-restart.log").count("Initial Registration is successful") == 1,
                        "A re-access did not register exactly once")
                ue2_text = read_log(output / "ue2.log")
                require(ue2_text.count("Initial Registration is successful") == 1,
                        "B re-registered across the A-only Partial Reset")
                require(ue2_text.count("NR UE DRB active") == 1,
                        "B DRB was rebuilt/duplicated across the A-only Partial Reset")
                gnb_text = read_log(gnb_log)
                require("gNB-initiated Full NG Reset" not in gnb_text,
                        "gNB Partial scenario unexpectedly executed the Full Reset path")
                require(gnb_text.count("NG Setup procedure is successful") == 1,
                        "gNB Partial scenario did not keep exactly one NG Setup on the same association")
                require(gnb_text.count("gNB-initiated Partial NG Reset") >= 2
                        and "recovery ready" in gnb_text and "COMPLETE for AMF" in gnb_text,
                        "gNB did not log the gNB-initiated Partial send+completion/recovery ready")
                require("Association terminated" not in gnb_text,
                        "gNB Partial scenario terminated/recreated the N2 association")
                require(gnb_text.count("UE[2] new signal detected") == 1,
                        "B was re-established (second new-signal) across the A-only Partial Reset")
                require(len(_peer_records(text, ("NG-SETUP",))) == 1,
                        "gNB Partial scenario did not keep exactly one NG Setup")
                require(len(_peer_records(text, ("NR-DUAL-UE-A-READY",))) == 1
                        and len(_peer_records(text, ("NR-DUAL-UE-B-READY",))) == 1,
                        "gnb-partial-reset missing unique initial UE ready markers")

                pre_recs = _peer_records(text, ("NR-DUAL-GNB-PARTIAL-PRE-READY",))
                rec_recs = _peer_records(text, ("NR-DUAL-GNB-PARTIAL-RECEIVED",))
                re_recs = _peer_records(text, ("NR-DUAL-A-REACCESS-READY",))
                require(len(pre_recs) == 1 and len(rec_recs) == 1 and len(re_recs) == 1,
                        "gnb-partial-reset missing unique pre-reset/receive/reaccess records")
                pre = pre_recs[0][1]
                ran_a, amf_a = int(pre["ranA"]), int(pre["amfA"])
                ran_b, amf_b = int(pre["ranB"]), int(pre["amfB"])
                stream_a, stream_b = int(pre["streamA"]), int(pre["streamB"])
                ul_a, dl_a = int(pre["ulTeidA"]), int(pre["dlTeidA"])
                ul_b, dl_b = int(pre["ulTeidB"]), int(pre["dlTeidB"])
                new_a = re_recs[0][1]
                ran_a2, amf_a2 = int(new_a["ran"]), int(new_a["amf"])
                ul_a2, dl_a2 = int(new_a["ul-teid"]), int(new_a["dl-teid"])
                require(ran_a != ran_b and amf_a != amf_b and ul_a != ul_b and dl_a != dl_b,
                        "dual-UE initial identities/TEIDs are not distinct")
                require(amf_a2 == amf_a and ran_a2 != ran_a and ul_a2 != ul_a and dl_a2 != dl_a,
                        "A re-access did not enter a fresh context/session mapping")

                # Real on-wire normal request/ACK bytes (independent Pycrate consumes these raw hex bytes offline).
                rreq = re.search(r"NR-DUAL-GNB-PARTIAL-RECEIVED hex=([0-9a-fA-F]+) item_count=(\d+) "
                                 r"ran=(\d+) amf=(\d+)", text)
                rack = re.search(r"NR-DUAL-GNB-PARTIAL-ACK-SENT hex=([0-9a-fA-F]+)", text)
                require(rreq is not None and rack is not None,
                        "gnb-partial-reset missing normal request/ACK hex or decoded target")
                require(int(rreq.group(2)) == 1 and int(rreq.group(3)) == ran_a
                        and int(rreq.group(4)) == amf_a,
                        "gNB Partial NG Reset request list was not exactly the selected UE-A request item")
                (output / "gnb-partial-reset-request.hex").write_text(rreq.group(1) + "\n")
                (output / "gnb-partial-reset-ack.hex").write_text(rack.group(1) + "\n")

                sessions = _sessions_by_teid(text)
                sess_a_old = sessions.get((ul_a, dl_a))
                sess_a_new = sessions.get((ul_a2, dl_a2))
                sess_b = sessions.get((ul_b, dl_b))
                require(sess_a_old is not None and sess_a_new is not None and sess_b is not None,
                        "missing real PDU-session establishment record for A-old/A-new/B")
                qfi = sess_a_old["qfi"]
                require(sess_a_new["qfi"] == qfi and sess_b["qfi"] == qfi,
                        "session QFI changed across the A-only Partial Reset")

                # Synthetic-AMF actual resource table receipt: item presence/value matches A; action=retired before ACK;
                # B mapping is identical before/after.
                receipts = [ln for ln in text.splitlines()
                            if ln.startswith("NR-DUAL-GNB-PARTIAL-PEER-RECEIPT ")]
                require(len(receipts) == 1, "missing unique synthetic-AMF resource receipt")
                receipt = receipts[0].split(" ", 1)[1]
                a_before = (f"amf={amf_a};ran={ran_a};stream={stream_a};active=1;"
                            f"psi={sess_a_old['psi']};qfi={qfi};ul={ul_a};dl={dl_a}")
                b_mapping = (f"amf={amf_b};ran={ran_b};stream={stream_b};active=1;"
                             f"psi={sess_b['psi']};qfi={qfi};ul={ul_b};dl={dl_b}")
                expected_receipt = (
                    "requested=1;before=2;items=["
                    f"{{amf_present=1;amf={amf_a};ran_present=1;ran={ran_a};action=retired;"
                    f"before={a_before};after=absent}}];retired=1;not_found=0;after=1")
                require(receipt == expected_receipt,
                        f"AMF A-retirement receipt is not the actual item-scoped resource-table action: "
                        f"got={receipt!r} expected={expected_receipt!r}")
                a_ret = _peer_records(text, ("NR-DUAL-GNB-PARTIAL-PEER-A-RETIRED",))
                b_pre = _peer_records(text, ("NR-DUAL-GNB-PARTIAL-PEER-B-PRESERVED",))
                require(len(a_ret) == 1 and len(b_pre) == 1,
                        "missing peer A-retired/B-preserved resource state records")
                require(a_ret[0][1]["before"] == a_before and a_ret[0][1]["after"] == "absent",
                        "peer A resource before/after state does not show actual retirement")
                require(b_pre[0][1]["before"] == b_mapping and b_pre[0][1]["after"] == b_mapping,
                        "peer B original resource mapping was not preserved exactly")

                lines = text.splitlines()

                def _line_no(marker):
                    hits = [i for i, ln in enumerate(lines) if ln.startswith(marker)]
                    require(len(hits) == 1, f"expected exactly one {marker} line in the peer trace")
                    return hits[0]

                n_received = _line_no("NR-DUAL-GNB-PARTIAL-RECEIVED ")
                n_receipt = _line_no("NR-DUAL-GNB-PARTIAL-PEER-RECEIPT ")
                n_a_ret = _line_no("NR-DUAL-GNB-PARTIAL-PEER-A-RETIRED ")
                n_b_pres = _line_no("NR-DUAL-GNB-PARTIAL-PEER-B-PRESERVED ")
                n_ack = _line_no("NR-DUAL-GNB-PARTIAL-ACK-SENT ")
                require(n_received < n_receipt < n_a_ret < n_ack and n_receipt < n_b_pres < n_ack,
                        "peer retirement receipt does not precede the Partial NG Reset Acknowledge")

                during_lines = [ln for ln in lines if ln.startswith("NR-DUAL-GNB-PARTIAL-B-DURING-")]
                require(len(during_lines) == 2,
                        f"expected two result records for B during-reset probe, saw {during_lines}")
                observed_during = []
                unobserved_during = []
                for line in during_lines:
                    d_marker, dvals = _peer_fields(line)
                    require(dvals["direction"] in ("ul", "dl") and
                            dvals["payload"] == f"b-during-{dvals['direction']}",
                            f"malformed B during-reset probe result: {line!r}")
                    if d_marker.endswith("-OK"):
                        observed_during.append({"direction": dvals["direction"], "payload": dvals["payload"]})
                    elif d_marker.endswith("-NOT-ESTABLISHED"):
                        unobserved_during.append({"direction": dvals["direction"], "payload": dvals["payload"]})
                    else:
                        raise RuntimeError(f"unexpected B during-reset probe marker: {d_marker!r}")
                require(len({d["direction"] for d in observed_during + unobserved_during}) == 2,
                        "B during-reset probe did not cover both directions exactly once")
                n_during = [i for i, ln in enumerate(lines)
                            if ln.startswith("NR-DUAL-GNB-PARTIAL-B-DURING-")]
                require(all(n_b_pres < i < n_ack for i in n_during),
                        "B during-window probes were not actually between peer retirement and the ACK")
                observed_names = sorted(d["payload"] for d in observed_during)
                if not observed_during:
                    b_during_window = "NOT_ESTABLISHED"
                elif len(observed_during) == 2:
                    b_during_window = "ESTABLISHED_BOTH_DIRECTIONS_BETWEEN_PEER_RETIREMENT_AND_ACK"
                else:
                    b_during_window = "PARTIAL_" + observed_during[0]["direction"].upper()

                n3 = _n3_records_by_payload(text)
                a_old_key, a_new_key = runtime / "a-old.key", runtime / "as-reference.key"
                b_old_key, b_final_key = runtime / "b-old.key", runtime / "as-reference-ue2.key"
                require(a_old_key.read_bytes() != a_new_key.read_bytes(),
                        "A did not derive a fresh AS key after the Partial Reset")
                require(b_old_key.read_bytes() == b_final_key.read_bytes(),
                        "B AS key changed across the A-only Partial Reset")

                a_old_e, a_old_eps, a_old_drbs = _bind_ue_lifecycle(
                    relay.data, a_old_key, 0, "A-old", ("a-pre-ul", "a-pre-dl"), n3,
                    sess_a_old, "10.70.1.2", "10.70.1.9")
                a_new_e, a_new_eps, a_new_drbs = _bind_ue_lifecycle(
                    relay.data, a_new_key, 1, "A-new", ("a-post-ul", "a-post-dl"), n3,
                    sess_a_new, "10.70.1.2", "10.70.1.9")
                require(sorted({k[0] for k in relay.data.sealed_gen}) == [0, 1],
                        "A capture generations are not pre=0/post=1 lifecycle-bound")
                # A fresh RRC context may reuse a numeric RLS radio epoch (fixture starts each new UE context at 1);
                # lifecycle separation is proven by fresh RAN ID/TEIDs/AS key plus capture-generation-bound protection.
                require(a_old_eps and a_new_eps and sorted(a_old_drbs) == [1] and sorted(a_new_drbs) == [1],
                        "A pre/post lifecycles are not independently present on DRB 1")
                require(all(b["payload"] in ("a-pre-ul", "a-pre-dl") for b in a_old_e)
                        and all(b["payload"] in ("a-post-ul", "a-post-dl") for b in a_new_e),
                        "A old/new payloads are not bound to their own capture generation/key")

                b_expected = ["b-pre-ul", "b-pre-dl", "b-post-ul", "b-post-dl"] + observed_names
                b_e, b_eps, b_drbs = _bind_ue_lifecycle(
                    relay2.data, b_old_key, 0, "B", tuple(b_expected), n3,
                    sess_b, "10.71.1.2", "10.71.1.9", optional_prefix="b-during-")
                b_summary = _validate_single_bearer_unchanged(relay2.data, 0, "B")
                require(relay2.capture_generation == 0,
                        "B capture generation advanced (B was treated as a new UE lifecycle)")
                require(relay.capture_generation == 1,
                        "A capture generation did not advance exactly once on genuine re-access")
                require(sorted(relay.data.bindings) == [1] and sorted(relay2.data.bindings) == [1],
                        "unexpected extra DRBs on the dual-UE single-bearer fixture")

                bound_all = [e["payload"] for e in a_old_e + a_new_e + b_e]
                (output / "d10-protection-bind.json").write_text(json.dumps({
                    "mode": "gnb-partial-reset", "scenario": scenario, "run_id": run_id,
                    "A_old": {"capture_generation": 0, "radio_epochs": a_old_eps, "drb_ids": a_old_drbs,
                              "session": sess_a_old, "bindings": a_old_e},
                    "A_new": {"capture_generation": 1, "radio_epochs": a_new_eps, "drb_ids": a_new_drbs,
                              "session": sess_a_new, "ran": ran_a2, "amf": amf_a2, "bindings": a_new_e},
                    "B": {"capture_generation": 0, "radio_epochs": b_eps, "drb_ids": b_drbs,
                          "session": sess_b, "preservation": b_summary, "bindings": b_e},
                    "B_DURING_WINDOW": b_during_window,
                    "B_during_observed": observed_during,
                    "B_during_not_established": unobserved_during,
                    "B_during_binding_note": "probes executed after actual peer A-retirement and before ACK-SENT; "
                                             "only observed successes are counted as receives",
                    "bound_payloads": bound_all,
                    "same_association": {"ng_setup_success_count": 1, "association_terminated": False},
                }, indent=2) + "\n")
                print(f"RANWEAVE-NR-GNB-PARTIAL-PROTECTION-BOUND payloads={','.join(bound_all)} "
                      f"B_DURING_WINDOW={b_during_window}", flush=True)
            elif mode == "gnb-partial-reset-control":
                for m in ("a-pre-ul", "a-pre-dl", "b-pre-ul", "b-pre-dl",
                          "NR-DUAL-GNB-PARTIAL-CONTROL-PRE-READY",
                          "NR-DUAL-GNB-PARTIAL-CONTROL-RESOURCES-UNCHANGED",
                          "a-post-ul", "a-post-dl", "b-post-ul", "b-post-dl"):
                    require(m in text, f"gnb-partial-reset-control missing marker {m}")
                for forbidden in ("NR-DUAL-GNB-PARTIAL-RECEIVED", "NR-DUAL-GNB-PARTIAL-ACK-SENT",
                                  "NR-DUAL-A-RESTART-READY", "NR-DUAL-A-REACCESS-READY",
                                  "NR-DUAL-B-REACCESS-READY", "NR-DUAL-A-RELEASE-COMPLETE",
                                  "NR-DUAL-A-RESET-SENT", "NR-DUAL-FULL-RESET-SENT"):
                    require(forbidden not in text,
                            f"no-Reset control unexpectedly contains {forbidden!r}")
                require(not (output / "ue-restart.log").exists(),
                        "no-Reset control restarted UE A")
                ue_a_text = read_log(output / "ue.log")
                ue_b_text = read_log(output / "ue2.log")
                require(ue_a_text.count("Initial Registration is successful") == 1
                        and ue_a_text.count("NR UE DRB active") == 1,
                        "no-Reset control A was re-registered/rebuilt")
                require(ue_b_text.count("Initial Registration is successful") == 1
                        and ue_b_text.count("NR UE DRB active") == 1,
                        "no-Reset control B was re-registered/rebuilt")
                gnb_text = read_log(gnb_log)
                require("gNB-initiated Partial NG Reset" not in gnb_text
                        and "gNB-initiated Full NG Reset" not in gnb_text
                        and "NGReset" not in gnb_text,
                        "no-Reset control gNB unexpectedly performed a Reset")
                require(gnb_text.count("NG Setup procedure is successful") == 1,
                        "no-Reset control did not keep exactly one NG Setup")
                require("Association terminated" not in gnb_text,
                        "no-Reset control terminated/recreated the N2 association")
                require(gnb_text.count("UE[2] new signal detected") == 1,
                        "no-Reset control re-established UE B")
                require(len(_peer_records(text, ("NG-SETUP",))) == 1,
                        "no-Reset control did not keep exactly one NG Setup")

                pre_recs = _peer_records(text, ("NR-DUAL-GNB-PARTIAL-CONTROL-PRE-READY",))
                unchanged = _peer_records(text, ("NR-DUAL-GNB-PARTIAL-CONTROL-RESOURCES-UNCHANGED",))
                require(len(pre_recs) == 1 and len(unchanged) == 1,
                        "no-Reset control missing unique pre-ready/resource-unchanged records")
                pre = pre_recs[0][1]
                ran_a, amf_a = int(pre["ranA"]), int(pre["amfA"])
                ran_b, amf_b = int(pre["ranB"]), int(pre["amfB"])
                ul_a, dl_a = int(pre["ulTeidA"]), int(pre["dlTeidA"])
                ul_b, dl_b = int(pre["ulTeidB"]), int(pre["dlTeidB"])
                require(unchanged[0][1]["before"] == unchanged[0][1]["after"]
                        and unchanged[0][1]["active"] == "2",
                        "synthetic AMF resource table changed in the no-Reset control")
                sessions = _sessions_by_teid(text)
                sess_a = sessions.get((ul_a, dl_a))
                sess_b = sessions.get((ul_b, dl_b))
                require(sess_a is not None and sess_b is not None and sess_a["qfi"] == sess_b["qfi"],
                        "no-Reset control missing real session mappings for A/B")
                n3 = _n3_records_by_payload(text)
                a_e, a_eps, a_drbs = _bind_ue_lifecycle(
                    relay.data, runtime / "as-reference.key", 0, "control A",
                    ("a-pre-ul", "a-pre-dl", "a-post-ul", "a-post-dl"), n3,
                    sess_a, "10.70.1.2", "10.70.1.9")
                b_e, b_eps, b_drbs = _bind_ue_lifecycle(
                    relay2.data, runtime / "as-reference-ue2.key", 0, "control B",
                    ("b-pre-ul", "b-pre-dl", "b-post-ul", "b-post-dl"), n3,
                    sess_b, "10.71.1.2", "10.71.1.9")
                a_summary = _validate_single_bearer_unchanged(relay.data, 0, "control A")
                b_summary = _validate_single_bearer_unchanged(relay2.data, 0, "control B")
                require(relay.capture_generation == 0 and relay2.capture_generation == 0,
                        "no-Reset control capture generation advanced (unexpected UE lifecycle change)")
                bound_all = [e["payload"] for e in a_e + b_e]
                (output / "d10-protection-bind.json").write_text(json.dumps({
                    "mode": "gnb-partial-reset-control", "scenario": scenario, "run_id": run_id,
                    "reset_sent": False,
                    "A": {"capture_generation": 0, "radio_epochs": a_eps, "drb_ids": a_drbs,
                          "session": sess_a, "preservation": a_summary, "bindings": a_e},
                    "B": {"capture_generation": 0, "radio_epochs": b_eps, "drb_ids": b_drbs,
                          "session": sess_b, "preservation": b_summary, "bindings": b_e},
                    "resource_table_digest_before": unchanged[0][1]["before"],
                    "resource_table_digest_after": unchanged[0][1]["after"],
                    "resource_table_active": 2,
                    "bound_payloads": bound_all,
                }, indent=2) + "\n")
                print(f"RANWEAVE-NR-GNB-PARTIAL-CONTROL-PROTECTION-BOUND payloads={','.join(bound_all)}",
                      flush=True)
            elif mode == "amf-config-update-control":
                gnb_text = read_log(gnb_log)
                ue_a_text = read_log(output / "ue.log")
                ue_b_text = read_log(ue_b_log)
                require(gnb_text.count("NG Setup procedure is successful") == 1,
                        "no-update control did not keep exactly one NG Setup on the same association")
                require("Association terminated" not in gnb_text,
                        "no-update control terminated/recreated the N2 association")
                require("NG Reset" not in gnb_text and "gNB-initiated Partial" not in gnb_text and
                        "gNB-initiated Full" not in gnb_text,
                        "no-update control unexpectedly performed an NG Reset")
                require("AMF configuration update" not in gnb_text,
                        "no-update control unexpectedly logged an AMF configuration update exchange")
                require(gnb_text.count("AMF overload start accepted") == 0 and
                        "AMF overload stop cleared" not in gnb_text,
                        "no-update control unexpectedly touched Overload policy")
                require(ue_a_text.count("Initial Registration is successful") == 1 and
                        ue_b_text.count("Initial Registration is successful") == 1,
                        "no-update control did not keep A once and register B exactly once")
                require(relay.capture_generation == 0 and relay2.capture_generation == 0,
                        "no-update control changed a UE capture generation")
                require(len(_peer_records(text, ("NG-SETUP",))) == 1,
                        "no-update control did not keep exactly one peer NG Setup")
                require(not any(m.startswith("NR-DUAL-CONFIG-RESULT") for m in text.splitlines()),
                        "no-update control unexpectedly contains a configuration-update result")

                a_ready_line = _overload_marker(read_log(peer_log), "NR-DUAL-UE-A-READY ")
                am = re.search(r"ran=(\d+) amf=(\d+) stream=(\d+) ul-teid=(\d+) dl-teid=(\d+)", a_ready_line)
                require(am is not None, f"cannot parse control A-ready marker: {a_ready_line!r}")
                ran_a, amf_a, stream_a, ul_teid_a, dl_teid_a = (int(x) for x in am.groups())
                pre_line = _overload_marker(text, "NR-DUAL-CONFIG-CONTROL-PRE-READY ")
                pm = re.search(r"NR-DUAL-CONFIG-CONTROL-PRE-READY A=(\S+) B=absent hasB=0 "
                               r"(count=1\|\S+) (local=\S+ peer=\S+)", pre_line)
                require(pm is not None, f"malformed control pre-ready marker: {pre_line!r}")
                a_resource_before, pre_digest, endpoints = pm.group(1), pm.group(2), pm.group(3)
                complete_line = _overload_marker(text, "NR-DUAL-CONFIG-CONTROL-COMPLETE ")
                cm = re.search(
                    r"NR-DUAL-CONFIG-CONTROL-COMPLETE ranA=(\d+) amfA=(\d+) streamA=(\d+) ulTeidA=(\d+) "
                    r"dlTeidA=(\d+) ranB=(\d+) amfB=(\d+) streamB=(\d+) ulTeidB=(\d+) dlTeidB=(\d+) "
                    r"A=(\S+) (count=2\|\S+) (local=\S+ peer=\S+) concurrency=timesliced", complete_line)
                require(cm is not None, f"malformed control complete marker: {complete_line!r}")
                (c_ran_a, c_amf_a, c_stream_a, c_ul_a, c_dl_a, c_ran_b, c_amf_b, c_stream_b,
                 c_ul_b, c_dl_b) = (int(x) for x in cm.groups()[:10])
                c_a_resource, c_digest, c_endpoints = cm.group(11), cm.group(12), cm.group(13)
                require((c_ran_a, c_amf_a, c_stream_a, c_ul_a, c_dl_a) ==
                        (ran_a, amf_a, stream_a, ul_teid_a, dl_teid_a),
                        "no-update control A identifiers changed from A-ready")
                require(c_a_resource == a_resource_before and c_endpoints == endpoints and
                        c_digest.startswith("count=2|") and "amf=301;" in c_digest and "amf=302;" in c_digest,
                        "no-update control did not preserve A and add fresh B in peer resource table")
                require(c_amf_b == 302 and c_ran_b != c_ran_a and c_stream_b != 0 and
                        (c_ul_b, c_dl_b) != (c_ul_a, c_dl_a),
                        "no-update control B lacks distinct fresh NGAP/resource identity")
                b_line = _overload_marker(text, "NR-DUAL-CONFIG-CONTROL-B-READY ")
                bm = re.search(r"ran=(\d+) amf=(\d+) stream=(\d+) ul-teid=(\d+) dl-teid=(\d+) fresh-lifecycle=1",
                               b_line)
                require(bm is not None and tuple(int(x) for x in bm.groups()) ==
                        (c_ran_b, c_amf_b, c_stream_b, c_ul_b, c_dl_b),
                        "no-update control B marker does not match accepted fresh lifecycle")
                resources_line = _overload_marker(text, "NR-DUAL-CONFIG-CONTROL-PEER-RESOURCES ")
                rv = _overload_kv(resources_line)
                require(rv.get("A") == a_resource_before and rv.get("B") == "fresh" and
                        rv.get("count", "").startswith("2|") and resources_line.endswith(c_digest),
                        "no-update control peer resource preservation marker mismatch")

                for name in ("config-control-amf-info-before.yaml", "config-control-amf-info-after.yaml",
                             "config-control-amf-info-comparison.json"):
                    require((output / name).exists() and (output / name).stat().st_size > 0,
                            f"missing no-update control readback artifact {name}")
                comparison = json.loads((output / "config-control-amf-info-comparison.json").read_text())
                require(comparison.get("equal") is True and comparison.get("before") == comparison.get("after"),
                        f"no-update control production readback mismatch: {comparison!r}")

                sessions = _sessions_by_teid(text)
                sess_a = sessions.get((c_ul_a, c_dl_a))
                sess_b = sessions.get((c_ul_b, c_dl_b))
                require(sess_a is not None and sess_b is not None and
                        sess_a["psi"] == 1 and sess_b["psi"] == 1,
                        "no-update control missing real PSI1 mappings for A or B")
                n3 = _n3_records_by_payload(text)
                a_expected = ("a-pre-ul", "a-pre-dl", "a-post-ul", "a-post-dl")
                b_expected = ("b-post-ul", "b-post-dl")
                require(set(n3) == set(a_expected + b_expected),
                        f"no-update control N3 payload set mismatch: {sorted(n3)}")
                a_e, a_eps, a_drbs = _bind_ue_lifecycle(
                    relay.data, runtime / "as-reference.key", 0, "control A", a_expected, n3,
                    sess_a, "10.70.1.2", "10.70.1.9")
                b_e, b_eps, b_drbs = _bind_ue_lifecycle(
                    relay2.data, runtime / "as-reference-ue2.key", 0, "control B", b_expected, n3,
                    sess_b, "10.71.1.2", "10.71.1.9")
                a_summary = _validate_single_bearer_unchanged(relay.data, 0, "control A")
                b_summary = _validate_single_bearer_unchanged(relay2.data, 0, "control B")
                bound_all = [e["payload"] for e in a_e + b_e]
                (output / "config-control-protection-bind.json").write_text(json.dumps({
                    "mode": "amf-config-update-control", "scenario": scenario, "run_id": run_id,
                    "config_update_exchange": False,
                    "readback_before": comparison["before"], "readback_after": comparison["after"],
                    "readback_equal": True,
                    "A": {"capture_generation": 0, "radio_epochs": a_eps, "drb_ids": a_drbs,
                          "session": sess_a, "ran": c_ran_a, "amf": c_amf_a, "stream": c_stream_a,
                          "preservation": a_summary, "bindings": a_e},
                    "B": {"capture_generation": 0, "radio_epochs": b_eps, "drb_ids": b_drbs,
                          "session": sess_b, "ran": c_ran_b, "amf": c_amf_b, "stream": c_stream_b,
                          "preservation": b_summary, "bindings": b_e},
                    "resources": {"pre_digest": pre_digest, "after_digest": c_digest,
                                  "A_Before": a_resource_before, "A_after": c_a_resource,
                                  "A_preserved": c_a_resource == a_resource_before, "B_fresh": True},
                    "same_association": {"ng_setup_success_count": 1, "association_terminated": False,
                                         "reset": False, "endpoints": endpoints},
                    "bound_payloads": bound_all,
                }, indent=2) + "\n")
                print(f"RANWEAVE-NR-CONFIG-CONTROL-PROTECTION-BOUND payloads={','.join(bound_all)} "
                      f"A_gen=0 B_gen=0 same_association=1", flush=True)
            elif mode == "amf-config-update":
                gnb_text = read_log(gnb_log)
                ue_a_text = read_log(output / "ue.log")
                ue_b_text = read_log(ue_b_log)
                require(gnb_text.count("NG Setup procedure is successful") == 1,
                        "config positive did not keep exactly one NG Setup on the same association")
                require("Association terminated" not in gnb_text,
                        "config positive terminated/recreated the N2 association")
                require("NG Reset" not in gnb_text and "gNB-initiated Partial" not in gnb_text and
                        "gNB-initiated Full" not in gnb_text,
                        "config positive unexpectedly performed an NG Reset")
                require(gnb_text.count("AMF configuration update accepted for AMF[") == 2,
                        f"expected exactly two accepted AMF configuration updates, log={gnb_text!r}")
                require(gnb_text.count("Rejecting AMF configuration update generation=") == 1,
                        "expected exactly one rejected unsupported TNL configuration update")
                require("AMF configuration update ACK could not be prepared" not in gnb_text and
                        "AMF configuration update response was not queued" not in gnb_text and
                        "AMF configuration update Failure could not be encoded" not in gnb_text and
                        "AMF configuration update Failure was not accepted" not in gnb_text,
                        "production config response preparation/queue failure occurred")
                require(gnb_text.count("AMF overload start accepted") == 0 and
                        "AMF overload stop cleared" not in gnb_text,
                        "config positive touched Overload policy")
                require(ue_a_text.count("Initial Registration is successful") == 1 and
                        ue_b_text.count("Initial Registration is successful") == 1,
                        "config positive did not keep A once and register B exactly once")
                require(relay.capture_generation == 0 and relay2.capture_generation == 0,
                        "config update interval changed a UE capture generation")
                require(len(_peer_records(text, ("NG-SETUP",))) == 1,
                        "config positive did not keep exactly one peer NG Setup")

                # Parse synchronized peer markers produced after actual peer outcome receipt and A probes.
                a_ready_line = _overload_marker(read_log(peer_log), "NR-DUAL-UE-A-READY ")
                am = re.search(r"ran=(\d+) amf=(\d+) stream=(\d+) ul-teid=(\d+) dl-teid=(\d+)", a_ready_line)
                require(am is not None, f"cannot parse config A-ready marker: {a_ready_line!r}")
                ran_a, amf_a, stream_a, ul_teid_a, dl_teid_a = (int(x) for x in am.groups())
                pre_line = _overload_marker(text, "NR-DUAL-CONFIG-PRE-READY ")
                pm = re.search(r"NR-DUAL-CONFIG-PRE-READY A=(\S+) B=absent hasB=0 "
                               r"(count=1\|\S+) (local=\S+ peer=\S+)", pre_line)
                require(pm is not None, f"malformed config pre-ready marker: {pre_line!r}")
                a_resource_before, pre_digest, endpoints = pm.group(1), pm.group(2), pm.group(3)
                results = _peer_records(text, ("NR-DUAL-CONFIG-RESULT",))
                require(len(results) == 3, f"expected exactly 3 config exchange results, saw {len(results)}")
                expected_phases = [("full", "success"), ("capacity", "success"), ("tnl_failure", "failure")]
                exchanges = []
                for (_marker, fields, line) in results:
                    phase = fields.get("phase")
                    require((phase, fields.get("outcome")) in expected_phases,
                            f"unexpected config result marker: {line!r}")
                    require(fields.get("procedure") == "0" and fields.get("stream") == "0" and
                            fields.get("amf") == str(amf_a) and
                            f"local={fields.get('local')} peer={fields.get('peer')}" == endpoints,
                            f"config result is not source-bound to the accepted stream0/owner association: {line!r}")
                    exchanges.append((phase, fields))
                require([x[0] for x in exchanges] == [x[0] for x in expected_phases],
                        "config exchange result order is not full -> capacity -> tnl_failure")
                probes = _peer_records(text, ("NR-DUAL-CONFIG-A-PROBE",))
                require(len(probes) == 3 and [v.get("phase") for _, v, _ in probes] ==
                        ["after-update1", "after-update2", "after-failure"],
                        f"config A probe phases missing or wrong: {probes!r}")
                for _marker, fields, line in probes:
                    require(fields.get("A") == a_resource_before and fields.get("count") == "1" and
                            fields.get("B") == "absent" and fields.get("hasB") == "0" and
                            fields.get("inboundPending") == "0" and
                            f"local={fields.get('local')} peer={fields.get('peer')}" == endpoints,
                            f"config A probe did not preserve exact A resource and endpoints: {line!r}")
                # Each probe line has the digest as a standalone token; verify it equals the pre digest directly.
                probe_lines = [ln for ln in text.splitlines() if ln.startswith("NR-DUAL-CONFIG-A-PROBE ")]
                for ln in probe_lines:
                    require(f" {pre_digest} " in ln, f"A probe digest changed from pre baseline: {ln!r}")

                # Required production readback YAML files were verified mid-run with causal handshakes.
                for name in ("config-amf-info-before.yaml", "config-amf-info-after-full.yaml",
                             "config-amf-info-after-capacity.yaml", "config-amf-info-after-failure.yaml"):
                    require((output / name).exists() and (output / name).stat().st_size > 0,
                            f"missing production nr-cli readback {name}")

                # Independent Pycrate verification of actual independently encoded requests and actual peer-received
                # ACK/Failure wire bytes (no same-library round-trip substitution).
                py_cfg = []
                pycrate_by_phase = {}
                for (phase, fields), expected_hex_cmd in zip(exchanges, ("full", "capacity", "tnl")):
                    req_hex = fields["req"].lower()
                    resp_hex = fields["resp"].lower()
                    expected_req = _pycrate_overload_tool(["--encode-amf-config-update", expected_hex_cmd]).lower()
                    require(req_hex == expected_req,
                            f"peer-sent {phase} request hex differs from independently encoded fixture request")
                    kind = "tnl" if phase == "tnl_failure" else phase
                    outcome = "failure" if phase == "tnl_failure" else "success"
                    (output / f"config-{phase}-request.hex").write_text(req_hex + "\n")
                    (output / f"config-{phase}-response.hex").write_text(resp_hex + "\n")
                    verify = _pycrate_overload_tool([
                        "--verify-amf-config", "--config-kind", kind, "--request-hex", req_hex,
                        "--response-hex", resp_hex, "--expected-outcome", outcome])
                    require(verify["pass"], f"independent Pycrate {phase} verification failed: {verify}")
                    pycrate_by_phase[phase] = verify
                    py_cfg.append({"phase": phase, "request_hex": req_hex, "response_hex": resp_hex,
                                   "verification": verify})
                (output / "config-pycrate-wire-verify.json").write_text(json.dumps({
                    "tool": "tools/nr_partial_reset_aper_pycrate.py", "exchanges": py_cfg,
                    "note": "requests independently encoded by Pycrate and sent through peer SCTP; responses are "
                            "actual peer-received production wire bytes decoded by the same independent Pycrate",
                }, indent=2) + "\n")

                complete_line = _overload_marker(text, "NR-DUAL-CONFIG-COMPLETE ")
                cm = re.search(
                    r"NR-DUAL-CONFIG-COMPLETE ranA=(\d+) amfA=(\d+) streamA=(\d+) ulTeidA=(\d+) "
                    r"dlTeidA=(\d+) ranB=(\d+) amfB=(\d+) streamB=(\d+) ulTeidB=(\d+) dlTeidB=(\d+) "
                    r"A=(\S+) (count=2\|\S+) (local=\S+ peer=\S+) concurrency=timesliced", complete_line)
                require(cm is not None, f"malformed config complete marker: {complete_line!r}")
                (c_ran_a, c_amf_a, c_stream_a, c_ul_a, c_dl_a, c_ran_b, c_amf_b, c_stream_b,
                 c_ul_b, c_dl_b) = (int(x) for x in cm.groups()[:10])
                c_a_resource, c_digest, c_endpoints = cm.group(11), cm.group(12), cm.group(13)
                require((c_ran_a, c_amf_a, c_stream_a, c_ul_a, c_dl_a) ==
                        (ran_a, amf_a, stream_a, ul_teid_a, dl_teid_a),
                        "config complete A identifiers changed from A-ready")
                require(c_a_resource == a_resource_before and f"local=" in endpoints and
                        c_endpoints == endpoints and c_digest.startswith("count=2|") and
                        "amf=301;" in c_digest and "amf=302;" in c_digest,
                        "config complete endpoints/resource table did not preserve A and add fresh B")
                require(c_amf_b == 302 and c_ran_b != c_ran_a and c_stream_b != 0 and
                        (c_ul_b, c_dl_b) != (c_ul_a, c_dl_a),
                        "config update B lacks a distinct fresh accepted NGAP/resource identity")
                b_line = _overload_marker(text, "NR-DUAL-CONFIG-B-READY ")
                bm = re.search(r"ran=(\d+) amf=(\d+) stream=(\d+) ul-teid=(\d+) dl-teid=(\d+) fresh-lifecycle=1",
                               b_line)
                require(bm is not None and tuple(int(x) for x in bm.groups()) ==
                        (c_ran_b, c_amf_b, c_stream_b, c_ul_b, c_dl_b),
                        "config B marker does not match accepted fresh resource lifecycle")

                sessions = _sessions_by_teid(text)
                sess_a = sessions.get((c_ul_a, c_dl_a))
                sess_b = sessions.get((c_ul_b, c_dl_b))
                require(sess_a is not None and sess_b is not None and
                        sess_a["psi"] == 1 and sess_b["psi"] == 1,
                        "config positive missing real PSI1 mappings for A or B")
                n3 = _n3_records_by_payload(text)
                a_expected = ("a-pre-ul", "a-pre-dl", "a-mid1-ul", "a-mid1-dl", "a-mid2-ul", "a-mid2-dl",
                              "a-mid3-ul", "a-mid3-dl", "a-post-ul", "a-post-dl")
                b_expected = ("b-post-ul", "b-post-dl")
                require(set(n3) == set(a_expected + b_expected),
                        f"config positive N3 payload set mismatch: {sorted(n3)}")
                a_e, a_eps, a_drbs = _bind_ue_lifecycle(
                    relay.data, runtime / "as-reference.key", 0, "config A", a_expected, n3,
                    sess_a, "10.70.1.2", "10.70.1.9")
                b_e, b_eps, b_drbs = _bind_ue_lifecycle(
                    relay2.data, runtime / "as-reference-ue2.key", 0, "config B", b_expected, n3,
                    sess_b, "10.71.1.2", "10.71.1.9")
                a_summary = _validate_single_bearer_unchanged(relay.data, 0, "config A")
                b_summary = _validate_single_bearer_unchanged(relay2.data, 0, "config B")
                bound_all = [e["payload"] for e in a_e + b_e]
                (output / "config-protection-bind.json").write_text(json.dumps({
                    "mode": "amf-config-update", "scenario": scenario, "run_id": run_id,
                    "exchanges": pycrate_by_phase,
                    "exact_readback_handshakes": ["after-full", "after-capacity", "after-failure"],
                    "A": {"capture_generation": 0, "radio_epochs": a_eps, "drb_ids": a_drbs,
                          "session": sess_a, "ran": c_ran_a, "amf": c_amf_a, "stream": c_stream_a,
                          "preservation": a_summary, "bindings": a_e},
                    "B": {"capture_generation": 0, "radio_epochs": b_eps, "drb_ids": b_drbs,
                          "session": sess_b, "ran": c_ran_b, "amf": c_amf_b, "stream": c_stream_b,
                          "preservation": b_summary, "bindings": b_e},
                    "resources": {"pre_digest": pre_digest, "after_digest": c_digest,
                                  "A_Before": a_resource_before, "A_after": c_a_resource,
                                  "A_preserved": c_a_resource == a_resource_before, "B_fresh": True},
                    "same_association": {"ng_setup_success_count": 1, "association_terminated": False,
                                         "reset": False, "endpoints": endpoints,
                                         "stream": 0, "ngap_generations": pycrate_by_phase},
                    "bound_payloads": bound_all,
                }, indent=2) + "\n")
                print(f"RANWEAVE-NR-CONFIG-PROTECTION-BOUND payloads={','.join(bound_all)} "
                      f"A_gen=0 B_gen=0 same_association=1", flush=True)
            elif mode == "overload-start-stop":
                gnb_text = read_log(gnb_log)
                ue_a_text = read_log(output / "ue.log")
                ue_b_text = read_log(ue_b_log)
                require(gnb_text.count("NG Setup procedure is successful") == 1,
                        "overload positive did not keep exactly one NG Setup on the same association")
                require("Association terminated" not in gnb_text,
                        "overload positive terminated/recreated the N2 association")
                require("gNB-initiated Partial NG Reset" not in gnb_text and
                        "gNB-initiated Full NG Reset" not in gnb_text,
                        "overload positive unexpectedly performed an NG Reset")
                require(gnb_text.count("AMF overload start accepted") == 1 and
                        gnb_text.count("AMF overload stop cleared") == 1,
                        "overload positive did not have exactly one accepted Start and one cleared Stop")
                require(gnb_text.count("NR RRC overload reject UE[") == 1,
                        "overload positive did not reject exactly one real B attempt")
                require("NGAP pre-InitialUEMessage overload reject" not in gnb_text,
                        "real B attempt was rejected late at NGAP instead of early at RRC")
                require(gnb_text.count("RRC Setup for UE[") == 2,
                        "expected exactly two accepted RRC setups (A + recovered B)")
                require(ue_a_text.count("Initial Registration is successful") == 1 and
                        ue_a_text.count("NR UE DRB active") == 1,
                        "A was re-registered/rebuilt across the overload interval")
                require((runtime / "a-overload-initial.key").read_bytes() ==
                        (runtime / "as-reference.key").read_bytes(),
                        "A AS key changed across the overload interval")
                require(ue_b_text.count("Initial Registration is successful") == 1 and
                        ue_b_text.count("NR UE DRB active") == 1,
                        "recovered B did not register/activate DRB exactly once")
                require(ue_b_text.count("RRC Reject received waitTime=5 seconds") == 1 and
                        ue_b_text.count("RRC T302 started waitTime=5") == 1 and
                        ue_b_text.count("RRC T302 expired access eligible expiry_count=1") == 1,
                        "B UE timer/reject evidence missing or duplicated")
                blines = ue_b_text.splitlines()

                def _b_index(needle):
                    hits = [i for i, ln in enumerate(blines) if needle in ln]
                    require(len(hits) == 1, f"expected unique B UE log line {needle!r}, saw {len(hits)}")
                    return hits[0]

                i_rej = _b_index("RRC Reject received waitTime=5 seconds")
                i_t302 = _b_index("RRC T302 started waitTime=5")
                i_exp = _b_index("RRC T302 expired access eligible expiry_count=1")
                i_est = _b_index("RRC connection established")
                i_ok = _b_index("Initial Registration is successful")
                require(i_rej < i_t302 < i_exp < i_est < i_ok,
                        "B same-process UE log order is not reject -> T302 armed -> expiry -> later establishment")
                require(relay.capture_generation == 0 and relay2.capture_generation == 0,
                        "overload interval changed a UE capture generation (unexpected lifecycle reset/reaccess)")

                complete_line = _overload_marker(text, "NR-DUAL-OVERLOAD-COMPLETE ")
                cm = re.search(
                    r"NR-DUAL-OVERLOAD-COMPLETE ranA=(\d+) amfA=(\d+) streamA=(\d+) ulTeidA=(\d+) "
                    r"dlTeidA=(\d+) ranB=(\d+) amfB=(\d+) streamB=(\d+) ulTeidB=(\d+) dlTeidB=(\d+) "
                    r"A=(\S+) (count=2\|\S+) (local=\S+ peer=\S+) concurrency=timesliced", complete_line)
                require(cm is not None, f"malformed overload complete marker: {complete_line!r}")
                (c_ran_a, c_amf_a, c_stream_a, c_ul_a, c_dl_a, c_ran_b, c_amf_b, c_stream_b,
                 c_ul_b, c_dl_b) = (int(x) for x in cm.groups()[:10])
                c_a_resource, c_digest, c_endpoints = cm.group(11), cm.group(12), cm.group(13)
                require((c_ran_a, c_amf_a, c_stream_a, c_ul_a, c_dl_a) ==
                        (ran_a, amf_a, stream_a, ul_teid_a, dl_teid_a),
                        "peer complete A identifiers/resources changed from A-ready")
                require(c_amf_b == 302 and c_ran_b != c_ran_a and c_stream_b != 0 and
                        (c_ul_b, c_dl_b) != (c_ul_a, c_dl_a),
                        "recovered B lacks a distinct fresh accepted NGAP/resource identity")
                require(c_a_resource == a_resource and c_digest.startswith("count=2|") and
                        "amf=301;" in c_digest and "amf=302;" in c_digest,
                        "peer resource table after recovery did not preserve A and add fresh B")
                rec_line = _overload_marker(text, "NR-DUAL-OVERLOAD-B-RECOVERY-READY ")
                rrm = re.search(r"ran=(\d+) amf=(\d+) stream=(\d+) ul-teid=(\d+) dl-teid=(\d+) "
                                r"fresh-lifecycle=1", rec_line)
                require(rrm is not None and tuple(int(x) for x in rrm.groups()) ==
                        (c_ran_b, c_amf_b, c_stream_b, c_ul_b, c_dl_b),
                        "peer B recovery marker does not match its accepted resource lifecycle")
                require(len(_peer_records(text, ("NG-SETUP",))) == 1,
                        "overload positive did not keep exactly one peer NG Setup")

                sessions = _sessions_by_teid(text)
                sess_a = sessions.get((c_ul_a, c_dl_a))
                sess_b = sessions.get((c_ul_b, c_dl_b))
                require(sess_a is not None and sess_b is not None and
                        sess_a["psi"] == 1 and sess_b["psi"] == 1,
                        "overload positive missing real PSI1 session mappings for A or recovered B")
                n3 = _n3_records_by_payload(text)
                a_expected = ("a-pre-ul", "a-pre-dl", "a-during-ul", "a-during-dl",
                              "a-post-ul", "a-post-dl")
                b_expected = ("b-post-ul", "b-post-dl")
                require(set(n3) == set(a_expected + b_expected),
                        f"overload positive N3 payload set is not exactly A three phases + B post: {sorted(n3)}")
                a_e, a_eps, a_drbs = _bind_ue_lifecycle(
                    relay.data, runtime / "as-reference.key", 0, "overload A", a_expected, n3,
                    sess_a, "10.70.1.2", "10.70.1.9")
                b_e, b_eps, b_drbs = _bind_ue_lifecycle(
                    relay2.data, runtime / "as-reference-ue2.key", 0, "overload B", b_expected, n3,
                    sess_b, "10.71.1.2", "10.71.1.9")
                a_summary = _validate_single_bearer_unchanged(relay.data, 0, "overload A")
                b_summary = _validate_single_bearer_unchanged(relay2.data, 0, "overload B")
                require(sorted(relay.data.bindings) == [1] and sorted(relay2.data.bindings) == [1],
                        "unexpected extra DRBs on the overload single-bearer fixture")

                tm_final = [ev for ev in relay2.events if len(ev) == 4 and ev[0] == "TM"]
                ul_final = [ev[3] for ev in tm_final if ev[1] == 0]
                dl_final = [ev[3] for ev in tm_final if ev[1] == 1]
                require(len(ul_final) == 2, f"expected exactly two actual B RRCSetupRequests (reject+lawful retry), "
                                            f"saw {len(ul_final)}")
                require(len(dl_final) >= 2 and dl_final[0] == reject_hex,
                        "first actual B downlink TM frame is not the decoded RRCReject")
                retry_request_hex = ul_final[1]
                require(retry_request_hex != ul_final[0],
                        "lawful retry reused the rejected request bytes without a new request")
                retry_dec = _pycrate_overload_tool(["--decode-rrc-setup-request", retry_request_hex])
                require(retry_dec["type"] == "rrcSetupRequest" and
                        retry_dec["establishmentCause"] == "mo-Signalling" and
                        retry_dec["establishmentCauseOrdinal"] == 3,
                        f"post-recovery actual B RRCSetupRequest did not decode as mo-Signalling: {retry_dec}")
                (output / "overload-b-retry-setup-request.hex").write_text(retry_request_hex + "\n")
                (output / "overload-b-retry-setup-request.json").write_text(
                    json.dumps(retry_dec, indent=2) + "\n")
                (output / "overload-b-wire-tm.json").write_text(json.dumps([
                    {"direction": ev[1], "epoch": ev[2], "hex": ev[3]}
                    for ev in tm_final
                ], indent=2) + "\n")

                recovered_list = _gnb_cli("-e", "ue-list").stdout
                (output / "overload-ue-list-recovered.txt").write_text(recovered_list)
                require(recovered_list.count("ue-id:") == 2 and
                        re.search(rf"ran-ngap-id:\s*{ran_a}\b", recovered_list) is not None and
                        re.search(rf"ran-ngap-id:\s*{c_ran_b}\b", recovered_list) is not None,
                        f"gNB UE index after B recovery is not exactly A + B: {recovered_list!r}")

                bound_all = [e["payload"] for e in a_e + b_e]
                (output / "overload-protection-bind.json").write_text(json.dumps({
                    "mode": "overload-start-stop", "scenario": scenario, "run_id": run_id,
                    "owner": owner, "generation": generation,
                    "start_revision": start_rev, "stop_revision": stop_rev,
                    "rejected_attempt": {
                        "ueId": rejected_ue_id, "request": reject_request_dec, "reject": reject_dec,
                        "rrc_reject_count": 1, "ngap_context_created": False,
                        "peer_b_resource_present": False, "gnb_ue_index_count": 1,
                    },
                    "retry_attempt": {
                        "request": retry_dec, "after_stop": True,
                        "accepted_lifecycle": "fresh-first-accepted",
                    },
                    "A": {"capture_generation": 0, "radio_epochs": a_eps, "drb_ids": a_drbs,
                          "session": sess_a, "ran": c_ran_a, "amf": c_amf_a, "stream": c_stream_a,
                          "preservation": a_summary, "bindings": a_e},
                    "B": {"capture_generation": 0, "radio_epochs": b_eps, "drb_ids": b_drbs,
                          "session": sess_b, "ran": c_ran_b, "amf": c_amf_b, "stream": c_stream_b,
                          "preservation": b_summary, "bindings": b_e},
                    "resources": {"before_digest": before_digest, "during_digest": dm.group(1),
                                  "after_digest": c_digest, "A_mapping_preserved": c_a_resource,
                                  "A_matches_before": c_a_resource == a_resource,
                                  "B_added_after_stop": True},
                    "wire": {"start_hex": start_hex, "stop_hex": stop_hex,
                             "start_transport": cm.group(13), "stream": 0,
                             "ng_ack_observed": False, "no_ngap_ack_procedure": True},
                    "same_process_ue_log_order": {
                        "reject_line": blines[i_rej].strip(), "t302_start_line": blines[i_t302].strip(),
                        "t302_expiry_line": blines[i_exp].strip(), "connection_line": blines[i_est].strip(),
                        "registration_line": blines[i_ok].strip(),
                        "strict_order": "reject < T302_start < T302_expiry < connection_established < registration",
                    },
                    "same_association": {"ng_setup_success_count": 1, "association_terminated": False,
                                         "reset": False, "peer_resource_count_before_recovery": 1,
                                         "peer_resource_count_after_recovery": 2},
                    "bound_payloads": bound_all,
                }, indent=2) + "\n")
                print(f"RANWEAVE-NR-OVERLOAD-PROTECTION-BOUND payloads={','.join(bound_all)} "
                      f"A_gen=0 B_gen=0 owner={owner} gen={generation} rev={start_rev}->{stop_rev}", flush=True)
            elif mode == "overload-no-start-control":
                gnb_text = read_log(gnb_log)
                ue_a_text = read_log(output / "ue.log")
                ue_b_text = read_log(ue_b_log)
                require("overload" not in gnb_text.lower(),
                        "overload no-Start control contains an overload log/policy transition")
                require("NR RRC overload reject" not in gnb_text and
                        "NGAP pre-InitialUEMessage overload reject" not in gnb_text,
                        "overload no-Start control unexpectedly rejected a UE")
                require(gnb_text.count("NG Setup procedure is successful") == 1 and
                        "Association terminated" not in gnb_text,
                        "overload no-Start control did not keep exactly one association/NG Setup")
                require("gNB-initiated Partial NG Reset" not in gnb_text and
                        "gNB-initiated Full NG Reset" not in gnb_text and
                        gnb_text.count("RRC Setup for UE[") == 2,
                        "overload no-Start control performed a Reset or did not admit exactly A+B")
                require(ue_a_text.count("Initial Registration is successful") == 1 and
                        ue_a_text.count("NR UE DRB active") == 1 and
                        ue_b_text.count("Initial Registration is successful") == 1 and
                        ue_b_text.count("NR UE DRB active") == 1,
                        "overload no-Start control A/B did not register/activate DRB exactly once")
                require("RRC Reject" not in ue_b_text and "RRC T302" not in ue_b_text,
                        "overload no-Start control B experienced overload/cell-barring reject or T302")
                for forbidden in ("NR-DUAL-OVERLOAD-START-SENT", "NR-DUAL-OVERLOAD-STOP-SENT",
                                  "NR-DUAL-OVERLOAD-A-DURING-READY", "NR-DUAL-OVERLOAD-B-RECOVERY-READY",
                                  "NR-DUAL-OVERLOAD-PEER-RESOURCES"):
                    require(forbidden not in text,
                            f"overload no-Start control unexpectedly contains {forbidden!r}")
                pre_line = _overload_marker(text, "NR-DUAL-OVERLOAD-CONTROL-PRE-READY ")
                pre = _overload_kv(pre_line)
                ran_a, amf_a = int(pre["ranA"]), int(pre["amfA"])
                ran_b, amf_b = int(pre["ranB"]), int(pre["amfB"])
                stream_a, stream_b = int(pre["streamA"]), int(pre["streamB"])
                ul_a, dl_a = int(pre["ulTeidA"]), int(pre["dlTeidA"])
                ul_b, dl_b = int(pre["ulTeidB"]), int(pre["dlTeidB"])
                require(ran_a != ran_b and amf_a != amf_b and ul_a != ul_b and dl_a != dl_b,
                        "overload no-Start control A/B do not have distinct identities/resources")
                unchanged = _overload_marker(text, "NR-DUAL-OVERLOAD-CONTROL-RESOURCES-UNCHANGED ")
                uv = _overload_kv(unchanged)
                require(uv["before"] == uv["after"] and uv["active"] == "2" and
                        uv["before"].startswith("count=2|"),
                        "overload no-Start control synthetic AMF resource table changed")
                require(len(_peer_records(text, ("NG-SETUP",))) == 1,
                        "overload no-Start control did not keep exactly one peer NG Setup")
                sessions = _sessions_by_teid(text)
                sess_a = sessions.get((ul_a, dl_a))
                sess_b = sessions.get((ul_b, dl_b))
                require(sess_a is not None and sess_b is not None and
                        sess_a["psi"] == 1 and sess_b["psi"] == 1,
                        "overload no-Start control missing real PSI1 session mappings for A/B")
                n3 = _n3_records_by_payload(text)
                a_expected = ("a-pre-ul", "a-pre-dl", "a-post-ul", "a-post-dl")
                b_expected = ("b-pre-ul", "b-pre-dl", "b-post-ul", "b-post-dl")
                require(set(n3) == set(a_expected + b_expected),
                        f"overload no-Start control N3 payload set is unexpected: {sorted(n3)}")
                a_e, a_eps, a_drbs = _bind_ue_lifecycle(
                    relay.data, runtime / "as-reference.key", 0, "overload control A", a_expected, n3,
                    sess_a, "10.70.1.2", "10.70.1.9")
                b_e, b_eps, b_drbs = _bind_ue_lifecycle(
                    relay2.data, runtime / "as-reference-ue2.key", 0, "overload control B", b_expected, n3,
                    sess_b, "10.71.1.2", "10.71.1.9")
                a_summary = _validate_single_bearer_unchanged(relay.data, 0, "overload control A")
                b_summary = _validate_single_bearer_unchanged(relay2.data, 0, "overload control B")
                require(relay.capture_generation == 0 and relay2.capture_generation == 0,
                        "overload no-Start control capture generation advanced unexpectedly")
                tm_control = [ev for ev in relay2.events if len(ev) == 4 and ev[0] == "TM"]
                ul_control = [ev[3] for ev in tm_control if ev[1] == 0]
                require(len(ul_control) >= 1, "overload no-Start control has no actual B RRCSetupRequest wire")
                b_setup_req = ul_control[0]
                b_setup_dec = _pycrate_overload_tool(["--decode-rrc-setup-request", b_setup_req])
                require(b_setup_dec["type"] == "rrcSetupRequest" and
                        b_setup_dec["establishmentCause"] == "mo-Signalling" and
                        b_setup_dec["establishmentCauseOrdinal"] == 3,
                        f"overload no-Start control B actual RRCSetupRequest cause is not mo-Signalling: {b_setup_dec}")
                (output / "overload-control-b-setup-request.hex").write_text(b_setup_req + "\n")
                (output / "overload-control-b-setup-request.json").write_text(
                    json.dumps(b_setup_dec, indent=2) + "\n")
                control_list = _gnb_cli("-e", "ue-list").stdout
                (output / "overload-ue-list-control.txt").write_text(control_list)
                require(control_list.count("ue-id:") == 2 and
                        re.search(rf"ran-ngap-id:\s*{ran_a}\b", control_list) is not None and
                        re.search(rf"ran-ngap-id:\s*{ran_b}\b", control_list) is not None,
                        f"overload no-Start control gNB UE index is not exactly A + B: {control_list!r}")
                bound_all = [e["payload"] for e in a_e + b_e]
                (output / "overload-protection-bind.json").write_text(json.dumps({
                    "mode": "overload-no-start-control", "scenario": scenario, "run_id": run_id,
                    "overload_start_stop_sent": False, "reject_observed": False,
                    "A": {"capture_generation": 0, "radio_epochs": a_eps, "drb_ids": a_drbs,
                          "session": sess_a, "ran": ran_a, "amf": amf_a, "stream": stream_a,
                          "preservation": a_summary, "bindings": a_e},
                    "B": {"capture_generation": 0, "radio_epochs": b_eps, "drb_ids": b_drbs,
                          "session": sess_b, "ran": ran_b, "amf": amf_b, "stream": stream_b,
                          "preservation": b_summary, "bindings": b_e,
                          "setup_request": b_setup_dec},
                    "resource_table_digest_before": uv["before"],
                    "resource_table_digest_after": uv["after"],
                    "resource_table_active": 2,
                    "same_association": {"ng_setup_success_count": 1, "association_terminated": False},
                    "bound_payloads": bound_all,
                }, indent=2) + "\n")
                print(f"RANWEAVE-NR-OVERLOAD-CONTROL-PROTECTION-BOUND payloads={','.join(bound_all)}", flush=True)
            else:
                for marker in ("b-before-ul", "b-before-dl", "b-after-ul", "b-after-dl"):
                    require(marker in text, f"dual {mode} missing B boundary payload {marker}")
                require(read_log(output / "ue2.log").count("NR UE DRB active") == 1,
                        "B DRB rebuilt/duplicated across the A-reset/release boundary")
                require(read_log(gnb_log).count("UE[2] new signal detected") == 1,
                        "B was re-established (second new-signal) across the A-reset/release boundary")
                if mode == "release":
                    require("NR-DUAL-A-RELEASE-SENT" in text and "NR-DUAL-A-RELEASE-COMPLETE" in text,
                            "A release not accepted/decoded as A")
                if mode == "partial-reset":
                    for m in ("NR-DUAL-A-RESET-SENT", "NR-DUAL-A-RESET-ACK-CONFIRMED", "NR-DUAL-A-REACCESS-READY",
                              "a2-ul", "a2-dl"):
                        require(m in text, f"partial-reset missing marker {m}")
                    require(read_log(output / "ue-restart.log").count("Initial Registration is successful") == 1,
                            "A re-access did not register exactly once")
                    old_release = "NR-DUAL-A-RELEASE-COMPLETE" in text
                    require(not old_release, "partial-reset unexpectedly produced a UE Context Release Complete")
                if scenario == "d10-partial-reset-control":
                    for m in ("a-before-ul", "a-before-dl", "a-after-ul", "a-after-dl"):
                        require(m in text, f"partial-reset control missing A payload {m}")
                    require("NR-DUAL-A-RESET-SENT" not in text, "no-Reset control unexpectedly reset A")
                if scenario == "d10-full-reset-control":
                    for m in ("a-before-ul", "a-before-dl", "a-after-ul", "a-after-dl"):
                        require(m in text, f"full-reset control missing A payload {m}")
                    require("NR-DUAL-FULL-RESET-SENT" not in text, "no-Reset control unexpectedly sent Full Reset")
            require(text.count("NR-N3-UPLINK") >= 2 and text.count("NR-N3-DOWNLINK") >= 2,
                    "dual run missing bidirectional N3 evidence")
            if mode in ("release", "control", "partial-reset") and relay2 is not None and relay2.data is not None:
                # Reuse the existing full-bearer protection observation: independently decrypt B's captured DRB frames
                # with B's reference key (same openssl AES-CTR/CMAC path as the success oracle) and bind the decoded
                # plaintext payloads to the same payloads the peer observed at N3. No new cryptanalysis tool.
                try:
                    frames = relay2.data.decode_packets(runtime / "as-reference-ue2.key")
                    plain = b"".join(ip for (_d, _drb, _sn), (_q, ip) in sorted(frames.items()))
                    names = ("b-before-ul", "b-before-dl", "b-after-ul", "b-after-dl", "b-during-ul", "b-during-dl")
                    bound = [m for m in names if m.encode() in plain]
                    (output / "d10-protection-bind.json").write_text(
                        json.dumps({"frames": len(frames), "bound_payloads": bound}) + "\n")
                    print(f"RANWEAVE-NR-D10-PROTECTION-BOUND frames={len(frames)} payloads={','.join(bound)}",
                          flush=True)
                except Exception as exc:  # noqa: BLE001 - record as limitation, do not abort the run
                    print(f"RANWEAVE-NR-D10-PROTECTION-INSUFFICIENT {exc!r}", flush=True)
            stop(ue_b_proc)
            stop(ue_a_proc)
            stop(gnb)
            peer.stdin.write(b"q")
            peer.stdin.close()
            if peer.wait(timeout=8):
                raise RuntimeError("dual-UE cleanup acknowledgement failed")
            if socket.if_nameindex() != [(1, "lo")]:
                raise RuntimeError("dual-UE leaked a TUN")
            print(f"RANWEAVE-NR-{scenario.upper()}-COMPLETE", flush=True)
            return
        ue_log = output / "ue.log"
        ue_args = ("-r", "-c", "ue.yaml")
        ue = start("nr-ue", ue_log.name, *(ue_args if enable_cli else ("-l", *ue_args)))

        def establish_beta_from_cli():
            subprocess.run(
                [build / "nr-cli", "imsi-999700000070001", "-e", "ps-establish IPv4 --dnn beta --sst 1"],
                cwd=runtime, check=True, timeout=6,
            )

        if scenario in SEQ_SCENARIOS:
            wait_for(peer, peer_log, "NR-SEQ-A-RELEASED", 90)
            stop(ue)
            ue2 = start("nr-ue", "ue2.log", "-l", "-r", "-c", "ue.yaml")
            peer.stdin.write(b"b")
            peer.stdin.flush()
            wait_for(peer, peer_log, "NR-SEQ-B-RELEASED", 90)
            wait_for(peer, peer_log, "NR-SEQ-ISOLATION-COMPLETE", 20)
            if read_log(ue_log).count("Initial Registration is successful") != 1:
                raise RuntimeError("sequential lifecycle A registration count wrong")
            if read_log(output / "ue2.log").count("Initial Registration is successful") != 1:
                raise RuntimeError("sequential lifecycle B registration count wrong")
            stop(ue2)
            stop(gnb)
            peer.stdin.write(b"q")
            peer.stdin.close()
            if peer.wait(timeout=8):
                raise RuntimeError("sequential isolation cleanup acknowledgement failed")
            if socket.if_nameindex() != [(1, "lo")]:
                raise RuntimeError("sequential isolation leaked a TUN")
            print("RANWEAVE-NR-RELEASE-SEQUENTIAL-CONTEXT-ISOLATION-COMPLETE "
                  "release-sequential-context-isolation", flush=True)
            return

        if scenario in QOS_SCENARIOS:
            verify_qos_run(build, runtime, output, scenario, peer, peer_log, ue, gnb, relay, ip_socket)
            return
        if ipv6_case:
            verify_ipv6_run(build, runtime, output, scenario, peer, peer_log, ue, gnb, relay, ip_socket)
            return

        if scenario == "service-request-rrc-reject":
            verify_rrc_reject_run(build, runtime, output, peer, peer_log, ue, ue_log, gnb, gnb_log, relay)
            return

        if scenario == "radio-link-failure-recovery":
            verify_rlf_run(build, runtime, output, peer, peer_log, ue, ue_log, gnb, gnb_log, relay)
            return

        if scenario in MULTI_AF_SCENARIOS:
            verify_multi_amf_run(build, runtime, output, peer, peer_log, ue, ue_log, gnb, gnb_log)
            return

        if scenario in RELEASE_SCENARIOS or scenario in LEGACY_RELEASE_SCENARIOS:
            verify_release_run(build, runtime, output, peer, peer_log, ue, ue_log, gnb, gnb_log, scenario)
            return

        if establish_via_cli:
            wait_for(peer, peer_log, "NR-PRODUCTION-REGISTRATION", 12)
            establish_beta_from_cli()
            wait_for(peer, peer_log, "NR-PDU-SESSION psi=2 dnn=beta", 8)
        if scenario in REGISTRATION_SCENARIOS:
            verify_registration_run(build, runtime, scenario, peer, peer_log, ue, ue_log, gnb)
            return
        if scenario in D06_SCENARIOS:
            point = "b" if scenario == "d06-b" else "a"
            wait_for(peer, peer_log, f"NR-D06-REACHED point={point}", 60)
            wait_for(peer, peer_log, "NR-D06-ACCEPTED", 40)
            wait_for(peer, peer_log, "NR-D06-COMPLETE", 30)
            d06 = read_log(peer_log)
            require(f"NR-D06-REACHED point={point}" in d06, "D06 did not reach the legal gate")
            require("NR-D06-RELEASE-SENT" in d06, "D06 release was not sent")
            require("NR-D06-ACCEPTED" in d06, "D06 gate released without observing the gNB acceptance receipt")
            audit = [ln for ln in d06.splitlines() if ln.startswith("NR-D06-AUDIT ")]
            require(len(audit) == 1 and "complete=1" in audit[0] and "unexpected=0" in audit[0],
                    f"D06 release audit was not a single clean Complete: {audit}")
            for name in (f"reached-{point}", "accept-receipt", f"release-{point}"):
                require((output / name).is_file(), f"D06 structured record missing: {name}")
            witness = output / "ngap-witness.jsonl"
            wtext = read_log(witness) if witness.is_file() else ""
            for ev in ('"event":"release_accept"', '"event":"release_accepted"', '"event":"gate_released"',
                       '"event":"rrc_ack"', '"event":"gtp_ack"', '"event":"release_complete"',
                       '"event":"old_result_dropped"'):
                require(ev in wtext, f"D06 gNB witness missing {ev}")
            require(wtext.count('"event":"release_complete"') == 1, "D06 must have exactly one Release Complete")
            stop(ue)
            stop(gnb)
            peer.stdin.write(b"q")
            peer.stdin.close()
            if peer.wait(timeout=8):
                raise RuntimeError("D06 cleanup acknowledgement failed")
            if socket.if_nameindex() != [(1, "lo")]:
                raise RuntimeError("D06 left a TUN behind")
            print(f"RANWEAVE-NR-D06-COMPLETE {scenario}", flush=True)
            return

        if scenario in NEGATIVE_ORDER_SCENARIOS:
            # WP-B same-oracle negative control: the target setup fails first (a decodable failed-to-setup Response is
            # consumed), then a full UE Context Release Command is accepted and completes normally. The SHARED pending
            # predicate must reject because no pending data transaction existed at acceptance; case_ok (the release ran
            # to a normal terminal outcome) and the pending predicate are two distinct returns. The witness validator
            # (tools/nr_pending_release_witness.py --mode negative) checks the acceptance-point truth.
            wait_for(peer, peer_log, "NR-SETUP-FAILED-BEFORE-RELEASE", 60)
            wait_for(peer, peer_log, "NR-RELEASE-AFTER-FAILURE-COMPLETE", 30)
            peer_evidence = read_log(peer_log)
            require("NR-PENDING-AT-RELEASE" not in peer_evidence,
                    "negative control wrongly opened a pending window after a failed setup")
            require("NR-RELEASE-AFTER-FAILURE-AUDIT complete=1" in peer_evidence,
                    "negative control release did not complete normally (case_ok)")
            stop(ue)
            stop(gnb)
            peer.stdin.write(b"q")
            peer.stdin.close()
            if peer.wait(timeout=8):
                raise RuntimeError("negative control peer cleanup failed")
            if socket.if_nameindex() != [(1, "lo")]:
                raise RuntimeError("negative control left a TUN behind")
            print("RANWEAVE-NR-RELEASE-AFTER-FAILURE-REJECTED release-after-setup-failure", flush=True)
            return

        if scenario in PENDING_ACTIVITY_SCENARIOS:
            # The release must be accepted while the DRB setup transaction is still pending; require() failures raise.
            wait_for(peer, peer_log, "NR-PENDING-AT-RELEASE", 30)
            wait_for(peer, peer_log, "NR-PENDING-ACTIVITY-AUDIT", 30)
            wait_for(peer, peer_log, "NR-PENDING-ACTIVITY-RELEASE-COMPLETE", 10)
            peer_evidence = read_log(peer_log)
            require(peer_evidence.count("NR-PENDING-AT-RELEASE observed=1") == 1,
                    "pending-activity did not observe the pending window before injecting release")
            audit = [line for line in peer_evidence.splitlines()
                     if line.startswith("NR-PENDING-ACTIVITY-AUDIT ")]
            require(len(audit) == 1 and "complete=1" in audit[0] and "unexpected=0" in audit[0],
                    f"pending-activity release audit was not a single clean Complete: {audit}")
            wait_for(gnb, gnb_log, "NR signalling bearer resources cleared", 15)
            wait_for(ue, ue_log, "UE switches to state [CM-IDLE]", 15)
            # Alpha is an established logical session: access is released but the CM-IDLE session/TUN is retained.
            tun_for("10.70.1.2", present=True)
            stop(ue)
            stop(gnb)
            if socket.if_nameindex() != [(1, "lo")]:
                raise RuntimeError("pending-activity release retained a TUN after process cleanup")
            peer.stdin.write(b"q")
            peer.stdin.close()
            if peer.wait(timeout=8):
                raise RuntimeError("pending-activity cleanup acknowledgement failed")
            print("RANWEAVE-NR-RELEASE-DURING-PENDING-ACTIVITY-COMPLETE release-during-pending-activity", flush=True)
            return

        if scenario in DATA_CONTROL_FAULTS:
            retained = scenario in ("drb-timeout", "drb-transaction", "drb-release-config")
            expected = ("NR-DRB-ACCESS-FAILURE-SESSION-RETAINED" if retained
                        else "NR-DRB-FAILED-SETUP-CLEANED")
            wait_for(peer, peer_log, expected, 20)
            if scenario == "drb-release-config":
                wait_for(gnb, gnb_log, "UE Context Release Command received", 5)
                for line in read_log(ue_log).splitlines():
                    if ("Connection setup for PDU session[1] is successful" in line and
                            ", 10.70.1.2]" not in line):
                        raise RuntimeError("released PSI used an address other than its accepted NAS address")
                if "NR UE session release applied PSI=1" in read_log(ue_log):
                    tun_for("10.70.1.2", present=False)
                else:
                    tun_for("10.70.1.2", present=True)
                    wait_for(ue, ue_log, "UE switches to state [CM-IDLE]", 15)
            else:
                wait_for(gnb, gnb_log, "NR DRB RRCReconfiguration timed out", 15)
            wait_for(gnb, gnb_log, "NR signalling bearer resources cleared", 15)
            if scenario == "drb-transaction":
                wait_for(gnb, gnb_log, "NR DRB RRCReconfigurationComplete transaction mismatch", 5)
            if scenario in RRC_CONFIG_FAULTS:
                wait_for(ue, ue_log, "NR UE refused unsupported DRB configuration", 5)
            if scenario == "drb-nas-qfi":
                wait_for(ue, ue_log, "NR NAS rejected PDU session/DRB QFI mismatch", 5)
            if ("NR-PDU-SESSION psi=" in read_log(peer_log) or
                    any(event[0] == "drb-amd" for event in relay.events) or
                    (scenario != "drb-nas-qfi" and not any(event[0] == scenario for event in relay.events)) or
                    (not retained and socket.if_nameindex() != [(1, "lo")])):
                raise RuntimeError("failed DRB negotiation committed forwarding or leaked a TUN")
            if retained:
                tun_for("10.70.1.2", present=True)
                wait_for(ue, ue_log, "UE switches to state [CM-IDLE]", 15)
            stop(ue)
            stop(gnb)
            if retained and socket.if_nameindex() != [(1, "lo")]:
                raise RuntimeError("retained-session TUN survived production process cleanup")
            peer.stdin.write(b"q")
            peer.stdin.close()
            if peer.wait(timeout=5):
                raise RuntimeError("DRB control-fault peer cleanup failed")
            print(f"RANWEAVE-NR-DRB-NEGATIVE-COMPLETE {scenario}", flush=True)
            return
        if scenario == "drb-profile-mismatch":
            verify_negative("mismatch", relay, peer, peer_log, ue, ue_log, gnb, gnb_log)
            return
        if scenario in ("service-request-timeout", "service-request-reject"):
            wait_for(peer, peer_log, "NR-CM-IDLE-READY n=1", 90)
            wait_for_count(ue, ue_log, "RRC Release received", 1, 20)
            wait_for_count(gnb, gnb_log, "NR signalling bearer resources cleared", 1, 20)
            peer.stdin.write(b"i")
            peer.stdin.flush()
            marker = ("NR-SERVICE-REQUEST-TIMEOUT-OBSERVED" if scenario == "service-request-timeout"
                      else "NR-SERVICE-REJECT-OBSERVED")
            wait_for(peer, peer_log, marker, 90)
            ue_evidence = read_log(ue_log)
            if scenario == "service-request-timeout" and "NAS timer[3517] expired" not in ue_evidence:
                raise RuntimeError("T3517 did not expire after the unanswered Service Request")
            if scenario == "service-request-reject" and "Service Reject received" not in ue_evidence:
                raise RuntimeError("UE did not observe the Service Reject")
            if "NR restored 1 PDU session DRB binding(s) after CM-IDLE" in ue_evidence:
                raise RuntimeError("negative Service Request case restored the user plane")
            if read_log(peer_log).count("NR-PDU-SESSION psi=1") != 1:
                raise RuntimeError("negative Service Request case created another PDU session")
            stop(ue)
            stop(gnb)
            peer.stdin.write(b"q")
            peer.stdin.close()
            if peer.wait(timeout=5):
                raise RuntimeError("idle negative core fixture cleanup acknowledgement failed")
            if socket.if_nameindex() != [(1, "lo")]:
                raise RuntimeError("idle negative scenario leaked a TUN")
            print(f"RANWEAVE-NR-IDLE-SERVICE-NEGATIVE-COMPLETE {scenario}", flush=True)
            print("RANWEAVE-NR-INTEGRATION-COMPLETE: idle Service Request negative path handled", flush=True)
            return
        if scenario in IDLE_SCENARIOS:
            cycles = 10 if scenario == "service-request-repeat" else 1
            for cycle in range(1, cycles + 1):
                wait_for(peer, peer_log, f"NR-CM-IDLE-READY n={cycle}", 90)
                wait_for_count(ue, ue_log, "RRC Release received", cycle, 20)
                wait_for_count(gnb, gnb_log, "NR signalling bearer resources cleared", cycle, 20)
                peer.stdin.write(b"i")
                peer.stdin.flush()
                try:
                    wait_for(peer, peer_log, f"NR-IDLE-SERVICE-RESTORED n={cycle}", 120)
                except Exception:
                    print(f"NR idle diagnostic cycle={cycle} ue={ue.poll()} gnb={gnb.poll()} peer={peer.poll()}",
                          flush=True)
                    raise
            for log, markers in (
                (ue_log, ("Sending Service Request", "Service Accept received",
                          "NR AS staged from Service Request",
                          "NR restored 1 PDU session DRB binding(s) after CM-IDLE")),
                (gnb_log, ("NR AS active", "PDU session resource(s) setup for UE")),
                (peer_log, ("NR-SERVICE-ACCEPT-CONFIRMED", "NR-IDLE-SERVICE-RESTORED")),
            ):
                evidence = read_log(log)
                for marker in markers:
                    if evidence.count(marker) < cycles:
                        raise RuntimeError(f"idle-service evidence {marker} count in {log.name} < {cycles}")
            if read_log(ue_log).count("Initial Registration is successful") != 1:
                raise RuntimeError("idle restoration re-registered the UE")
            if read_log(peer_log).count("NR-PDU-SESSION psi=1") != 1:
                raise RuntimeError("idle restoration created a new PDU session")
            if scenario in ("service-request-paging", "service-request-repeat"):
                expected = 5 if scenario == "service-request-repeat" else 1
                if read_log(gnb_log).count("Paging received") < expected:
                    raise RuntimeError("network-triggered idle run did not deliver the expected Paging")
            if scenario == "service-request-wrong-identity" and "NR-PAGING-WRONG-IDENTITY-IGNORED" not in read_log(peer_log):
                raise RuntimeError("wrong paging identity was not rejected")
            if relay and relay.data:
                relay.data.verify_idle(runtime / "as-reference.key", read_log(peer_log))
            stop(ue)
            stop(gnb)
            peer.stdin.write(b"q")
            peer.stdin.close()
            if peer.wait(timeout=5):
                raise RuntimeError("idle core fixture cleanup acknowledgement failed")
            if socket.if_nameindex() != [(1, "lo")]:
                raise RuntimeError("idle-service scenario leaked a TUN")
            print(f"RANWEAVE-NR-IDLE-SERVICE-COMPLETE {scenario}", flush=True)
            print("RANWEAVE-NR-INTEGRATION-COMPLETE: idle Service Request restored the protected user plane",
                  flush=True)
            return
        if bearer_aware and not full and scenario not in ("success", "loss", "release-pending"):
            verify_negative(scenario, relay, peer, peer_log, ue, ue_log, gnb, gnb_log)
            return
        if establish_via_cli:
            wait_for(peer, peer_log, "NR-TUN-REMOVED psi=2", 30)
            establish_beta_from_cli()
        wait_for(peer, peer_log, "NR-UE-CONTEXT-RELEASE", 35)
        if gnb.poll() is not None or ue.poll() is not None:
            raise RuntimeError("a production process exited before shutdown")
        wait_for(ue, ue_log, "RRC Release received", 3)
        if "Paging received" not in read_log(gnb_log):
            raise RuntimeError("NGAP Paging did not reach the production gNB")
        if bearer_aware:
            wait_for(gnb, gnb_log, "NR signalling bearer resources cleared", 4)
        stop(ue)
        stop(gnb)
        peer.stdin.write(b"q")
        peer.stdin.close()
        if peer.wait(timeout=5):
            raise RuntimeError("core peer cleanup acknowledgement failed")
        evidence = read_log(peer_log)
        for marker in ("NR-N3-ECHO", "NR-NAS-AUTHENTICATION-SECURITY", "NR-PRODUCTION-REGISTRATION",
                       "NR-PDU-SESSION psi=1", "NR-PDU-SESSION psi=2",
                       "NR-N3-UPLINK psi=1", "NR-N3-UPLINK psi=2", "NR-N3-DOWNLINK psi=1",
                       "NR-N3-DOWNLINK psi=2", "NR-MULTI-SESSION-ISOLATION",
                       "NR-TUN-REMOVED psi=1", "NR-TUN-REMOVED psi=2"):
            if marker not in evidence:
                raise RuntimeError(f"incomplete peer evidence: {marker}")
        for line in evidence.splitlines():
            if line.startswith("NR-PDU-SESSION "):
                teid = line.split("dl-teid=", 1)[1].split()[0]
                if f"TEID {teid} not found on GTP-U Downlink" not in read_log(gnb_log):
                    raise RuntimeError(f"gNB did not observe retired TEID {teid}")
        if "MM-REGISTERED/NORMAL-SERVICE" not in read_log(ue_log):
            raise RuntimeError("production UE did not log registered service")
        if bearer_aware:
            relay.verify_success(runtime / "as-reference.key")
            if scenario in ("success", "loss"):
                for marker in ("NR RLS rejected invalid bearer frame", "NR RLS rejected stale or misbound SRB1 frame",
                               "NR RLS dedicated frame rejected for configured radio profile"):
                    if marker not in read_log(gnb_log):
                        raise RuntimeError(f"missing production ingress refusal: {marker}")
            for log, markers in (
                (ue_log, ("NR SRB0 TM received CCCH", "NR SRB1 configured from RRCSetup",
                          "NR AS uplink Complete sealed", "NR SRB1 DL DCCH delivered protected=1")),
                (gnb_log, ("NR SRB0 TM received CCCH", "NR SRB1 PDCP12 AM12 SetupComplete accepted",
                           "NR AS downlink Command sealed", "NR AS active", "protected=1",
                           "NR signalling bearer resources cleared")),
                (peer_log, ("NR-INITIAL-CONTEXT-CONFIRMED UL-NAS-SMC-COUNT=0",)),
            ):
                for marker in markers:
                    if marker not in read_log(log):
                        raise RuntimeError(f"missing bearer-aware evidence in {log.name}: {marker}")
            print("RANWEAVE-NR-BEARER-SECURITY-COMPLETE", flush=True)
        if full:
            relay.data.verify(runtime / "as-reference.key", evidence)
            if scenario == "drb-pressure" and ("NR UE DRB admission refused PSI=1" not in read_log(ue_log) or
                                               "NR-DRB-ADMISSION-RECOVERED" not in evidence):
                raise RuntimeError("production DRB admission refusal and recovery were not both observed")
            for marker in ("NR full bearer profile refused raw user DATA", "NR full profile refused inconsistent N3 QFI",
                           "NR gNB refused unbound DRB frame"):
                if marker not in read_log(gnb_log):
                    raise RuntimeError(f"missing DRB production refusal: {marker}")
            print("RANWEAVE-NR-PROTECTED-USER-PLANE-COMPLETE", flush=True)
        if socket.if_nameindex() != [(1, "lo")]:
            raise RuntimeError("a virtual interface was left behind")
    print("RANWEAVE-NR-INTEGRATION-COMPLETE: both sessions, UE context, processes and TUNs cleaned", flush=True)


def establish_session(build, runtime, dnn, packet_type):
    subprocess.run(
        [build / "nr-cli", "imsi-999700000070001", "-e",
         f"ps-establish {packet_type} --dnn {dnn} --sst 1"],
        cwd=runtime, check=True, timeout=6,
    )


def mapped_tunnel(sock, peer, peer_log, psi, count=1):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and peer.poll() is None:
        prefix = f"NR-PDU-SESSION psi={psi} "
        lines = [line[len(prefix):] for line in read_log(peer_log).splitlines() if line.startswith(prefix)]
        if len(lines) >= count:
            fields = dict(field.split("=", 1) for field in lines[count - 1].split())
            return Tunnel(sock, ("127.0.0.2", 2152), int(fields["ul-teid"]), int(fields["dl-teid"]),
                          int(fields["qfi"]))
        time.sleep(.02)
    raise RuntimeError(f"NGAP tunnel map {psi}/{count} was not committed")


def captured_ra_shape(destination, network, *, flow_label=1, hop_limit=255):
    """IPv6, unicast ICMPv6 RA, autonomous /64 PIO and MTU as seen on xCloud N3."""
    prefix = ipaddress.IPv6Network(network).network_address.packed
    ra = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 64800, 0, 0)
    pio = struct.pack("!BBBBIII16s", 3, 4, 64, 0xc0, 0xffffffff, 0xffffffff, 0, prefix)
    mtu = struct.pack("!BBHI", 5, 1, 0, 1400)
    ip = v6_packet("fe80::1", destination, 58, ra + pio + mtu, hop_limit)
    # Use different flow labels to identify each negative packet in the DRB oracle.
    return struct.pack("!I", (6 << 28) | flow_label) + ip[4:]


def verify_ipv6_run(build, runtime, output, scenario, peer, peer_log, ue, gnb, relay, sock):
    def release():
        peer.stdin.write(b"r")
        peer.stdin.flush()

    wait_for(peer, peer_log, "NR-PRODUCTION-REGISTRATION", 12)
    establish_session(build, runtime, "alpha", scenario)
    first = mapped_tunnel(sock, peer, peer_log, 1, 1)
    establish_session(build, runtime, "beta", "IPv4")
    sibling = mapped_tunnel(sock, peer, peer_log, 2, 1)
    local, assigned, remote = "fe80::1234", "2001:db8:400:1::1234", "2001:db8:400:1::9"
    network = "2001:db8:400:1::/64"
    require(first.qfi == sibling.qfi and first.dl != sibling.dl, "RA fixture did not establish two independent tunnels with the same QFI")
    missing_container = Tunnel(sock, first.peer, first.ul, first.dl)
    unowned_qfi = Tunnel(sock, first.peer, first.ul, first.dl, 63)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wrong_socket:
        wrong_socket.bind(("127.0.0.5", 2152))
        wrong_peer = Tunnel(wrong_socket, first.peer, first.ul, first.dl, first.qfi)
        ingress_cases = [
            ("missing-container", missing_container, None),
            ("wrong-qfi", unowned_qfi, None),
            ("unknown-teid", first, 0x7fffffff),
            ("wrong-upf-peer", wrong_peer, None),
            ("same-qfi-wrong-family", sibling, None),
        ]
        rejected_ra = []

        def check_ingress():
            for label, (name, tunnel, teid) in enumerate(ingress_cases, start=2):
                ip = captured_ra_shape(local, network, flow_label=label)
                rejected_ra.append(ip)
                tunnel.send(ip, teid, evidence=False)
                if name == "missing-container":
                    wait_for(gnb, output / "gnb.log", "refused N3 peer or PDU Session Container", 4)
                if name == "wrong-qfi":
                    wait_for(gnb, output / "gnb.log", "refused inconsistent N3 QFI", 4)
                tun_for(assigned, present=False)
            first.send(captured_ra_shape(local, network, flow_label=7, hop_limit=64), evidence=False)
            time.sleep(.15)
            tun_for(assigned, present=False)

        first_tun = first.discover(local, assigned, network, output / "initial-ipv6-tun.json",
                                   before_advertisement=check_ingress, packet=captured_ra_shape(local, network))
    first.send(captured_ra_shape(local, "2001:db8:400:9::/64", flow_label=8), evidence=False)
    time.sleep(.15)
    tun_for("2001:db8:400:9::1234", present=False)
    require(tun_for(assigned) == first_tun, "conflicting RA displaced the session prefix")
    flows = [(assigned, remote, "initial-ipv6")]
    if scenario == "ipv4v6":
        require(tun_for("10.70.1.2") == first_tun, "IPv4v6 did not share a single TUN")
        flows.append(("10.70.1.2", "10.70.1.9", "initial-ipv4"))
    else:
        tun_for("10.70.1.2", present=False)
    first.probe_flows(first_tun, flows)
    sibling_name = tun_for("10.70.2.2")
    wrong_v6 = udp_packet(remote, assigned, 42009, 49152, b"wrong-family-ipv6")
    sibling.send(wrong_v6, evidence=False)
    rejected = [(sibling.qfi, wrong_v6)]
    if scenario == "ipv6":
        wrong_v4 = udp_packet("10.70.2.9", "10.70.2.2", 42009, 49152, b"wrong-family-ipv4")
        first.send(wrong_v4, evidence=False)
        rejected.append((first.qfi, wrong_v4))
    sibling.probe(sibling_name, "10.70.2.2", "10.70.2.9", "sibling-initial", wrong_tunnel=first)
    soak = int(os.environ.get("RANWEAVE_SOAK_SECONDS", "0"))
    if soak:
        samples = []
        for _ in soak_windows(soak, int(os.environ.get("RANWEAVE_SOAK_INTERVAL", "20"))):
            first.probe_flows(first_tun, flows)
            sibling.probe(sibling_name, "10.70.2.2", "10.70.2.9", "sibling-soak")
            samples.append({"timestamp_ns": time.monotonic_ns(),
                            "gnb": process_sample(gnb.pid), "ue": process_sample(ue.pid),
                            "interfaces": [name for _, name in socket.if_nameindex()]})
        (output / "nr-soak.json").write_text(json.dumps(samples, indent=2) + "\n")

    release()
    wait_for(peer, peer_log, "NR-IP-ALPHA-RELEASED", 8)
    tun_for(assigned, present=False)
    tun_for(local, present=False)
    sibling.probe(sibling_name, "10.70.2.2", "10.70.2.9", "sibling-after-release")
    establish_session(build, runtime, "alpha", scenario)
    second = mapped_tunnel(sock, peer, peer_log, 1, 2)
    stale_ra = captured_ra_shape(local, network, flow_label=9)

    def check_retired_tunnel():
        first.send(stale_ra, evidence=False)
        rejected_ra.append(stale_ra)
        tun_for(assigned, present=False)

    second_tun = second.discover(local, assigned, network, output / "recreated-ipv6-tun.json",
                                 before_advertisement=check_retired_tunnel, packet=captured_ra_shape(local, network))
    second.probe(second_tun, assigned, remote, "recreated-ipv6", old_teid=first.dl)
    if scenario == "ipv4v6":
        require(tun_for("10.70.1.2") == second_tun, "recreated IPv4v6 did not share a single TUN")
        second.probe(second_tun, "10.70.1.2", "10.70.1.9", "recreated-ipv4")
    release()
    wait_for(peer, peer_log, "NR-IP-ALPHA-RECREATED-RELEASED", 8)
    tun_for(local, present=False)
    establish_session(build, runtime, "alpha", scenario)
    pending = mapped_tunnel(sock, peer, peer_log, 1, 3)
    require(len({first.dl, second.dl, pending.dl}) == 3, "an IPv6 release reused a downlink TEID")
    tun_for(local)
    rs = pending.receive(lambda ip: len(ip) >= 48 and ip[6:8] == bytes((58, 255))
                         and ip[40:42] == b"\x85\x00")
    require(rs[8:24] == socket.inet_pton(socket.AF_INET6, local), "pending RS used a different IID")
    tun_for(assigned, present=False)
    release()
    wait_for(peer, peer_log, "NR-UE-CONTEXT-RELEASE", 9)
    wait_for(ue, output / "ue.log", "RRC Release received", 4)
    tun_for(assigned, present=False)
    tun_for("10.70.2.2", present=False)
    require(socket.if_nameindex() == [(1, "lo")], "an NR TUN survived context cleanup")

    reference = runtime / "as-reference.key"
    relay.verify_success(reference)
    decoded = relay.data.decode_packets(reference)
    require(all(item not in decoded.values() for item in rejected), "wrong-family N3 payload reached a DRB")
    require(all(ip not in rejected_ra for _, ip in decoded.values()), "rejected N3 RA reached a protected DRB")
    for ra in (captured_ra_shape(local, network, flow_label=7, hop_limit=64),
               captured_ra_shape(local, "2001:db8:400:9::/64", flow_label=8)):
        require((first.qfi, ra) in decoded.values(), "UE-local RA rejection was not exercised over the protected DRB")
    require(relay.data.probes_sent and relay.data.replayed, "the RS did not exercise stale bearer generation fencing")
    for item in record_wire(output, first, sibling, second, pending):
        direction, qfi, packet = item["direction"], item["qfi"], bytes.fromhex(item["ip"])
        matching = [key for key, value in decoded.items() if key[0] == direction and value == (qfi, packet)]
        require(bool(matching), "exact N3 packet did not match independent DRB decryption")
        if len(packet) > 48:
            require(any(event[0] == "drb-amd" and event[1] == direction and event[2] == matching[0][1]
                        and event[6] == matching[0][2] and event[7] == 1 for event in relay.events),
                    "IPv6 data did not exercise AM segmentation")
    stop(ue)
    stop(gnb)
    peer.stdin.write(b"q")
    peer.stdin.close()
    require(peer.wait(timeout=6) == 0, "IP fixture peer failed")
    print(f"RANWEAVE-NR-DUAL-STACK-COMPLETE {scenario}", flush=True)


def verify_same_rate_run(build, runtime, output, scenario, peer, peer_log, ue, gnb, relay, sock):
    def operation(op, accepted=True):
        expected = "NR-QOS-MODIFIED" if accepted else "NR-QOS-REJECTED"
        marker = f"{expected} {op}\n"
        count = read_log(peer_log).count(marker)
        peer.stdin.write(op.encode())
        peer.stdin.flush()
        deadline = time.monotonic() + 8
        while read_log(peer_log).count(marker) <= count:
            require(peer.poll() is None and time.monotonic() < deadline, f"peer did not confirm {marker.strip()}")
            time.sleep(.02)

    def release_and_continue():
        peer.stdin.write(b"r")
        peer.stdin.flush()
        wait_for(peer, peer_log, "NR-RATE-ALPHA-RELEASED", 10)

    wait_for(peer, peer_log, "NR-PRODUCTION-REGISTRATION", 12)
    establish_session(build, runtime, "alpha", "IPv4")
    default = mapped_tunnel(sock, peer, peer_log, 1)
    establish_session(build, runtime, "beta", "IPv4")
    sibling = mapped_tunnel(sock, peer, peer_log, 2)
    t1 = tun_for("10.70.1.2")
    t2 = tun_for("10.70.2.2")
    windows = []
    result = {"scenario": scenario, "windows": windows, "continuity": {}}
    flow_default = (default, t1, "10.70.1.2", "10.70.1.10")
    flow_sibling = (sibling, t2, "10.70.2.2", "10.70.2.9")
    if scenario == "qos-rate-qfi-128":
        for op in "xugp":
            operation(op, accepted=False)
        operation("a")
        additional = Tunnel(sock, default.peer, default.ul, default.dl, sibling.qfi)
        flow_additional = (additional, t1, "10.70.1.2", "10.70.1.9")
        for name, flows, limited in (("qfi-alone-default", [flow_default], False),
                                     ("qfi-alone-additional", [flow_additional], False),
                                     ("qfi-combined", [flow_default, flow_additional], True)):
            window = rate_window(f"same-rate/{name}", flows, rounds=65, interval=.025)
            verify_rate_window(window, list(range(len(flows))), 128000, limited=limited)
            windows.append(window)
        release_and_continue()
        remaining = rate_window("same-rate/qfi-sibling-remaining", [flow_sibling], rounds=8, interval=.1)
        verify_rate_window(remaining, [0], 128000, limited=False)
        windows.append(remaining)
    else:
        for name, flows in (("dual-alone-alpha", [flow_default]), ("dual-alone-beta", [flow_sibling])):
            window = rate_window(f"same-rate/{name}", flows, rounds=65, interval=.025)
            verify_rate_window(window, [0], 64000, limited=True)
            windows.append(window)
        combined = rate_window("same-rate/dual-combined", [flow_default, flow_sibling], rounds=65, interval=.025)
        verify_rate_window(combined, [0, 1], 64000, limited=True)
        windows.append(combined)
        bound_alpha = max(combined["flows"][0][f"delivered_{d}"] for d in ("ul", "dl"))
        bound_beta = max(combined["flows"][1][f"delivered_{d}"] for d in ("ul", "dl"))
        result["continuity"]["combined_both_sessions_delivered"] = bound_alpha > 0 and bound_beta > 0
        release_and_continue()
        remaining = rate_window("same-rate/dual-beta-remaining", [flow_sibling], rounds=8, interval=.1)
        verify_rate_window(remaining, [0], 64000, limited=False)
        windows.append(remaining)
        if scenario == "qos-rate-dual-rebuild":
            establish_session(build, runtime, "alpha", "IPv4")
            wait_for(peer, peer_log, "NR-RATE-ALPHA-REBUILT", 10)
            rebuilt = mapped_tunnel(sock, peer, peer_log, 1, count=2)
            rebuilt_tun = tun_for("10.70.1.2")
            flow_rebuilt = (rebuilt, rebuilt_tun, "10.70.1.2", "10.70.1.10")
            after = rate_window("same-rate/dual-rebuilt-combined", [flow_sibling, flow_rebuilt],
                                rounds=65, interval=.025)
            verify_rate_window(after, [0, 1], 64000, limited=True)
            windows.append(after)
            result["continuity"]["rebuilt_and_sibling_delivered"] = all(
                after["flows"][i][f"delivered_{d}"] > 0 for i in (0, 1) for d in ("ul", "dl"))
    peer.stdin.write(b"r")
    peer.stdin.flush()
    wait_for(peer, peer_log, "NR-UE-CONTEXT-RELEASE", 12)
    wait_for(ue, output / "ue.log", "RRC Release received", 4)
    tun_for("10.70.1.2", present=False)
    tun_for("10.70.2.2", present=False)
    require(socket.if_nameindex() == [(1, "lo")], "same-rate scenario leaked a TUN")
    stop(ue)
    stop(gnb)
    log = read_log(output / "gnb.log")
    import re
    ue_lines = re.findall(r"NR AMBR owner=ue ue=1 psi=0 direction=\w+ rate=(\d+) burst=(\d+) "
                          r"generation=(\d+).*?rate-rejected=(\d+)/(\d+)", log)
    session_lines = re.findall(r"NR AMBR owner=session ue=1 psi=\d+ direction=\w+ rate=(\d+) "
                               r"burst=(\d+) generation=(\d+).*?rate-rejected=(\d+)/(\d+)", log)
    require(ue_lines and session_lines, "missing AMBR owner summaries")
    expected_ue_rate = "1000000000" if scenario == "qos-rate-qfi-128" else "64000"
    require({line[0] for line in ue_lines} == {expected_ue_rate}, "UE-AMBR rate differs from the scenario")
    require({line[0] for line in session_lines} == {"128000"}, "session AMBR rate differs from the scenario")
    result["ue_owners"] = {"rate": sorted({line[0] for line in ue_lines}),
                           "generations": sorted({line[2] for line in ue_lines}),
                           "rejected": sum(int(line[4]) for line in ue_lines)}
    result["session_owners"] = {"rate": sorted({line[0] for line in session_lines}),
                                "rejected": sum(int(line[4]) for line in session_lines)}
    if scenario == "qos-rate-qfi-128":
        require(result["session_owners"]["rejected"] > 0, "session bucket recorded no rate rejection")
    else:
        require(result["ue_owners"]["rejected"] > 0, "UE bucket recorded no rate rejection")
        require(len(result["ue_owners"]["generations"]) == 1,
                "session release/rebuild reset the shared UE bucket generation")
    (output / "same-rate.json").write_text(json.dumps(result, indent=2) + "\n")
    (output / "same-rate-windows.json").write_text(json.dumps(windows, indent=2) + "\n")
    peer.stdin.write(b"q")
    peer.stdin.close()
    require(peer.wait(timeout=6) == 0, "same-rate fixture peer cleanup failed")
    print(f"RANWEAVE-NR-SAME-RATE-COMPLETE {scenario}", flush=True)


def verify_qos_run(build, runtime, output, scenario, peer, peer_log, ue, gnb, relay, sock):
    if scenario in SAME_RATE_SCENARIOS:
        verify_same_rate_run(build, runtime, output, scenario, peer, peer_log, ue, gnb, relay, sock)
        return
    def operation(op, accepted=True):
        expected = "NR-QOS-MODIFIED" if accepted else "NR-QOS-REJECTED"
        marker = f"{expected} {op}\n"
        count = read_log(peer_log).count(marker)
        peer.stdin.write(op.encode())
        peer.stdin.flush()
        deadline = time.monotonic() + 8
        while read_log(peer_log).count(marker) <= count:
            require(peer.poll() is None and time.monotonic() < deadline, f"peer did not confirm {marker.strip()}")
            time.sleep(.02)

    dual = scenario in ("qos-ipv4v6", "qos-rate-ipv4v6")
    local_v6, ue_v6, peer_v6 = "fe80::1234", "2001:db8:400:1::1234", "2001:db8:400:1::"
    wait_for(peer, peer_log, "NR-PRODUCTION-REGISTRATION", 12)
    establish_session(build, runtime, "alpha", "IPv4v6" if dual else "IPv4")
    default = mapped_tunnel(sock, peer, peer_log, 1)
    establish_session(build, runtime, "beta", "IPv4")
    sibling = mapped_tunnel(sock, peer, peer_log, 2)
    additional = Tunnel(sock, default.peer, default.ul, default.dl, sibling.qfi)
    rejected = Tunnel(sock, default.peer, default.ul, default.dl, 18)
    replacement = None

    t1 = tun_for("10.70.1.2")
    t2 = tun_for("10.70.2.2")
    if dual:
        network = "2001:db8:400:1::/64"
        before_mapping = captured_ra_shape(local_v6, network, flow_label=11)

        def unowned_additional_ra():
            additional.send(before_mapping, evidence=False)
            wait_for(gnb, output / "gnb.log", "refused inconsistent N3 QFI", 4)
            tun_for(ue_v6, present=False)

        require(t1 == default.discover(local_v6, ue_v6, network, output / "qos-ipv6-tun.json",
                                       before_advertisement=unowned_additional_ra, packet=captured_ra_shape(local_v6, network)),
                "IPv4v6 addresses do not share the modified session TUN")
    original = socket.if_nametoindex(t1)

    def probe(tunnel, host, tag, wrong=None):
        flows = [("10.70.1.2", f"10.70.1.{host}", tag + "-v4")]
        if dual:
            flows.append((ue_v6, peer_v6 + f"{host:x}", tag + "-v6"))
        tunnel.probe_flows(t1, flows, wrong_tunnel=wrong)
        require(socket.if_nametoindex(t1) == original, "QoS-only procedure recreated the TUN")

    probe(default, 9, "default-before", wrong=additional)
    sibling.probe(t2, "10.70.2.2", "10.70.2.9", "sibling-before")
    for op in "xugp":
        operation(op, accepted=False)
    operation("a")
    if dual:
        additional.send(captured_ra_shape(local_v6, network, flow_label=12))
    probe(additional, 9, "added")
    probe(default, 10, "fallback")
    if scenario in RATE_SCENARIOS:
        default_flow = (default, t1, "10.70.1.2", "10.70.1.10")
        additional_flow = (additional, t1, ue_v6 if dual else "10.70.1.2",
                           peer_v6 + "9" if dual else "10.70.1.9")
        sibling_flow = (sibling, t2, "10.70.2.2", "10.70.2.9")
        alpha = [default_flow, additional_flow]
        control = rate_window("nr-control", alpha + [sibling_flow], rounds=6, interval=.14)
        verify_rate_window(control, [0, 1], 64000, limited=False)
        verify_rate_window(control, [2], 256000, limited=False)
        operation("I", accepted=False)
        session = rate_window("nr-session", alpha + [sibling_flow], rounds=65, interval=.025)
        verify_rate_window(session, [0, 1], 64000, initial_bytes=8999, limited=True)
        verify_rate_window(session, [2], 192000, limited=False)
        elapsed = session["finish_ns"] - session["start_ns"]
        ue_envelope = 24000 + elapsed * 192000 // 8_000_000_000
        for direction in ("ul", "dl"):
            total = sum(flow[f"offered_{direction}"] for flow in session["flows"])
            require(total > ue_envelope, "the combined offer would not exhaust a sequentially charged UE bucket")
        operation("S")
        operation("L")
        operation("L")
        aggregate = rate_window("nr-aggregate", [additional_flow, sibling_flow], rounds=65, interval=.025)
        verify_rate_window(aggregate, [0, 1], 64000, initial_bytes=8999, limited=True)
        operation("H")
        recovered = rate_window("nr-recovered", alpha + [sibling_flow], rounds=16, interval=.075)
        verify_rate_window(recovered, [0, 1, 2], 256000, limited=False)
        active = rate_window("nr-active-update", alpha, rounds=8, interval=.14,
                             mid_window=lambda: operation("T"))
        verify_rate_window(active, [0, 1], 64000, limited=False)
        require(socket.if_nametoindex(t1) == original, "AMBR changes recreated the owning TUN")
        (output / "rate-windows.json").write_text(json.dumps([control, session, aggregate, recovered, active], indent=2) + "\n")
    operation("m")
    probe(default, 9, "old-filter")
    probe(additional, 10, "new-filter")
    sibling.probe(t2, "10.70.2.2", "10.70.2.9", "sibling-shared-qfi")
    operation("d")
    if dual:
        after_removal = captured_ra_shape(local_v6, network, flow_label=13)
        additional.send(after_removal, evidence=False)
    probe(default, 10, "retired", wrong=additional)
    if scenario in ("qos-wrong-transaction", "qos-release-pending"):
        (runtime / "qos-transaction.pending").touch(exist_ok=False)
        operation("t" if scenario == "qos-wrong-transaction" else "c", accepted=False)
        require(relay.qos_stale_frame is not None, "no protected RRC completion was exercised")
        wait_for(gnb, output / "gnb.log", "NR DRB RRCReconfigurationComplete transaction mismatch", 5)
        if scenario == "qos-wrong-transaction":
            wait_for(gnb, output / "gnb.log", "NR DRB RRCReconfiguration timed out", 4)
            probe(default, 10, "timed-out", wrong=rejected)
        else:
            tun_for("10.70.1.2", present=False)
            sibling.probe(t2, "10.70.2.2", "10.70.2.9", "sibling-during-release")
            establish_session(build, runtime, "alpha", "IPv4")
            replacement = mapped_tunnel(sock, peer, peer_log, 1, 2)
            require(replacement.dl != default.dl, "released QoS session reused a downlink TEID")
            replacement_tun = tun_for("10.70.1.2")
            relay.socket.sendto(relay.qos_stale_frame, (default.peer[0], 4997))
            old_flow = Tunnel(sock, replacement.peer, replacement.ul, replacement.dl, 18)
            replacement.probe(replacement_tun, "10.70.1.2", "10.70.1.9", "replacement-default", wrong_tunnel=old_flow)
    elif scenario not in RATE_SCENARIOS:
        operation("b", accepted=False)
        probe(default, 9, "malformed-refused", wrong=rejected)
    sibling.probe(t2, "10.70.2.2", "10.70.2.9", "sibling-after")

    peer.stdin.write(b"r")
    peer.stdin.flush()
    if scenario in RATE_SCENARIOS:
        wait_for(peer, peer_log, "NR-RATE-ALPHA-RELEASED", 10)
        require("NR-RATE-MODIFIED-BEFORE-RELEASE psi=1" in read_log(peer_log),
                "overlapping rate update did not complete before session release")
        tun_for("10.70.1.2", present=False)
        sibling.probe(t2, "10.70.2.2", "10.70.2.9", "sibling-after-alpha-release", wrong_tunnel=default)
        peer.stdin.write(b"r")
        peer.stdin.flush()
    wait_for(peer, peer_log, "NR-UE-CONTEXT-RELEASE", 12)
    wait_for(ue, output / "ue.log", "RRC Release received", 4)
    tun_for("10.70.1.2", present=False)
    tun_for("10.70.2.2", present=False)
    if dual:
        tun_for(ue_v6, present=False)
    require(socket.if_nameindex() == [(1, "lo")], "a modified session leaked a TUN")

    reference = runtime / "as-reference.key"
    relay.verify_success(reference)
    decoded = relay.data.decode_packets(reference)
    by_payload = {(direction, qfi, packet): (drb, count)
                  for (direction, drb, count), (qfi, packet) in decoded.items()}
    if dual:
        require(all(packet not in (before_mapping, after_removal) for _, _, packet in by_payload),
                "RA for an unowned additional QFI reached a DRB")
    tunnels = [default, additional, sibling]
    if replacement:
        tunnels.append(replacement)
    for item in record_wire(output, *tunnels):
        key = item["direction"], item["qfi"], bytes.fromhex(item["ip"])
        require(key in by_payload, "exact N3 QoS packet was absent from the authenticated DRB")
        drb, count = by_payload[key]
        item["drb"], item["count"] = drb, count
    def alpha_address(item):
        direction, _, packet = item
        if packet[0] >> 4 == 4:
            offset = 12 if direction == 0 else 16
            return packet[offset:offset + 4] == socket.inet_aton("10.70.1.2")
        offset = 8 if direction == 0 else 24
        return packet[offset:offset + 16] in (socket.inet_pton(socket.AF_INET6, ue_v6),
                                              socket.inet_pton(socket.AF_INET6, local_v6))

    alpha = [item for item in by_payload if item[1] in (default.qfi, additional.qfi)
             and alpha_address(item) and b"replacement-default" not in item[2]]
    alpha_drbs = {by_payload[item][0] for item in alpha}
    require(len(alpha_drbs) == 1 and {item[1] for item in alpha} == {default.qfi, additional.qfi},
            "the two QFIs did not share the same DRB")
    markers = [(drb, count, qfi) for drb, count, qfi in relay.data.end_markers if drb in alpha_drbs]
    initial_counts = [count for (direction, drb, count), (_, payload) in decoded.items()
                      if direction == 0 and drb in alpha_drbs and b"default-before" in payload]
    added_counts = [count for (direction, drb, count), (_, payload) in decoded.items()
                    if direction == 0 and drb in alpha_drbs and b"added-" in payload]
    first_markers = [count for _, count, qfi in markers if qfi == additional.qfi]
    require(len(first_markers) == 1 and max(initial_counts) < first_markers[0] < min(added_counts),
            "SDAP End-Marker was not protected before opening the added QoS flow")
    if replacement:
        replacement_drbs = {binding[0] for key, binding in by_payload.items() if b"replacement-default" in key[2]}
        require(len(replacement_drbs) == 1 and not alpha_drbs.intersection(replacement_drbs),
                "stale modification completion was not fenced by a fresh DRB")
    for direction in (0, 1):
        values = [[count for (lane, drb, count), (_, packet) in decoded.items()
                   if lane == direction and drb in alpha_drbs and tag in packet]
                  for tag in (b"default-before", b"added", b"new-filter", b"retired")]
        require(all(values) and all(max(a) < min(b) for a, b in zip(values, values[1:])),
                "PDCP COUNT failed to progress across all modifications")
    if scenario in RATE_SCENARIOS:
        for window in (control, session, aggregate, recovered, active):
            for flow in window["flows"]:
                qfi = flow["qfi"]
                ul = bytes.fromhex(flow["sample_gtpu_ul"])[16:]
                dl = bytes.fromhex(flow["sample_application_dl"])
                require((0, qfi, ul) in by_payload and any(
                    direction == 1 and candidate_qfi == qfi and payload.endswith(dl)
                    for direction, candidate_qfi, payload in by_payload),
                    "a sampled rate window packet did not match the independent protected DRB oracle")
    (output / "qos-wire-oracle.json").write_text(json.dumps([
        {"direction": direction, "qfi": qfi, "drb": drb, "count": count, "payload": packet.hex()}
        for (direction, qfi, packet), (drb, count) in by_payload.items()], indent=2) + "\n")
    stop(ue)
    stop(gnb)
    if scenario in RATE_SCENARIOS:
        import re
        log = read_log(output / "gnb.log")
        for owner, psi in (("ue", 0), ("session", 1)):
            for direction in ("ul", "dl"):
                matches = re.findall(rf"NR AMBR owner={owner} ue=1 psi={psi} direction={direction} rate=64000 "
                                     r"burst=8999 generation=([0-9]+).*?rate-rejected=([0-9]+)/([0-9]+)", log)
                require(any(int(rejected) for _, _, rejected in matches), f"{owner} {direction} recorded no rate rejection")
                if owner == "ue":
                    expected = "3" if scenario == "qos-rate-ipv4" else "2"
                    require({generation for generation, _, _ in matches} == {expected},
                            "the duplicate UE-AMBR update changed its policy generation")
    peer.stdin.write(b"q")
    peer.stdin.close()
    require(peer.wait(timeout=6) == 0, "QoS fixture peer cleanup failed")
    if scenario in RATE_SCENARIOS:
        print(f"RANWEAVE-NR-RATE-COMPLETE {scenario}", flush=True)
    print(f"RANWEAVE-NR-QOS-MODIFICATION-COMPLETE {scenario}", flush=True)


def cleanup_children(children):
    for child in reversed(children):
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)
        if child.stdin and not child.stdin.closed:
            child.stdin.close()


def verify_negative(scenario, relay, peer, peer_log, ue, ue_log, gnb, gnb_log):
    if scenario == "mismatch":
        wait_for(ue, ue_log, "NR RLS profile mismatch", 5)
        wait_for(gnb, gnb_log, "NR RLS profile mismatch", 5)
    elif scenario == "protected-mac":
        wait_for(gnb, gnb_log, "NR AS active", 12)
        wait_for(ue, ue_log, "NR SRB1 downlink integrity check failed", 5)
        wait_for(peer, peer_log, "NR-PROTECTED-REGISTRATION-REJECTED", 5)
        wait_for(gnb, gnb_log, "NR signalling bearer resources cleared", 5)
    else:
        wait_for(peer, peer_log, "NR-INITIAL-CONTEXT-SECURITY-FAILURE", 12)
        wait_for(gnb, gnb_log, "NR signalling bearer resources cleared", 5)
        if scenario in ("command-mac", "unsupported-command", "wrong-key"):
            wait_for(ue, ue_log, "NR SecurityModeCommand refused before activation", 5)
        if scenario == "unsupported-command":
            wait_for(ue, ue_log, "reason=unsupported-algorithms", 5)
        if scenario in ("timeout", "transaction"):
            wait_for(gnb, gnb_log, "NR AS security procedure timed out", 5)
        if scenario == "transaction":
            wait_for(gnb, gnb_log, "NR AS security response transaction mismatch", 5)
    if scenario == "command-mac":
        wait_for(gnb, gnb_log, "RRC Setup for UE[2]", 2)
        relay.probe_neighbor()
        wait_for(gnb, gnb_log, "NR RLS ignored duplicate SRB0 with existing SRB1 UE[2]", 2)
        wait_for(gnb, gnb_log, "NR signalling bearer resources cleared UE[2]", 5)
        relay.probe_neighbor()
        wait_for(gnb, gnb_log, "NR RLS rejected stale SRB0 epoch UE[2]", 2)
        relay.probe_neighbor(epoch=2)
        deadline = time.monotonic() + 2
        while read_log(gnb_log).count("RRC Setup for UE[2]") < 2:
            if time.monotonic() >= deadline:
                raise RuntimeError("neighbor did not establish a newer radio epoch after cleanup")
            time.sleep(0.02)
    if ((scenario != "protected-mac" and "NR AS active" in read_log(gnb_log)) or
            "NR-PRODUCTION-REGISTRATION" in read_log(peer_log) or
            "protected=1" in read_log(gnb_log) or socket.if_nameindex() != [(1, "lo")]):
        raise RuntimeError(f"unauthorized protected signaling or leaked TUN in {scenario}")
    stop(ue)
    stop(gnb)
    if scenario != "mismatch":
        peer.stdin.write(b"q")
        peer.stdin.close()
        if peer.wait(timeout=5):
            raise RuntimeError("negative fixture cleanup failed")
    print(f"RANWEAVE-NR-BEARER-NEGATIVE-COMPLETE {scenario}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--repeat", type=int, choices=tuple(range(1, 21)), default=3)
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--bearer-aware", action="store_true")
    profiles.add_argument("--full-bearer", action="store_true")
    parser.add_argument("--scenario", default="success", choices=("success", "loss", "mismatch",
                        "command-mac", "unsupported-command", "transaction", "timeout", "wrong-key",
                        "missing-key", "capability", "release-pending", "protected-mac", "barred") + DATA_FAULTS + IDLE_SCENARIOS + REGISTRATION_SCENARIOS + IP_SCENARIOS + QOS_SCENARIOS + FAILURE_SCENARIOS + MULTI_AF_SCENARIOS + RELEASE_SCENARIOS + LEGACY_RELEASE_SCENARIOS + SEQ_SCENARIOS + PENDING_ACTIVITY_SCENARIOS + NEGATIVE_ORDER_SCENARIOS + D06_SCENARIOS + D10_ALL + AMF_RESTART)
    parser.add_argument("--isolated-from", help=argparse.SUPPRESS)
    parser.add_argument("--runtime-dir", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--soak-seconds", type=int, default=0, help=argparse.SUPPRESS)
    parser.add_argument("--soak-interval", type=int, default=20, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.full_bearer and args.scenario not in ("success", *DATA_FAULTS, *IDLE_SCENARIOS,
                                                  *REGISTRATION_SCENARIOS, *IP_SCENARIOS, *QOS_SCENARIOS,
                                                  *FAILURE_SCENARIOS, *MULTI_AF_SCENARIOS, *RELEASE_SCENARIOS, *PENDING_ACTIVITY_SCENARIOS,
                                                  *NEGATIVE_ORDER_SCENARIOS, *D06_SCENARIOS, *D10_ALL, *AMF_RESTART):
        parser.error("this scenario belongs to the SRB-aware profile")
    if not args.full_bearer and args.scenario in (*DATA_FAULTS, *IDLE_SCENARIOS,
                                                  *REGISTRATION_SCENARIOS, *IP_SCENARIOS, *QOS_SCENARIOS,
                                                  *FAILURE_SCENARIOS, *MULTI_AF_SCENARIOS, *RELEASE_SCENARIOS, *PENDING_ACTIVITY_SCENARIOS,
                                                  *NEGATIVE_ORDER_SCENARIOS, *D06_SCENARIOS, *D10_ALL, *AMF_RESTART):
        parser.error("DRB and idle scenarios require the full bearer profile")
    if args.scenario != "success" and args.scenario not in (*LEGACY_RELEASE_SCENARIOS, *SEQ_SCENARIOS) and not (args.bearer_aware or args.full_bearer):
        parser.error("fault scenarios require bearer-aware profile")
    build, output = args.build.resolve(), args.output.resolve()
    os.environ["RANWEAVE_SOAK_SECONDS"] = str(args.soak_seconds)
    os.environ["RANWEAVE_SOAK_INTERVAL"] = str(args.soak_interval)
    if args.isolated_from:
        if args.runtime_dir is None:
            parser.error("isolated run requires its parent-owned runtime directory")
        run_isolated(build, output, args.isolated_from, args.runtime_dir,
                     args.bearer_aware or args.full_bearer, args.scenario, args.full_bearer)
        return

    binaries = ((*BINARIES, "nr-cli") if args.full_bearer and
                args.scenario in ("success", *REGISTRATION_SCENARIOS, *IP_SCENARIOS, *QOS_SCENARIOS, *GNB_RESET,
                                  *GNB_PARTIAL, *OVERLOAD)
                else BINARIES)
    for name in binaries:
        binary = build / name
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"required production or fixture binary unavailable: {binary}")
    output.mkdir(parents=True, exist_ok=False)
    with (output / "binaries.sha256").open("w") as evidence:
        for name in binaries:
            evidence.write(f"{hashlib.sha256((build / name).read_bytes()).hexdigest()}  {name}\n")

    for i in range(1, args.repeat + 1):
        run = output / f"run-{i}"
        run.mkdir()
        print(f"NR deterministic integration {i}/{args.repeat}", flush=True)
        with tempfile.TemporaryDirectory(prefix="ranweave-nr-") as runtime:
            command = ["unshare", "--net", "--pid", "--fork", "--kill-child", "--mount-proc", "--",
                       sys.executable, Path(__file__).resolve(), build, run, "--runtime-dir", runtime,
                       "--isolated-from", os.readlink("/proc/self/ns/net"),
                       "--soak-seconds", str(args.soak_seconds), "--soak-interval", str(args.soak_interval)]
            if args.full_bearer:
                command += ["--full-bearer", "--scenario", args.scenario]
            elif args.bearer_aware:
                command += ["--bearer-aware", "--scenario", args.scenario]
            else:
                command += ["--scenario", args.scenario]
            subprocess.run(command, check=True, timeout=300 + args.soak_seconds)


if __name__ == "__main__":
    main()
