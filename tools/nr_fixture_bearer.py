"""Private-namespace RLS relay and independent SRB security oracle for the NR fixture."""

import collections
import hashlib
import hmac
import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path

GNB = ("127.0.0.2", 4997)
RELAY = ("127.0.0.4", 4997)
RLS_BODY = 26
RLC_BODY = 40
RRC_CONFIG_FAULTS = ("drb-invalid-lcid", "drb-unsupported-pdcp", "drb-unsupported-rlc")


def srb_frame(packet):
    if len(packet) <= RLC_BODY or packet[4] != 6 or packet[13] != 3:
        return None
    frame = packet[RLS_BODY:]
    if frame[0] != 1 or int.from_bytes(frame[12:14], "big") != len(packet) - RLC_BODY:
        return None
    return frame[1], frame[2], int.from_bytes(frame[4:12], "big"), packet[RLC_BODY:]


class Relay:
    def __init__(self, output, scenario, full=False, reference=None, fixture=None, bind=None, gnb=None,
                 wire_name="bearer-wire.json", relearn_ue=False):
        self.scenario = scenario
        self.output = output
        self.reference = reference
        # Additive (default False keeps the historical single-learn behaviour): when enabled, the relay re-adopts the UE
        # source address if a restarted UE process reappears on a new ephemeral port (used by the dual-UE partial-reset
        # scenario where UE-A is reset and re-accesses on the same RLS relay).
        self.relearn_ue = relearn_ue
        # Optional per-instance binding/target so two relays can each front one UE against the same gNB (dual-UE
        # preflight). Defaults reproduce the historical single-relay behaviour exactly.
        self.bind_addr = bind if bind is not None else RELAY
        self.gnb_target = gnb if gnb is not None else GNB
        self.wire_name = wire_name
        self.held_config = []
        self.fixture = fixture
        self.changed_config = None
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(self.bind_addr)
        self.socket.settimeout(0.05)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.ue = None
        # Deterministic per-UE capture generation: bumped exactly when a genuine re-access presents a NEW RLS source
        # address on this (single-UE) relay. Stamped onto captured DRB frames so pre/post belong to distinct lifecycles
        # without relying on the (reset-prone) radio epoch or the (possibly reused) STI.
        self.capture_generation = 0
        self.events = []
        self.sealed = {}
        self.segments = collections.defaultdict(dict)
        self.errors = []
        self.changed = set()
        self.lost_data = None
        self.delayed_duplicate = None
        self.neighbor = None
        self.neighbor_setup = None
        self.neighbor_heartbeat = None
        self.next_heartbeat = 0
        self.terminal_downlink = None
        self.qos_stale_frame = None
        self.qos_changed_sn = None
        self.data = None
        # Deterministic radio-failure injection, driven by the orchestrating script in the same process.
        self.arm_rrc_reject = False
        self.rrc_reject = None
        self.reject_injections = 0
        # For the RRC Reject scenario, reject every post-registration uplink SRB0 RRCSetupRequest until the script
        # disarms, so a release-triggered or explicit Service Request access is deterministically rejected.
        self.reject_active = scenario == "service-request-rrc-reject"
        self.srb0_setups = 0
        self.gnb_sti = None
        self.blackout = False
        self.blackout_drops = 0
        # Stale-frame replay for the radio-epoch lifecycle scenario. Genuine old-epoch SRB1/DRB frames are captured
        # before RLF and later replayed through the current RLS transport association envelope after reconnection.
        self.srb_initial_epoch = None
        self.old_epoch = None
        self.captured = {}
        self.last_ul_env = None
        self.last_ul_sti = None
        self.last_dl_env = None
        self.last_dl_sti = None
        self.stale_injections = 0
        self.stale_keys = []
        if full:
            from nr_fixture_drb import DataOracle
            self.data = DataOracle(self.record, scenario, reference.parent)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, exc_type, *_):
        self.stop.set()
        self.thread.join(1)
        self.socket.close()
        if self.neighbor:
            self.neighbor.close()
        if self.thread.is_alive():
            raise RuntimeError("RLS relay did not stop")
        (self.output / self.wire_name).write_text(json.dumps(self.events, indent=2) + "\n")
        if not exc_type and self.errors:
            raise RuntimeError(str(self.errors[0]))

    def run(self):
        try:
            while not self.stop.is_set():
                if self.neighbor and self.neighbor_heartbeat and time.monotonic() >= self.next_heartbeat:
                    self.neighbor.sendto(self.neighbor_heartbeat, self.gnb_target)
                    self.next_heartbeat = time.monotonic() + 0.5
                try:
                    packet, address = self.socket.recvfrom(16384)
                except TimeoutError:
                    continue
                if address == self.gnb_target:
                    target = self.ue
                    if len(packet) >= 13:
                        self.gnb_sti = packet[5:13]
                        self.last_dl_env = packet[0:4]
                        self.last_dl_sti = packet[5:13]
                elif address[0].startswith("127.") and address[1] != 4997:
                    if self.ue is None:
                        self.ue = address
                    elif self.relearn_ue and address != self.ue:
                        # A genuine re-access (the UE was restarted) presents a new RLS source address: bump the capture
                        # generation so post-Reset frames are attributable to the new lifecycle deterministically.
                        self.ue = address
                        self.capture_generation += 1
                        self.record("capture-generation", self.capture_generation)
                    target = self.gnb_target if address == self.ue else None
                    if target == self.gnb_target and len(packet) >= 13:
                        self.last_ul_env = packet[0:4]
                        self.last_ul_sti = packet[5:13]
                else:
                    target = None
                if target == self.gnb_target and self.reject_active and self._reject_srb0_setup(packet):
                    # The real UE's RRCSetupRequest is replaced by a valid gNB-shaped RRCReject; the request itself is
                    # never forwarded, so the production gNB does not see this attempt.
                    continue
                if self.blackout and len(packet) > 4 and packet[4] in (4, 5):
                    # Suppress only RLS heartbeat and heartbeat-ack traffic; every other frame still flows.
                    self.blackout_drops += 1
                    continue
                if target:
                    for wire in self.inspect(packet):
                        self.socket.sendto(wire, target)
        except Exception as exc:
            self.errors.append(exc)
            print(f"NR-RELAY-ERROR {exc!r}", flush=True)

    def rrc_reject_payload(self):
        if self.rrc_reject is None:
            out = subprocess.run((self.fixture, "--encode-rrc-reject"), capture_output=True, check=True, timeout=5)
            self.rrc_reject = bytes.fromhex(out.stdout.decode().strip())
        return self.rrc_reject

    def _reject_srb0_setup(self, packet):
        """Reject the configured-th uplink SRB0 RRCSetupRequest with a valid DL-CCCH RRCReject (one-shot)."""
        frame = srb_frame(packet)
        if frame is None:
            return False
        direction, rb, epoch, _ = frame
        if direction != 0 or rb != 0 or not epoch:
            return False
        self.srb0_setups += 1
        if self.srb0_setups < 2:
            return False
        reject = self.rrc_reject_payload()
        # The UE only accepts downlink frames carrying the association STI it learned from heartbeat-ack, which is the
        # STI of the gNB-originated frames the relay forwards (the uplink SRB0 request may carry a different local id).
        sti = self.gnb_sti if self.gnb_sti is not None else packet[5:13]
        # BearerFrame (SBI v1 signalling): version=1, direction=downlink(1), bearer=SRB0(0), channel=0, epoch, length.
        bearer = bytes((1, 1, 0, 0)) + epoch.to_bytes(8, "big") + len(reject).to_bytes(2, "big") + reject
        # RLS PDU_TRANSMISSION: type=6(BEARER), sti, pduId=payload=0, pduLength=bearer length.
        header = packet[0:4] + bytes((6,)) + sti + bytes((3,)) + bytes(8) + len(bearer).to_bytes(4, "big")
        self.socket.sendto(header + bearer, self.ue)
        self.reject_injections += 1
        self.record("rrc-reject-injected", epoch, (header + bearer).hex())
        return True

    def record(self, *event):
        # Rate scenarios deliberately offer more IP packets. The 32-octet
        # DRB grants segment each one into multiple recorded AMD events.
        soak = int(os.environ.get("RANWEAVE_SOAK_SECONDS", "0"))
        event_limit = (24000 if self.scenario.startswith("qos-rate-")
                       else max(3000, soak * 20) if soak else 3000)
        if len(self.events) >= event_limit:
            raise RuntimeError("RLS fixture event bound exceeded")
        self.events.append(event)

    def _decrypt_srb_clear(self, direction, epoch, sn):
        # The synthetic AS oracle key only exists once the UE has registered; skip decryption before then.
        if self.reference is None or not self.reference.exists():
            return None
        wire = self.sealed.get((direction, epoch, sn))
        if wire is None or len(wire) < 6:
            return None
        header, body = wire[:2], wire[2:]
        if int.from_bytes(header, "big") != sn:
            return None
        try:
            root = self.reference.read_bytes()
            prefix = sn.to_bytes(4, "big") + bytes((direction << 2, 0, 0, 0))
            ctr = ("enc", "-aes-128-ctr", "-K", algorithm_key(root, 3).hex(), "-iv", (prefix + bytes(8)).hex())
            return openssl(ctr, body)
        except Exception:
            return None

    def _is_reconfiguration_complete(self, direction, epoch, sn):
        clear = self._decrypt_srb_clear(direction, epoch, sn)
        # UL-DCCH c1 RRCReconfigurationComplete: the top five bits of the first UPER octet are 0b00001 (0x08).
        return bool(clear) and len(clear) >= 5 and (clear[0] & 0xF8) == 0x08

    def _capture(self, packet):
        """Capture the first genuine old-epoch SRB1 and DRB frame per direction for later stale-frame replay."""
        if self.scenario != "radio-link-failure-recovery":
            return
        if len(packet) <= RLS_BODY or packet[4] != 6 or packet[13] != 3:
            return
        inner = packet[RLS_BODY:]
        if not inner:
            return
        version = inner[0]
        if version == 1:
            if len(inner) < 14 or inner[2] != 1:  # only SRB1; SRB0 CCCH is not a protected frame
                return
            direction = inner[1]
            epoch = int.from_bytes(inner[4:12], "big")
            kind = "srb-ul" if direction == 0 else "srb-dl"
        elif version == 2:
            if len(inner) < 18 or not 1 <= inner[2] <= 32:
                return
            direction = inner[1]
            epoch = int.from_bytes(inner[4:12], "big")
            kind = "drb-ul" if direction == 0 else "drb-dl"
        else:
            return
        if not epoch:
            return
        if self.old_epoch is None:
            self.old_epoch = epoch
        if epoch != self.old_epoch:
            return
        if kind not in self.captured:
            self.captured[kind] = bytes(packet)

    def inspect(self, packet):
        self._capture(packet)
        if len(packet) > RLS_BODY and packet[4] == 6 and packet[13] == 1:
            channel = int.from_bytes(packet[18:22], "big")
            if channel not in (0, 1, 4):
                raise RuntimeError(f"unexpected raw dedicated RRC transport channel {channel}")

        if self.data:
            frames = self.data.inspect(packet, capture_generation=self.capture_generation)
            if frames is not None:
                return frames

        frame = srb_frame(packet)
        if frame is None:
            return (packet,)
        direction, rb, epoch, payload = frame
        if rb == 0:
            self.record("TM", direction, epoch, payload.hex())
            if direction == 0 and self.scenario == "command-mac" and self.neighbor is None:
                # A second private radio association stops after real RRCSetup. It sends no initial NAS.
                self.neighbor = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                self.neighbor.bind(("127.0.0.5", 0))
                identity = (0x1A22B33C44D55E66).to_bytes(8, "big")
                heartbeat = packet[:4] + b"\x04" + identity + bytes(12) + b"\x01"
                self.neighbor_heartbeat = heartbeat
                self.neighbor.sendto(heartbeat, GNB)
                self.next_heartbeat = time.monotonic() + 0.5
                self.neighbor_setup = packet[:5] + identity + packet[13:]
                self.neighbor.sendto(self.neighbor_setup, GNB)
            return (packet,)
        if not payload[0] & 0x80:
            self.record("STATUS", direction, payload.hex())
            if (self.scenario == "loss" and direction == 1 and "loss" in self.changed and
                    payload == bytes.fromhex("000180000400000015")):
                # TS 38.322 AM12 STATUS with ACK_SN 1, NACK_SN 0, missing SO 0..21.
                self.changed.add("status-nack")
            if self.scenario == "release-pending" and direction == 0 and self.terminal_downlink is not None:
                self.record("drop-release-STATUS", direction, payload.hex())
                return ()
            return (packet,)

        sn = (payload[0] & 15) << 8 | payload[1]
        si = (payload[0] >> 4) & 3
        so = int.from_bytes(payload[2:4], "big") if si in (2, 3) else 0
        data = payload[4 if so else 2:]
        self.record("AMD", direction, sn, si, so, len(data))
        if self.srb_initial_epoch is None:
            self.srb_initial_epoch = epoch
        self.store(direction, epoch, sn, si, so, data)

        if self.scenario == "loss" and direction == 0 and sn == 0 and so == 0:
            if "loss" not in self.changed:
                if si != 1:
                    raise RuntimeError("first production SetupComplete must be segmented in the loss scenario")
                self.changed.add("loss")
                self.lost_data = data
                self.record("drop-AMD", direction, sn, so, data.hex())
                return ()
            if "status-nack" in self.changed:
                if data != self.lost_data:
                    raise RuntimeError("RLC retransmission changed sealed payload bytes")
                self.changed.add("status-retransmitted")
                self.record("retransmitted-AMD", direction, sn, so, data.hex())
        if self.scenario in ("success", "loss") and direction == 0 and sn == 1 and "bad-frames" not in self.changed:
            self.changed.add("bad-frames")
            bad_identity = bytearray(packet)
            bad_identity[RLS_BODY + 2] = 2
            stale = bytearray(packet)
            stale[RLS_BODY + 4:RLS_BODY + 12] = (epoch + 1).to_bytes(8, "big")
            raw = bytearray(packet[:RLS_BODY])
            raw[13] = 1
            raw[18:22] = (7).to_bytes(4, "big")
            raw[22:26] = (1).to_bytes(4, "big")
            self.record("copy-invalid-bearer-wrong-epoch-and-raw", direction, sn)
            self.delayed_duplicate = packet
            return bytes(bad_identity), bytes(stale), bytes(raw) + b"\x00", packet, packet
        if direction == 0 and sn == 2 and self.delayed_duplicate:
            delayed, self.delayed_duplicate = self.delayed_duplicate, None
            self.record("delayed-duplicate", direction, 1)
            return delayed, packet

        if self.scenario in ("command-mac", "unsupported-command") and direction == 1 and sn == 2:
            if si != 0:
                raise RuntimeError("activating message crossed the fixture grant")
            changed = bytearray(packet)
            if self.scenario == "command-mac":
                changed[-1] ^= 1
            else:
                # DL-DCCH c1, the RRC transaction, IE presence and extension bits precede NEA2.
                # Clear the 2 bit in the 3-bit cipheringAlgorithm ordinal to send NEA0.
                changed[RLC_BODY + 5] ^= 0x01
            self.record(self.scenario, direction, sn)
            return (bytes(changed),)
        if self.scenario in ("transaction", "timeout") and direction == 0 and sn == 3:
            self.record(self.scenario, direction, sn)
            if self.scenario == "timeout":
                return ()
            if si != 0:
                raise RuntimeError("completing message crossed the fixture grant")
            changed = bytearray(packet)
            # Toggle the first transaction bit after UL-DCCH's c1 choice.
            changed[RLC_BODY + 4] ^= 0x04
            return (bytes(changed),)
        if self.scenario == "protected-mac" and direction == 1 and sn == 3 and so == 0:
            changed = bytearray(packet)
            changed[RLC_BODY + 4] ^= 1
            self.record("tamper-active-pdcp", direction, sn)
            return (bytes(changed),)
        if self.scenario in RRC_CONFIG_FAULTS and direction == 1 and sn == 4:
            start = RLC_BODY + (4 if si in (2, 3) else 2)
            if self.changed_config:
                return (packet[:start] + self.changed_config[so:so + len(data)],)
            self.held_config.append((packet[:start], so, len(data)))
            if len(self.held_config) > 16:
                raise RuntimeError("captured RRC configuration exceeded the fixture bound")
            sealed = self.sealed.get((direction, epoch, sn))
            if sealed is None:
                return ()
            self.changed_config = self.reprotect_srb(direction, sn, sealed, self.change_rrc_configuration)
            self.record(self.scenario, direction, sn)
            return tuple(head + self.changed_config[offset:offset + size]
                         for head, offset, size in self.held_config)

        if self.scenario == "release-during-pending-activity" and direction == 0 and \
                self._is_reconfiguration_complete(direction, epoch, sn):
            # Hold (do not forward) the UE's RRCReconfigurationComplete toward the gNB, identified by content rather
            # than a fixed PDCP COUNT. The UE has already received the RRCReconfiguration, so its downlink PDCP COUNT
            # stays contiguous and the later RRCRelease is delivered and drives it to CM-IDLE. The gNB never sees the
            # completion, so its DRB setup transaction stays genuinely pending with no Setup Response. This campaign's
            # UE establishes only Alpha and does not retry a session. Retransmissions of the same SN are swallowed
            # without buffering.
            self.record("release-during-pending-activity", direction, sn)
            if "pending-observed" not in self.changed:
                self.changed.add("pending-observed")
                (self.reference.parent / "rrc-config-pending").touch(exist_ok=False)
            return ()
        if self.scenario == "release-after-setup-failure" and direction == 0 and \
                self._is_reconfiguration_complete(direction, epoch, sn):
            # WP-B negative control: DROP the UE's RRCReconfigurationComplete (no forward, no buffer, no marker) so the
            # gNB's DRB setup times out and settles as a failure BEFORE the release. The peer then consumes the
            # decodable failed-to-setup Response and sends a full UE Context Release; the acceptance witness shows that
            # no pending data transaction existed at acceptance.
            self.record("release-after-setup-failure", direction, sn)
            return ()
        if self.scenario == "drb-release-config" and direction == 1:
            if sn == 4 and "config-forwarded" not in self.changed:
                if len(self.held_config) >= 16:
                    raise RuntimeError("pending DRB configuration exceeded bounded relay buffer")
                self.held_config.append(packet)
                if "drb-release-config" not in self.changed:
                    self.changed.add("drb-release-config")
                    (self.reference.parent / "rrc-config-pending").touch(exist_ok=False)
                    self.record("drb-release-config", direction, sn)
                return ()
            if sn == 5 and self.held_config:
                self.changed.add("config-forwarded")
                held, self.held_config = self.held_config, []
                return (*held, packet)
        if self.scenario in ("qos-wrong-transaction", "qos-release-pending") and direction == 0 and si == 0:
            armed = self.reference.parent / "qos-transaction.pending"
            if sn == self.qos_changed_sn or (self.qos_changed_sn is None and armed.exists() and len(data) == 8):
                changed = self.reprotect_srb(direction, sn, data, self.change_rrc_transaction)
                if self.qos_changed_sn is None:
                    self.qos_stale_frame = packet
                    self.qos_changed_sn = sn
                    (self.reference.parent / "qos-transaction.observed").touch(exist_ok=False)
                    self.record("qos-wrong-transaction", direction, sn)
                return (packet[:-len(data)] + changed,)
        if self.scenario in ("drb-transaction", "drb-timeout") and direction == 0 and sn == 7:
            self.record(self.scenario, direction, sn)
            if self.scenario == "drb-timeout":
                return ()
            if si != 0:
                raise RuntimeError("DRB configuration completion exceeded the fixture SRB grant")
            changed = self.reprotect_srb(direction, sn, data, self.change_rrc_transaction)
            return (packet[:-len(data)] + changed,)
        if self.scenario == "release-pending" and direction == 1 and sn >= 8:
            self.terminal_downlink = sn
        return (packet,)

    def change_rrc_configuration(self, clear):
        hex_bytes = subprocess.run((self.fixture, "--change-rrc-configuration", self.scenario),
                                   input=clear.hex().encode(), capture_output=True, check=True, timeout=5).stdout
        return bytes.fromhex(hex_bytes.decode())

    @staticmethod
    def change_rrc_transaction(clear):
        if len(clear) != 2 or (clear[0] & 0xf8) != 0x08:
            raise RuntimeError("unexpected RRCReconfigurationComplete UPER shape")
        return bytes((clear[0] ^ 0x04,)) + clear[1:]

    def reprotect_srb(self, direction, sn, data, change):
        header, cipher = data[:2], data[2:]
        if int.from_bytes(header, "big") != sn:
            raise RuntimeError("unexpected SRB COUNT on captured DRB procedure")
        root = self.reference.read_bytes()
        prefix = sn.to_bytes(4, "big") + bytes((direction << 2, 0, 0, 0))
        ctr = ("enc", "-aes-128-ctr", "-K", algorithm_key(root, 3).hex(), "-iv", (prefix + bytes(8)).hex())
        cmac = ("mac", "-cipher", "AES-128-CBC", "-macopt", "hexkey:" + algorithm_key(root, 4).hex(), "CMAC")
        clear = openssl(ctr, cipher)
        expected = bytes.fromhex(openssl(cmac, prefix + header + clear[:-4]).decode())[:4]
        if not hmac.compare_digest(expected, clear[-4:]):
            raise RuntimeError("captured SRB integrity differs from the independent fixture")
        message = change(clear[:-4])
        if len(message) != len(clear) - 4 or message == clear[:-4]:
            raise RuntimeError("fixture must change the message and preserve the protected extent")
        mac = bytes.fromhex(openssl(cmac, prefix + header + message).decode())[:4]
        return header + openssl(ctr, message + mac)

    def store(self, direction, epoch, sn, si, so, data):
        key = direction, epoch, sn
        if key in self.sealed:
            return
        if si == 0:
            self.sealed[key] = data
            return
        parts = self.segments[key]
        parts[so] = data
        if si == 2:
            parts[-1] = so + len(data)
        cursor = 0
        sealed = bytearray()
        while cursor in parts:
            sealed.extend(parts[cursor])
            cursor += len(parts[cursor])
        if cursor == parts.get(-1):
            self.sealed[key] = bytes(sealed)
            del self.segments[key]

    def probe_neighbor(self, epoch=1):
        if not self.neighbor or self.neighbor_setup is None:
            raise RuntimeError("expected a second private radio context")
        wire = bytearray(self.neighbor_setup)
        wire[RLS_BODY + 4:RLS_BODY + 12] = epoch.to_bytes(8, "big")
        self.neighbor.sendto(wire, GNB)

    def inject_stale(self):
        """Replay the captured old-epoch SRB1/DRB frames through the current RLS association envelope."""
        if self.scenario != "radio-link-failure-recovery":
            raise RuntimeError("stale-frame injection is only defined for the radio-link-failure-recovery scenario")
        if not self.captured:
            raise RuntimeError("no genuine old-epoch SRB1/DRB frames were captured before RLF")
        if self.last_ul_sti is None or self.last_dl_sti is None or self.ue is None:
            raise RuntimeError("the current RLS transport association is not yet known")
        sent = []
        for kind, packet in sorted(self.captured.items()):
            inner = packet[RLS_BODY:]
            if kind.endswith("-ul"):
                env = self.last_ul_env if self.last_ul_env is not None else packet[0:4]
                sti = self.last_ul_sti
                target = GNB
            else:
                env = self.last_dl_env if self.last_dl_env is not None else packet[0:4]
                sti = self.last_dl_sti
                target = self.ue
            # Fresh outer RLS PDU_TRANSMISSION/BEARER envelope; the inner BearerFrame (old epoch and protected PDCP
            # bytes) is preserved verbatim, so rejection can only come from the inner radio epoch.
            header = env + bytes((6,)) + sti + bytes((3,)) + bytes(8) + len(inner).to_bytes(4, "big")
            self.socket.sendto(header + inner, target)
            self.stale_injections += 1
            self.stale_keys.append(kind)
            self.record("stale-injected", kind, (header + inner).hex())
            sent.append(kind)
        return sent

    def verify_srb_epoch(self, reference, epoch):
        """Independently verify every captured SRB1 PDU of one radio epoch with OpenSSL and its PDCP COUNT."""
        key = Path(reference).read_bytes()
        if len(key) != 32:
            raise RuntimeError("expected a synthetic 256-bit K_gNB for the restored epoch")
        integrity = algorithm_key(key, 4)
        cipher = algorithm_key(key, 3)
        integrity_msgs = []
        protected_msgs = []
        bootstrap = []
        for (direction, ep, count), wire in sorted(self.sealed.items()):
            if ep != epoch or len(wire) < 2:
                continue
            if int.from_bytes(wire[:2], "big") != count:
                raise RuntimeError("restored SRB1 COUNT continuity was lost")
            header, body = wire[:2], wire[2:]
            prefix = count.to_bytes(4, "big") + bytes([direction << 2]) + bytes(3)
            if len(body) >= 4:
                mac_only = bytes.fromhex(openssl(
                    ("mac", "-cipher", "AES-128-CBC", "-macopt", "hexkey:" + integrity.hex(), "CMAC"),
                    prefix + header + body[:-4]).decode())[:4]
                if hmac.compare_digest(mac_only, body[-4:]):
                    integrity_msgs.append((direction, count))
                    continue
                plain = openssl(("enc", "-aes-128-ctr", "-K", cipher.hex(), "-iv", (prefix + bytes(8)).hex()), body)
                if plain != body:
                    mac_full = bytes.fromhex(openssl(
                        ("mac", "-cipher", "AES-128-CBC", "-macopt", "hexkey:" + integrity.hex(), "CMAC"),
                        prefix + header + plain[:-4]).decode())[:4]
                    if hmac.compare_digest(mac_full, plain[-4:]):
                        protected_msgs.append((direction, count))
                        continue
            bootstrap.append((direction, count))
        # Only the pre-activation RRCSetupComplete (uplink) may be unverifiable; any downlink gap is a real failure.
        if any(direction == 1 for direction, _ in bootstrap):
            raise RuntimeError(f"restored epoch had unverifiable downlink SRB1 PDUs {bootstrap}")
        if not any(d == 1 for d, _ in integrity_msgs) or not any(d == 0 for d, _ in integrity_msgs):
            raise RuntimeError("restored SRB1 lacked both directional integrity-only activation messages")
        if not any(d == 1 for d, _ in protected_msgs) or not any(d == 0 for d, _ in protected_msgs):
            raise RuntimeError("restored SRB1 lacked both directional ciphered integrity-protected messages")
        self.record("verified-srb1-epoch", epoch, sorted(integrity_msgs), sorted(protected_msgs), bootstrap)
        return {"integrity": integrity_msgs, "protected": protected_msgs, "bootstrap": bootstrap}

    def verify_success(self, reference):
        key = Path(reference).read_bytes()
        if len(key) != 32:
            raise RuntimeError("expected a synthetic 256-bit K_gNB")
        for direction, count, ciphered in ((1, 2, False), (0, 3, False), (1, 3, True), (0, 4, True)):
            wire = self.sealed[direction, self.srb_initial_epoch, count]
            header, body = wire[:2], wire[2:]
            if int.from_bytes(header, "big") != count:
                raise RuntimeError("PDCP COUNT continuity was lost at the RRC security boundary")
            prefix = count.to_bytes(4, "big") + bytes([direction << 2]) + bytes(3)
            if ciphered:
                cipher = algorithm_key(key, 3)
                body = openssl(("enc", "-aes-128-ctr", "-K", cipher.hex(), "-iv", (prefix + bytes(8)).hex()), body)
                if body == wire[2:]:
                    raise RuntimeError("active SRB1 body was unchanged by decryption")
            integrity = algorithm_key(key, 4)
            full_mac = openssl(("mac", "-cipher", "AES-128-CBC", "-macopt", "hexkey:" + integrity.hex(), "CMAC"),
                               prefix + header + body[:-4])
            if not hmac.compare_digest(bytes.fromhex(full_mac.decode())[:4], body[-4:]):
                raise RuntimeError(f"independent SRB1 MAC-I failed for direction {direction} COUNT {count}")
            self.record("verified-srb1", direction, count, ciphered, wire.hex())

        if self.scenario == "loss" and "status-retransmitted" not in self.changed:
            raise RuntimeError("fixture did not observe a STATUS NACK followed by production retransmission")
        if self.scenario == "release-pending" and not any(e[0] == "drop-release-STATUS" for e in self.events):
            raise RuntimeError("fixture did not exercise unacknowledged RRCRelease")


def algorithm_key(key, purpose):
    return hmac.digest(key, bytes([0x69, purpose, 0, 1, 2, 0, 1]), hashlib.sha256)[-16:]


def openssl(options, data):
    return subprocess.run(("openssl", *options), input=data, capture_output=True, check=True, timeout=5).stdout


def verify_barred():
    """Send a byte fixture for SRB0 to the real barred gNB in the test namespace."""
    header = bytes.fromhex("03030300")
    sti = (0x4152424152524544).to_bytes(8, "big")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.5", 0))
        probe.settimeout(2)
        probe.sendto(header + b"\x04" + sti + bytes(12) + b"\x01", GNB)
        wire, sender = probe.recvfrom(1024)
        if sender != GNB or wire[4] != 5 or wire[17:] != b"\x01":
            raise RuntimeError("barred fixture failed to associate its RLS profile")

        ccch = bytes.fromhex("1089f784d7c6")
        rlc_tm = bytes.fromhex("01000000") + (1).to_bytes(8, "big") + len(ccch).to_bytes(2, "big") + ccch
        frame = header + b"\x06" + sti + b"\x03" + bytes(8) + len(rlc_tm).to_bytes(4, "big") + rlc_tm
        probe.sendto(frame, GNB)
        while True:
            wire, sender = probe.recvfrom(1024)
            received = srb_frame(wire)
            if received is not None:
                if sender != GNB or received != (1, 0, 1, b"\x00"):
                    raise RuntimeError(f"expected TM delivery of RRCReject, got {received}")
                return {"rrcSetupRequest": ccch.hex(), "rrcReject": received[3].hex(), "bearerEpoch": received[2]}
