"""Independent RLS, RLC AM12, PDCP12 and N3 decoder for the synthetic NR fixture."""

import collections
import hmac

from nr_fixture_bearer import RLS_BODY, algorithm_key, openssl

DATA_BODY = RLS_BODY + 18


class DataOracle:
    def __init__(self, record, scenario, runtime):
        self.record = record
        self.loss = scenario == "drb-loss"
        self.tamper = scenario == "drb-tamper"
        self.pressure = scenario == "drb-pressure"
        self.idle = scenario.startswith("service-request-")
        # Restored-access scenarios (CM-IDLE Service Request and RLF recovery) restart PDCP COUNT under a fresh key.
        self.restored = self.idle or scenario == "radio-link-failure-recovery"
        self.runtime = runtime
        self.initial_epoch = None
        self.epoch_keys = {}
        self.next_key = 0
        self.pressure_started = False
        self.pressure_acked = False
        self.pressure_status_dropped = False
        self.pressure_sibling = False
        self.drop_release_status = False
        self.release_status_dropped = False
        self.parts = collections.defaultdict(dict)
        self.sealed = {}
        # Additive per-connection (RLS STI) seal so two lifecycles of the same UE (which reset radio epoch/generation on
        # re-access) can be decoded independently. Unused by existing scenarios; only populated for complete (si==0) SDUs.
        self.sealed_gen = {}
        self.parts_gen = collections.defaultdict(dict)
        self.end_markers = []
        self.bindings = {}
        self.old = None
        self.lost = None
        self.saw_nack = False
        self.retransmitted = False
        self.probes_sent = False
        self.replayed = False

    def inspect(self, packet, capture_generation=0):
        if len(packet) <= DATA_BODY or packet[4] != 6 or packet[13] != 3 or packet[RLS_BODY] != 2:
            return None
        header = packet[RLS_BODY:DATA_BODY]
        direction, drb, lcid = header[1:4]
        epoch = int.from_bytes(header[4:12], "big")
        generation = int.from_bytes(header[12:16], "big")
        if (direction not in (0, 1) or not 1 <= drb <= 32 or not 4 <= lcid <= 32 or
                not epoch or not generation or int.from_bytes(header[16:18], "big") != len(packet) - DATA_BODY):
            raise RuntimeError("invalid production DRB RLS envelope")
        if self.initial_epoch is None:
            self.initial_epoch = epoch
        if self.restored and epoch != self.initial_epoch and epoch not in self.epoch_keys:
            files = sorted(self.runtime.glob("as-reference-restored-*.key"))
            if self.next_key < len(files):
                self.epoch_keys[epoch] = files[self.next_key].read_bytes()
                self.next_key += 1
            else:
                self.epoch_keys[epoch] = None
        binding = epoch, generation, lcid
        previous = self.bindings.get(drb)
        if previous is not None and previous != binding and previous[0] == epoch:
            raise RuntimeError("DRB binding changed in one epoch")
        self.bindings[drb] = binding
        rlc = packet[DATA_BODY:]
        if not rlc[0] & 0x80:
            self.record("drb-status", direction, drb, rlc.hex())
            if self.lost and direction == 1 and drb == self.lost[0]:
                # AM12 ACK_SN=1, NACK_SN=0, SOstart=0, SOend=29 (32-byte first grant).
                if rlc == bytes.fromhex("00018000040000001d"):
                    self.saw_nack = True
            if self.pressure_started and direction == 1 and drb == 1:
                if not (self.runtime / "drb-sibling-delivered").exists():
                    if not self.pressure_status_dropped:
                        self.pressure_status_dropped = True
                        (self.runtime / "drb-admission-blocked").touch(exist_ok=False)
                    self.record("drb-pressure-status-dropped", direction, drb, rlc.hex())
                    return ()
                ack = ((rlc[0] & 0x0f) << 8) | rlc[1]
                if len(rlc) == 3 and ack >= 19 and not self.pressure_acked:
                    self.pressure_acked = True
                    (self.runtime / "drb-admission-drained").touch(exist_ok=False)
                    self.record("drb-pressure-status-released", direction, drb, rlc.hex())
            if self.drop_release_status and direction == 0 and drb == 1:
                self.release_status_dropped = True
                self.record("drb-release-status-dropped", direction, drb, rlc.hex())
                return ()
            return (packet,)

        sn = (rlc[0] & 15) << 8 | rlc[1]
        si = (rlc[0] >> 4) & 3
        offset = int.from_bytes(rlc[2:4], "big") if si in (2, 3) else 0
        segment = rlc[4 if si in (2, 3) else 2:]
        self.record("drb-amd", direction, drb, lcid, epoch, generation, sn, si, offset, segment.hex())
        self._store_into(self.sealed_gen, self.parts_gen,
                         (capture_generation, direction, drb, epoch, sn), si, offset, segment)
        if self.restored:
            key = direction, drb, epoch, sn
            if key not in self.sealed:
                self.store(key, si, offset, segment)
            return (packet,)
        if self.pressure and (direction, drb, sn) == (0, 1, 1):
            self.pressure_started = True
        if self.pressure_status_dropped and not self.pressure_acked and (direction, drb, sn) == (0, 2, 0):
            self.pressure_sibling = True
        key = direction, drb, epoch, sn
        if key not in self.sealed:
            self.store(key, si, offset, segment)
        if (direction, drb, sn, offset) == (0, 1, 0, 0):
            if self.old is None:
                self.old = packet
                if self.loss:
                    if si != 1:
                        raise RuntimeError("fixture must lose the first segment of a segmented DRB PDU")
                    self.lost = drb, segment
                    self.record("drb-drop-first-amd", drb, segment.hex())
                    return ()
            elif self.lost:
                if not self.saw_nack or segment != self.lost[1]:
                    raise RuntimeError("DRB retry did not follow the observed NACK or changed protected bytes")
                self.retransmitted = True
                self.record("drb-retransmit-identical", drb, segment.hex())

        if self.loss and direction == 1 and drb == 1 and sn == 1:
            self.drop_release_status = True
        if self.tamper and direction == 0 and drb == 1 and sn in (1, 2):
            if (sn == 1 and si == 1) or (sn == 2 and si == 2):
                corrupt = bytearray(packet)
                corrupt[DATA_BODY + 5 if sn == 1 else -1] ^= 1
                self.record("drb-corrupt-payload" if sn == 1 else "drb-corrupt-mac-i", drb, sn)
                return (bytes(corrupt),)

        if direction == 0 and drb == 1 and not self.probes_sent:
            self.probes_sent = True
            stale = bytearray(packet)
            stale[RLS_BODY + 12:RLS_BODY + 16] = (generation + 1).to_bytes(4, "big")
            wrong_channel = bytearray(packet)
            wrong_channel[RLS_BODY + 3] = lcid - 1
            # Independently construct raw RLS DATA with an IPv4/UDP packet.
            raw_ip = bytes.fromhex("4500001c000000004011642d0a4601020a460109a029a41100080000")
            raw = bytearray(packet[:RLS_BODY])
            raw[13] = 2
            raw[18:22] = (1).to_bytes(4, "big")
            raw[22:26] = len(raw_ip).to_bytes(4, "big")
            self.record("drb-probe-generation-channel-raw-duplicate", drb, sn)
            return bytes(stale), bytes(wrong_channel), bytes(raw) + raw_ip, packet, packet
        if direction == 0 and drb == 2 and sn == 1 and self.old and not self.replayed:
            self.replayed = True
            self.record("drb-replay-released-generation", drb, sn)
            return self.old, packet
        return (packet,)

    def store(self, key, si, offset, segment):
        self._store_into(self.sealed, self.parts, key, si, offset, segment)

    @staticmethod
    def _store_into(sealed_map, parts_map, key, si, offset, segment):
        if si == 0:
            sealed_map[key] = segment
            return
        parts = parts_map[key]
        parts[offset] = segment
        if si == 2:
            parts[-1] = offset + len(segment)
        cursor = 0
        sealed = bytearray()
        while cursor in parts:
            sealed.extend(parts[cursor])
            cursor += len(parts[cursor])
        if cursor == parts.get(-1):
            sealed_map[key] = bytes(sealed)
            del parts_map[key]

    def verify_idle(self, reference, peer_log):
        packets = self.decode_packets_idle(reference)
        self.verify_idle_traffic(peer_log, packets)

    def decode_packets_idle(self, reference):
        initial = reference.read_bytes()
        packets = {}
        for (direction, drb, epoch, sn), wire in sorted(self.sealed.items()):
            root = initial if epoch == self.initial_epoch else self.epoch_keys.get(epoch)
            if root is None:
                raise RuntimeError(f"no independent key for restored DRB epoch {epoch}")
            cipher = algorithm_key(root, 5)
            integrity = algorithm_key(root, 6)
            header, encrypted = wire[:3], wire[3:]
            if len(encrypted) < 24 or int.from_bytes(header[:2], "big") != (0x8000 | sn):
                raise RuntimeError("unexpected restored DRB12 header or COUNT")
            prefix = sn.to_bytes(4, "big") + bytes([((drb - 1) << 3) | (direction << 2)]) + bytes(3)
            plain = openssl(("enc", "-aes-128-ctr", "-K", cipher.hex(), "-iv", (prefix + bytes(8)).hex()), encrypted)
            mac = openssl(("mac", "-cipher", "AES-128-CBC", "-macopt", "hexkey:" + integrity.hex(), "CMAC"),
                          prefix + header + plain[:-4])
            if plain == encrypted or not hmac.compare_digest(bytes.fromhex(mac.decode())[:4], plain[-4:]):
                raise RuntimeError(
                    f"independent restored DRB protection failed for epoch={epoch} direction={direction} "
                    f"DRB={drb} COUNT={sn}")
            qfi = header[2] & 63
            if header[2] != qfi | (0x80 if direction == 0 else 0):
                raise RuntimeError("restored SDAP data header used unsupported markings")
            packets[direction, drb, epoch, sn] = qfi, plain[:-4]
        return packets

    def verify_idle_traffic(self, peer_log, packets):
        sessions = {}
        expected = {}
        for line in peer_log.splitlines():
            marker, _, tail = line.partition(" ")
            if marker not in ("NR-PDU-SESSION", "NR-PDU-SESSION-RESTORED", "NR-N3-UPLINK", "NR-N3-DOWNLINK"):
                continue
            values = dict(field.split("=", 1) for field in tail.split() if "=" in field)
            if marker in ("NR-PDU-SESSION", "NR-PDU-SESSION-RESTORED"):
                sessions[int(values["psi"])] = values
                continue
            session = sessions[int(values["psi"])]
            direction = int(marker == "NR-N3-DOWNLINK")
            wire = bytes.fromhex(values["wire"])
            qfi = int(session["qfi"])
            teid = int(session["dl-teid" if direction else "ul-teid"])
            header = (b"\x34\xff" + (len(wire) - 8).to_bytes(2, "big")
                      + teid.to_bytes(4, "big") + bytes((0, 0, 0, 0x85, 1, (1 - direction) << 4, qfi, 0)))
            if wire[:16] != header:
                raise RuntimeError("independent restored N3 direction, TEID or QFI mismatch")
            expected[direction, qfi, wire[16:]] = values["payload"]
        for (direction, drb, epoch, sn), (qfi, ip) in packets.items():
            payload = expected.pop((direction, qfi, ip), None)
            if payload is None:
                raise RuntimeError("protected restored packet has no exact TUN/N3 counterpart")
            self.record("verified-idle-drb-tun-n3", direction, drb, epoch, sn, qfi, payload)
        if expected:
            raise RuntimeError("restored N3 delivery had no protected air-interface counterpart")
        if not any(key[0] == 0 for key in packets) or not any(key[0] == 1 for key in packets):
            raise RuntimeError("idle restoration lacked bidirectional protected traffic")
        if self.initial_epoch is None or not self.epoch_keys:
            raise RuntimeError("restored AS epoch was not independently key-verified")

    def verify(self, reference, peer_log):
        if (not self.probes_sent or not self.replayed or
                (self.loss and (not self.retransmitted or not self.release_status_dropped)) or
                (self.pressure and
                 (not self.pressure_status_dropped or not self.pressure_acked or not self.pressure_sibling))):
            raise RuntimeError("mandatory DRB relay probe or loss/retransmission was not exercised")
        packets = self.decode_packets(reference)
        self.verify_traffic(peer_log, packets)

    def decode_packets(self, reference, epoch=None):
        root = reference.read_bytes()
        cipher = algorithm_key(root, 5)
        integrity = algorithm_key(root, 6)
        packets = {}
        if epoch is None:
            self.end_markers.clear()
        for (direction, drb, frame_epoch, sn), wire in sorted(self.sealed.items()):
            if epoch is not None and frame_epoch != epoch:
                continue
            header, encrypted = wire[:3], wire[3:]
            end_marker = direction == 0 and len(encrypted) == 4 and 0 < header[2] < 64
            if (len(encrypted) < 24 and not end_marker) or int.from_bytes(header[:2], "big") != (0x8000 | sn):
                raise RuntimeError("unexpected DRB12 header or COUNT")
            prefix = sn.to_bytes(4, "big") + bytes([((drb - 1) << 3) | (direction << 2)]) + bytes(3)
            plain = openssl(("enc", "-aes-128-ctr", "-K", cipher.hex(), "-iv", (prefix + bytes(8)).hex()), encrypted)
            mac = openssl(("mac", "-cipher", "AES-128-CBC", "-macopt", "hexkey:" + integrity.hex(), "CMAC"),
                          prefix + header + plain[:-4])
            if plain == encrypted or not hmac.compare_digest(bytes.fromhex(mac.decode())[:4], plain[-4:]):
                raise RuntimeError(f"independent DRB protection failed for direction={direction} DRB={drb} COUNT={sn}")
            qfi = header[2] & 63
            if end_marker:
                self.end_markers.append((drb, sn, qfi))
                self.record("verified-sdap-end-marker", direction, drb, sn, qfi, wire.hex())
                continue
            if header[2] != qfi | (0x80 if direction == 0 else 0):
                raise RuntimeError("SDAP data header used unsupported markings")
            packets[direction, drb, sn] = qfi, plain[:-4]
            self.record("verified-drb-pdcp", direction, drb, sn, qfi, wire.hex(), plain[:-4].hex())

        return packets

    def decode_packets_gen(self, reference, capture_generation):
        """Decode the DRB SDUs sealed under one per-UE capture generation (one UE lifecycle) only, with the supplied key."""
        root = reference.read_bytes()
        cipher = algorithm_key(root, 5)
        integrity = algorithm_key(root, 6)
        packets = {}
        for (frame_gen, direction, drb, _epoch, sn), wire in sorted(self.sealed_gen.items()):
            if frame_gen != capture_generation:
                continue
            header, encrypted = wire[:3], wire[3:]
            if len(encrypted) < 24 or int.from_bytes(header[:2], "big") != (0x8000 | sn):
                continue
            prefix = sn.to_bytes(4, "big") + bytes([((drb - 1) << 3) | (direction << 2)]) + bytes(3)
            plain = openssl(("enc", "-aes-128-ctr", "-K", cipher.hex(), "-iv", (prefix + bytes(8)).hex()), encrypted)
            mac = openssl(("mac", "-cipher", "AES-128-CBC", "-macopt", "hexkey:" + integrity.hex(), "CMAC"),
                          prefix + header + plain[:-4])
            if plain == encrypted or not hmac.compare_digest(bytes.fromhex(mac.decode())[:4], plain[-4:]):
                raise RuntimeError(f"independent DRB protection failed for direction={direction} DRB={drb} COUNT={sn}")
            qfi = header[2] & 63
            if header[2] != qfi | (0x80 if direction == 0 else 0):
                raise RuntimeError("SDAP data header used unsupported markings")
            packets[direction, drb, sn] = qfi, plain[:-4]
        return packets

    def verify_traffic(self, peer_log, packets):
        # The UPF fixture independently verifies the exact application/TUN deliveries and N3 headers.
        sessions = {}
        expected = {}
        for line in peer_log.splitlines():
            marker, _, tail = line.partition(" ")
            if marker not in ("NR-PDU-SESSION", "NR-N3-UPLINK", "NR-N3-DOWNLINK"):
                continue
            values = dict(field.split("=", 1) for field in tail.split() if "=" in field)
            if marker == "NR-PDU-SESSION":
                sessions[int(values["psi"])] = values
                continue
            session = sessions[int(values["psi"])]
            direction = int(marker == "NR-N3-DOWNLINK")
            wire = bytes.fromhex(values["wire"])
            qfi = int(session["qfi"])
            teid = int(session["dl-teid" if direction else "ul-teid"])
            header = (b"\x34\xff" + (len(wire) - 8).to_bytes(2, "big")
                      + teid.to_bytes(4, "big") + bytes((0, 0, 0, 0x85, 1, (1 - direction) << 4, qfi, 0)))
            if wire[:16] != header:
                raise RuntimeError("independent N3 direction, TEID or QFI mismatch")
            expected[direction, qfi, wire[16:]] = values["payload"]
        if len(expected) != (9 if self.loss or self.pressure else 8) or len(sessions) != 2:
            raise RuntimeError("incomplete application delivery evidence")
        used = collections.defaultdict(set)
        rejected = set()
        over_limit = 0
        pressured = []
        for (direction, drb, sn), (qfi, ip) in packets.items():
            payload = expected.pop((direction, qfi, ip), None)
            if payload is None:
                # The UE uplink includes the deliberately over-limit UDP probe.
                if direction == 0 and drb == 1 and len(ip) == 512 and ip[28:] == b"u" * 484:
                    over_limit += 1
                    continue
                if self.pressure and direction == 0 and drb == 1 and ip[28:] == b"p" * 1372:
                    pressured.append(sn)
                    continue
                if self.tamper and direction == 0 and drb == 1 and ip[28:] in (
                        b"alpha-tamper-payload", b"alpha-tamper-mac"):
                    rejected.add(ip[28:])
                    continue
                raise RuntimeError("protected air-interface packet has no exact TUN/N3 counterpart")
            used[qfi].add(drb)
            self.record("verified-drb-tun-n3", direction, drb, sn, qfi, payload)
        if (expected or over_limit != 1 or len(used) != 2 or sorted(map(len, used.values())) != [1, 2] or
                len(set().union(*used.values())) != 3 or len({v[2] for v in self.bindings.values()}) != 3 or
                any((direction, drb, 0) not in packets for direction in (0, 1) for drb in self.bindings) or
                (self.tamper and len(rejected) != 2) or
                (self.pressure and (not 18 <= len(pressured) < 32 or pressured != list(range(1, len(pressured) + 1))))):
            raise RuntimeError("the two independent DRB/LCID paths did not deliver the exact expected packets")
