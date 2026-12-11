"""Independent IP, RLS and GTP-U evidence for IPv6 production fixtures."""

from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import time


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return ~total & 65535


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def addresses():
    return json.loads(subprocess.check_output(["ip", "-j", "addr", "show"], timeout=4))


def tun_for(address, present=True):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        matches = [item["ifname"] for item in addresses() for addr in item["addr_info"]
                   if ipaddress.ip_address(addr["local"]) == ipaddress.ip_address(address)
                   and "tentative" not in addr.get("flags", [])]
        if bool(matches) == present:
            require(len(matches) <= 1, f"{address} appeared on multiple devices")
            return matches[0] if matches else None
        time.sleep(.05)
    raise RuntimeError(f"unexpected TUN address readiness for {address}: {matches}")


def v6_packet(source, destination, kind, message, hop_limit):
    sa, da = map(lambda addr: socket.inet_pton(socket.AF_INET6, addr), (source, destination))
    coverage = sa + da + struct.pack("!I3xB", len(message), kind) + message
    offset = 2 if kind == 58 else 6
    integrity = struct.pack("!H", checksum(coverage) or (0xffff if kind == 17 else 0))
    signed = message[:offset] + integrity + message[offset + 2:]
    return struct.pack("!IHBB", 6 << 28, len(message), kind, hop_limit) + sa + da + signed


def advertisement(destination, network, hop_limit=255):
    prefix = ipaddress.IPv6Network(network).network_address.packed
    message = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 120, 0, 0)
    options = struct.pack("!BBBBIII16s", 3, 4, 64, 0xc0, 3600, 1800, 0, prefix)
    return v6_packet("fe80::1", destination, 58, message + options, hop_limit)


def udp_packet(source, destination, source_port, destination_port, payload):
    udp = struct.pack("!HHHH", source_port, destination_port, len(payload) + 8, 0) + payload
    if ":" in source:
        return v6_packet(source, destination, 17, udp, 64)
    sa, da = map(socket.inet_aton, (source, destination))
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, sa, da)
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + udp


class Tunnel:
    def __init__(self, sock, peer, ul, dl, qfi=None):
        self.sock = sock
        self.peer = peer
        self.ul = ul
        self.dl = dl
        self.qfi = qfi
        self.wire = []

    def header(self, ip, teid, uplink):
        extension = b"" if self.qfi is None else bytes((0, 0, 0, 0x85, 1, 16 if uplink else 0, self.qfi, 0))
        return struct.pack("!BBHI", 0x30 if self.qfi is None else 0x34, 255, len(ip) + len(extension), teid) + extension

    def receive(self, predicate, seconds=6):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.sock.settimeout(max(.01, deadline - time.monotonic()))
            try:
                wire, origin = self.sock.recvfrom(4096)
            except TimeoutError:
                break
            extent = 8 if self.qfi is None else 16
            ip = wire[extent:]
            if origin != self.peer or wire[:extent] != self.header(ip, self.ul, True):
                continue
            if predicate(ip):
                self.wire.append((0, self.qfi, ip, wire))
                return ip
        raise TimeoutError("expected exact GTP-U uplink was absent")

    def send(self, ip, teid=None, evidence=True):
        wire = self.header(ip, self.dl if teid is None else teid, False) + ip
        self.sock.sendto(wire, self.peer)
        if evidence:
            self.wire.append((1, self.qfi, ip, wire))

    def discover(self, local, global_address, network, output, negative=False, *, before_advertisement=None, packet=None):
        tun = tun_for(local)
        solicitation = self.receive(lambda ip: len(ip) >= 48 and
                                    ip[6:8] == bytes((58, 255)) and ip[40:42] == b"\x85\x00")
        require(solicitation[8:24] == socket.inet_pton(socket.AF_INET6, local),
                "Router Solicitation did not use the assigned NAS IID")
        if negative:
            self.send(advertisement(local, network, hop_limit=64), evidence=False)
            time.sleep(.15)
            tun_for(global_address, present=False)
        if before_advertisement:
            before_advertisement()
        self.send(advertisement(local, network) if packet is None else packet)
        require(tun_for(global_address) == tun, "RA did not configure the owning TUN")
        routing = subprocess.check_output(["ip", "-j", "-6", "route", "show", "dev", tun], timeout=4)
        output.write_text(json.dumps({"device": tun, "addresses": addresses(),
                                      "routes": json.loads(routing)}, indent=2) + "\n")
        return tun

    def probe(self, tun, ue, remote, tag, old_teid=None, wrong_tunnel=None):
        self.probe_flows(tun, [(ue, remote, tag)], old_teid, wrong_tunnel)

    def probe_flows(self, tun, flows, old_teid=None, wrong_tunnel=None):
        def matches(ip, case):
            _, ue, remote, af, port, uplink, _ = case
            offset = 40 if af == socket.AF_INET6 else 20
            a, b = (8, 24) if af == socket.AF_INET6 else (12, 16)
            length = 16 if af == socket.AF_INET6 else 4
            return (len(ip) == offset + len(uplink) + 8 and ip[0] >> 4 == (6 if length == 16 else 4)
                    and ip[6 if length == 16 else 9] == 17
                    and ip[a:a+length] == socket.inet_pton(af, ue)
                    and ip[b:b+length] == socket.inet_pton(af, remote)
                    and struct.unpack("!HHH", ip[offset:offset+6]) == (port, 42009, len(uplink)+8)
                    and ip[offset+8:] == uplink)

        with ExitStack() as owned:
            cases = []
            for ue, remote, tag in flows:
                af = socket.AF_INET6 if ":" in ue else socket.AF_INET
                app = owned.enter_context(socket.socket(af, socket.SOCK_DGRAM))
                app.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, tun.encode() + b"\x00")
                app.bind((ue, 0))
                port = app.getsockname()[1]
                uplink, downlink = (name.encode() + bytes(range(80)) for name in (tag + "-UL", tag + "-DL"))
                cases.append((app, ue, remote, af, port, uplink, downlink))
                app.sendto(uplink, (remote, 42009))
            outstanding = cases.copy()
            while outstanding:
                received = self.receive(lambda ip: any(matches(ip, case) for case in outstanding))
                outstanding = [case for case in outstanding if not matches(received, case)]

            for app, ue, remote, _, port, _, downlink in cases:
                ip = udp_packet(remote, ue, 42009, port, downlink)
                if old_teid is not None:
                    self.send(ip, old_teid, evidence=False)
                if wrong_tunnel is not None:
                    wrong_tunnel.send(ip, evidence=False)
                if old_teid is not None or wrong_tunnel is not None:
                    app.settimeout(.2)
                    try:
                        app.recvfrom(512)
                    except TimeoutError:
                        pass
                    else:
                        raise RuntimeError("an unowned tunnel delivered to this TUN")
                self.send(ip)
            for app, _, remote, _, _, _, downlink in cases:
                app.settimeout(4)
                actual, origin = app.recvfrom(512)
                require(actual == downlink and origin[:2] == (remote, 42009), "unexpected TUN application delivery")


def record_wire(output, *tunnels):
    evidence = [{"direction": direction, "qfi": qfi, "ip": ip.hex(), "gtpu": wire.hex()}
                for tunnel in tunnels for direction, qfi, ip, wire in tunnel.wire]
    (output / "ip-tunnel-wire.json").write_text(json.dumps(evidence, indent=2) + "\n")
    return evidence


def rate_window(name, flows, *, rounds, interval, peer_dl=None, mid_window=None):
    """Exercise exact UDP deliveries at a bounded pace through TUN and GTP-U."""
    import select

    with ExitStack() as owned:
        endpoints = []
        for index, (tunnel, device, ue, remote) in enumerate(flows):
            family = socket.AF_INET6 if ":" in ue else socket.AF_INET
            app = owned.enter_context(socket.socket(family, socket.SOCK_DGRAM))
            app.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b"\0")
            app.bind((ue, 0))
            stats = {"flow": index, "teid": tunnel.dl, "qfi": tunnel.qfi, "ue": ue, "remote": remote,
                     "offered_ul": 0, "offered_dl": 0, "delivered_ul": 0, "delivered_dl": 0}
            endpoints.append((tunnel, app, family, ue, remote, stats))
        expected = {}
        sockets = {tunnel.sock for tunnel, *_ in endpoints} | {app for _, app, *_ in endpoints}
        started = time.monotonic_ns()
        peer_credit = peer_dl[1] * 1_000_000_000 if peer_dl else 0
        peer_last = started

        def drain(deadline):
            while (remaining := deadline - time.monotonic()) > 0:
                readable, _, _ = select.select(sockets, [], [], remaining)
                for sock in readable:
                    packet, peer = sock.recvfrom(4096)
                    for tunnel, app, family, ue, remote, stats in endpoints:
                        header = 8 if tunnel.qfi is None else 16
                        ipv6 = family == socket.AF_INET6
                        ip_header = 40 if ipv6 else 20
                        ul = sock is tunnel.sock and peer == tunnel.peer
                        if ul:
                            ip = packet[header:]
                            if len(ip) < ip_header + 8 or packet[:header] != tunnel.header(ip, tunnel.ul, True):
                                continue
                            src, dst, width = (8, 24, 16) if ipv6 else (12, 16, 4)
                            if (ip[src:src + width] != socket.inet_pton(family, ue) or
                                    ip[dst:dst + width] != socket.inet_pton(family, remote) or
                                    struct.unpack("!HH", ip[ip_header:ip_header + 4]) != (app.getsockname()[1], 42009)):
                                continue
                            payload = ip[ip_header + 8:]
                        elif sock is app and peer[:2] == (remote, 42009):
                            payload = packet
                        else:
                            continue
                        key = stats["flow"], ul, payload
                        if key in expected:
                            require(not expected[key], f"{name}: repeated application delivery")
                            expected[key] = True
                            stats["delivered_ul" if ul else "delivered_dl"] += ip_header + 8 + len(payload)
                            if ul:
                                stats.setdefault("sample_gtpu_ul", packet.hex())
                            else:
                                stats.setdefault("sample_application_dl", payload.hex())
                            break

        next_send = time.monotonic()
        update = None
        for seq in range(rounds):
            if mid_window and seq == rounds // 2:
                before = time.monotonic_ns()
                mid_window()
                update = [before, time.monotonic_ns()]
            for tunnel, app, family, ue, remote, stats in endpoints:
                ip_header = 40 if family == socket.AF_INET6 else 20
                for ul in (True, False):
                    stamp = f"rate/{name}/{stats['flow']}/{seq}/{int(ul)}/".encode()
                    payload = stamp + bytes(400 - len(stamp))
                    expected[stats["flow"], ul, payload] = False
                    stats["offered_ul" if ul else "offered_dl"] += ip_header + 8 + len(payload)
                    if ul:
                        app.sendto(payload, (remote, 42009))
                    else:
                        ip = udp_packet(remote, ue, 42009, app.getsockname()[1], payload)
                        if peer_dl and stats["flow"] in peer_dl[0]:
                            # Independent PGW-style meter, with integer bit-nanoseconds.
                            now = time.monotonic_ns()
                            rate = peer_dl[1]
                            peer_credit = min(rate * 1_000_000_000, peer_credit + (now - peer_last) * rate)
                            peer_last = now
                            need = len(ip) * 8_000_000_000
                            if peer_credit < need:
                                stats["peer_rejected_dl"] = stats.get("peer_rejected_dl", 0) + len(ip)
                                continue
                            peer_credit -= need
                        stats["sent_gtpu_dl"] = stats.get("sent_gtpu_dl", 0) + len(ip)
                        stats.setdefault("sample_gtpu_dl", (tunnel.header(ip, tunnel.dl, False) + ip).hex())
                        tunnel.send(ip, evidence=False)
            next_send += interval
            drain(next_send)
        end_offer = time.monotonic_ns()
        drain(time.monotonic() + .25)
        return {"window": name, "start_ns": started, "last_offer_ns": end_offer,
                "finish_ns": time.monotonic_ns(), "policy_update_bracket_ns": update,
                "flows": [entry[-1] for entry in endpoints]}


def verify_rate_window(window, indices, bps, *, initial_bytes=None, limited):
    # The 250 ms drain is included in the upper envelope because local queues
    # can deliver paced offers to the limiter shortly after the last send.
    initial = bps // 8 if initial_bytes is None else initial_bytes
    flows = [window["flows"][i] for i in indices]
    envelope = initial + (window["finish_ns"] - window["start_ns"]) * bps // 8_000_000_000
    for direction in ("ul", "dl"):
        offered = sum(flow[f"offered_{direction}"] for flow in flows)
        delivered = sum(flow[f"delivered_{direction}"] for flow in flows)
        if limited:
            require(offered > envelope and all(flow[f"delivered_{direction}"] for flow in flows) and delivered <= envelope,
                    f"{window['window']} {direction}: offered={offered} delivered={delivered} envelope={envelope}")
        else:
            require(0 < offered == delivered,
                    f"{window['window']} {direction}: control lost packets ({delivered}/{offered})")
    window.setdefault("envelopes", []).append({"flows": indices, "bps": bps, "initial_credit_upper_bytes": initial,
                                               "delivery_envelope_bytes": envelope, "limited": limited})


def process_sample(pid):
    """Bounded resource sample for a long-running production process."""
    status = Path(f"/proc/{pid}/status").read_text()
    values = {}
    for line in status.splitlines():
        if line.startswith(("VmRSS:", "VmHWM:", "Threads:")):
            key, value = line.split(":", 1)
            values[key] = int(value.strip().split()[0])
    fd_dir = Path(f"/proc/{pid}/fd")
    fds = list(fd_dir.iterdir())
    sockets = 0
    for fd in fds:
        try:
            if "socket:" in os.readlink(fd):
                sockets += 1
        except OSError:
            pass
    values["fds"] = len(fds)
    values["sockets"] = sockets
    return values


def soak_windows(seconds, interval):
    start = time.monotonic()
    end = start + seconds
    while time.monotonic() < end:
        yield time.monotonic()
        delay = min(interval, end - time.monotonic())
        if delay > 0:
            time.sleep(delay)
