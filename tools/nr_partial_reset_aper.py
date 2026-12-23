#!/usr/bin/env python3
"""Independent APER codec for the NGAP Part-of-NG-Interface NG Reset subset.

This is a from-scratch implementation (pure Python, no dependency on the repository's C asn1c runtime) used as the
independent reference for the Partial NG Reset interoperability gate:

  * encode partOfNG-Interface NG RESET  -> bytes the real gNB must decode (APER-1)
  * decode the candidate's NG RESET ACKNOWLEDGE bytes -> the ordered item list (APER-2)

Wire rules implemented (APER / X.691):
  * NGAP-PDU choice octet (initiatingMessage 0x00 / successfulOutcome 0x20), procedureCode 0x14 (NGReset),
    criticality 0x00, then an aligned open-type length determinant + content.
  * NGReset / NGResetAcknowledge SEQUENCE (extensible, no message-level optionals): 1 preamble octet 0x00.
  * ProtocolIE-Container: SEQUENCE OF, non-negative (0..65535) count as a normally-small non-negative whole number
    (nsnnwn) with range 65536 -> aligned 2-octet count.
  * ProtocolIE-Field: id INTEGER(0..65535) 16-bit, criticality ENUMERATED 2-bit (value<<6), open-type value.
  * ResetType CHOICE (extensible, root {nG-Interface, partOfNG-Interface}): 1 extension bit + 1 index bit.
  * UE-associatedLogicalNG-connectionList SIZE(1..65536): count is nsnnwn(range=65536) -> aligned 2-octet (count-lb).
  * Item SEQUENCE (extensible, optionals amf,ran,ieExt): 4-bit preamble [ext][amf][ran][ieExt] then each present
    INTEGER; range_bits>16 -> aligned with a small bit-length prefix then big-endian minimal octets.

Protocol constants: TS 38.413 V18.4.0, NGReset procedure 20, maxUEassociatedLogicalNGconnections = 65536.
"""

import argparse
import sys

AMF = "amf"  # AMF-UE-NGAP-ID, INTEGER (0..2^40-1), range_bits 40
RAN = "ran"  # RAN-UE-NGAP-ID, INTEGER (0..2^32-1), range_bits 32


class BitWriter:
    def __init__(self):
        self.bits = []

    def put(self, value, nbits):
        for i in range(nbits - 1, -1, -1):
            self.bits.append((value >> i) & 1)

    def align(self):
        while len(self.bits) % 8:
            self.bits.append(0)

    def octets(self, data):
        for b in data:
            self.put(b, 8)

    def length_det(self, n):
        # aligned short/general length determinant for open types (range -1); < 128 -> one octet
        self.align()
        if n < 128:
            self.put(n, 8)
        elif n < 16384:
            self.put(0x8000 | n, 16)
        else:
            raise ValueError("open type too long")

    def nsnnwn(self, whole, rng):
        # normally small non-negative whole number for a size range
        if rng <= 255:
            i = 1
            while (1 << i) < rng:
                i += 1
            self.put(whole, i)
        else:
            self.align()
            assert rng <= 65536
            self.put(whole, 16)

    def tobytes(self):
        self.align()
        out = bytearray()
        for i in range(0, len(self.bits), 8):
            v = 0
            for b in self.bits[i:i + 8]:
                v = (v << 1) | b
            out.append(v)
        return bytes(out)


class BitReader:
    def __init__(self, data):
        self.data = data
        self.pos = 0  # bit position

    def get(self, nbits):
        v = 0
        for _ in range(nbits):
            byte = self.data[self.pos >> 3]
            bit = (byte >> (7 - (self.pos & 7))) & 1
            v = (v << 1) | bit
            self.pos += 1
        return v

    def align(self):
        while self.pos % 8:
            self.pos += 1

    def length_det(self):
        self.align()
        first = self.get(8)
        if first < 128:
            return first
        if first & 0x80 and not (first & 0x40):
            return ((first & 0x3F) << 8) | self.get(8)
        raise ValueError("unsupported open type length")

    def nsnnwn(self, rng):
        if rng <= 255:
            i = 1
            while (1 << i) < rng:
                i += 1
            return self.get(i)
        self.align()
        return self.get(16)


def _enc_integer(w, value, range_bits):
    v = value
    if range_bits < 8:
        w.put(v, range_bits)
    elif range_bits == 8:
        w.align()
        w.put(v, 8)
    elif range_bits <= 16:
        w.align()
        w.put(v, 16)
    else:
        max_range_bytes = (range_bits >> 3) + (1 if (range_bits % 8) else 0)
        i = 1
        while (1 << i) < max_range_bytes:
            i += 1
        j = 0 if v == 0 else ((v.bit_length() - 1) // 8)
        w.put(j, i)
        w.align()
        for k in range(j, -1, -1):
            w.put((v >> (8 * k)) & 0xFF, 8)
    return


def _dec_integer(r, range_bits):
    if range_bits < 8:
        return r.get(range_bits)
    if range_bits <= 16:
        r.align()
        return r.get(16)
    max_range_bytes = (range_bits >> 3) + (1 if (range_bits % 8) else 0)
    i = 1
    while (1 << i) < max_range_bytes:
        i += 1
    j = r.get(i)
    r.align()
    v = 0
    for _ in range(j + 1):
        v = (v << 8) | r.get(8)
    return v


def _enc_item(w, item):
    amf = item.get("amf")
    ran = item.get("ran")
    w.put(0, 1)                 # extension bit
    w.put(1 if amf is not None else 0, 1)
    w.put(1 if ran is not None else 0, 1)
    w.put(0, 1)                 # iE-Extensions absent
    if amf is not None:
        _enc_integer(w, amf, 40)
    if ran is not None:
        _enc_integer(w, ran, 32)


def _dec_item(r):
    ext = r.get(1)
    has_amf = r.get(1)
    has_ran = r.get(1)
    has_iex = r.get(1)
    item = {}
    if has_amf:
        item["amf"] = _dec_integer(r, 40)
    if has_ran:
        item["ran"] = _dec_integer(r, 32)
    # item extensions not produced by this fixture
    if has_iex:
        raise ValueError("unexpected item extensions")
    return item


def _enc_open_type(w, content):
    w.length_det(len(content))
    w.octets(content)


def _enc_ie(w, ie_id, criticality, value_content):
    w.align()
    w.put(ie_id, 16)            # ProtocolIE-ID (0..65535)
    w.put(criticality << 6, 8)  # ENUMERATED 2-bit value in the top bits
    _enc_open_type(w, value_content)


def _enc_pdu(present, procedure, message_content):
    w = BitWriter()
    w.put(present, 8)
    w.put(procedure, 8)
    w.put(0, 8)                 # criticality reject
    _enc_open_type(w, message_content)
    return w.tobytes()


def encode_ngreset(items):
    # ResetType partOfNG-Interface value: CHOICE + list
    body = BitWriter()
    body.put(0, 1)             # extensible CHOICE extension bit
    body.put(1, 1)             # index 1 = partOfNG-Interface
    body.nsnnwn(len(items) - 1, 65536)  # SIZE(1..65536) count - lb
    for it in items:
        _enc_item(body, it)
    reset_value = body.tobytes()

    ie = BitWriter()
    _enc_ie(ie, 88, 0, reset_value)  # id_ResetType=88, criticality reject=0

    msg = BitWriter()
    msg.align()
    msg.put(0, 8)              # NGReset SEQUENCE extensible preamble
    msg.nsnnwn(1, 65536)       # ProtocolIE-Container count = 1
    msg.octets(ie.tobytes())
    return _enc_pdu(0x00, 20, msg.tobytes())


def decode_ngreset_ack(data):
    r = BitReader(data)
    present = r.get(8)
    if present != 0x20:
        raise ValueError(f"not a successfulOutcome (present=0x{present:02x})")
    procedure = r.get(8)
    if procedure != 20:
        raise ValueError(f"not NGReset procedure (code={procedure})")
    r.get(8)  # criticality
    msg_len = r.length_det()
    start = r.pos // 8
    msg = BitReader(data[start:start + msg_len])

    msg.get(8)                 # NGResetAcknowledge SEQUENCE preamble
    count = msg.nsnnwn(65536)  # ProtocolIE-Container count
    items = []
    for _ in range(count):
        msg.align()
        ie_id = msg.get(16)
        _crit = msg.get(8)
        val_len = msg.length_det()
        vstart = msg.pos // 8
        value = BitReader(data[start + vstart:start + vstart + val_len])
        if ie_id == 111:  # UE-associatedLogicalNG-connectionList
            n = value.nsnnwn(65536) + 1
            lst = [_dec_item(value) for _ in range(n)]
            items = lst
        # advance msg past the open type content
        msg.pos += val_len * 8
    return items


def _fmt(items):
    out = []
    for it in items:
        out.append("{" + ",".join(f"{k}={v}" for k, v in it.items()) + "}")
    return "[" + ", ".join(out) + "]"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--encode-request", action="store_true")
    ap.add_argument("--decode-ack")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.encode_request:
        # 1 item ran-only and an ordered multi (unknown + dual + ran-only + ran-only)
        print(encode_ngreset([{"ran": 10}]).hex())
        print(encode_ngreset([{"amf": 777}, {"amf": 301, "ran": 10}, {"ran": 10}, {"ran": 4242}]).hex())
        return 0

    if args.decode_ack is not None:
        items = decode_ngreset_ack(bytes.fromhex(args.decode_ack))
        print(_fmt(items))
        return 0

    if args.selftest:
        # Reference round-trip: encode a request and decode it with the matching reference decoder for the value list.
        ok = True
        for items in ([{"ran": 10}], [{"amf": 0}], [{"amf": 777}, {"amf": 301, "ran": 10}, {"ran": 10}, {"ran": 4242}]):
            data = encode_ngreset(items)
            # decode the request's list by re-walking the same structure
            r = BitReader(data)
            assert r.get(8) == 0x00 and r.get(8) == 20
            r.get(8)
            l = r.length_det()
            s = r.pos // 8
            m = BitReader(data[s:s + l])
            m.get(8)
            assert m.nsnnwn(65536) == 1
            m.align()
            assert m.get(16) == 88
            m.get(8)
            vl = m.length_det()
            vs = m.pos // 8
            v = BitReader(data[s + vs:s + vs + vl])
            v.get(1); assert v.get(1) == 1
            n = v.nsnnwn(65536) + 1
            decoded = [_dec_item(v) for _ in range(n)]
            if decoded != items:
                print("MISMATCH", items, "->", decoded)
                ok = False
        print("SELFTEST", "PASS" if ok else "FAIL")
        return 0 if ok else 1

    ap.error("nothing to do")


if __name__ == "__main__":
    sys.exit(main())
