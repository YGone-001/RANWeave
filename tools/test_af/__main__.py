"""CLI for the test AF.

Encoding is always offline. Live execution requires both ``--enable-live`` and a
local operational configuration that passes ``operational.validate_config``
(mode=live, lab=true, allowlisted peer). Nothing live runs implicitly. Real-core
AF use still requires the owner authorization recorded in
``reports/dual-rat-real-core-additional-policy-authorization.md``.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import diameter as d
from . import operational
from .n5 import MediaComponent as N5Media, N5Request
from .rx import Flow, MediaComponent as RxMedia, RxRequest


def rx_encoder(args) -> bytes:
    flow = Flow(direction=args.direction, destination=args.destination,
                protocol=args.protocol, destination_port=args.port)
    media = RxMedia(number=1, media_type=d.MEDIA_TYPE_DATA,
                    qos_reference=args.qos_reference, flows=[flow])
    request = RxRequest(session_id=args.session_id, imsi=args.imsi, ue_address=args.ue_address,
                        af_application_id=args.af_app_id, origin_host=args.origin_host,
                        origin_realm=args.origin_realm, destination_realm=args.realm,
                        media=[media])
    return request.aar()


def n5_encoder(args) -> bytes:
    flow = f"permit {args.direction} {args.protocol} to {args.destination} {args.port}"
    media = N5Media(med_comp_n=1, med_type="DATA", qos_reference=args.qos_reference, flows=[flow])
    request = N5Request(af_app_id=args.af_app_id, dnn=args.dnn, notif_uri=args.notif_uri,
                        ue_ipv4=args.ue_address, media=[media])
    return request.create_body()


def _run(args) -> int:
    result = operational.run_rx(operational.load_config(args.config)) if args.command == "run-rx" \
        else operational.run_n5(operational.load_config(args.config))
    payload = json.dumps(result, indent=2, sort_keys=True)
    if args.out:
        Path(args.out).write_text(payload + "\n")
    else:
        print(payload)
    if args.command == "run-rx":
        return 0 if result.get("success") else 1
    steps_ok = all(step["ok"] for step in result.get("steps", []))
    delete_ok = result.get("delete", {"ok": True}).get("ok", True)
    return 0 if steps_ok and delete_ok else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="test_af", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("encode-rx", "encode-n5"):
        item = sub.add_parser(name)
        item.add_argument("--session-id", default="ranweave-test-af;1")
        item.add_argument("--af-app-id", default="ranweave-test-af")
        item.add_argument("--imsi", default="")
        item.add_argument("--ue-address", default="")
        item.add_argument("--destination", default="10.45.0.1")
        item.add_argument("--direction", default="out", choices=("in", "out"))
        item.add_argument("--protocol", default="17")
        item.add_argument("--port", type=int, default=42009)
        item.add_argument("--qos-reference", default="standard-data")
        item.add_argument("--origin-host", default="ranweave-test-af.example")
        item.add_argument("--origin-realm", default="example.org")
        item.add_argument("--realm", default="example.org")
        item.add_argument("--dnn", default="cmnet")
        item.add_argument("--notif-uri", default="http://127.0.0.1:9999/notify")
    for name in ("run-rx", "run-n5"):
        item = sub.add_parser(name)
        item.add_argument("--config", required=True, help="local operational config (JSON)")
        item.add_argument("--enable-live", action="store_true",
                          help="required to permit any live request")
        item.add_argument("--out", default="", help="write the result JSON here")
    args = parser.parse_args(argv)
    if args.command in ("run-rx", "run-n5"):
        if not args.enable_live:
            parser.error("live execution requires --enable-live")
        return _run(args)
    wire = rx_encoder(args) if args.command == "encode-rx" else n5_encoder(args)
    sys.stdout.buffer.write(wire if isinstance(wire, bytes) else wire)
    sys.stdout.buffer.write(b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
