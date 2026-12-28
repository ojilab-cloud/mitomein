#!/usr/bin/env python3
"""Send one secret-free synthetic request to the local Hyper-V parent only."""

import argparse
import json
import re
import socket
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=50098)
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--signed-challenge", help="trial-only 32-byte challenge as lowercase hex")
    args = parser.parse_args()
    if args.signed_challenge is not None and re.fullmatch(r"[0-9a-f]{64}", args.signed_challenge) is None:
        parser.error("--signed-challenge must be exactly 64 lowercase hex characters")
    if not 49152 <= args.port <= 65535:
        parser.error("--port must be between 49152 and 65535")
    if not 1 <= args.timeout <= 120:
        parser.error("--timeout must be between 1 and 120 seconds")
    if not sys.platform.startswith("linux") or not hasattr(socket, "AF_VSOCK"):
        parser.error("Linux with Python AF_VSOCK support is required")

    deadline = time.monotonic() + args.timeout

    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("total guest socket deadline expired")
        return left

    try:
        with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as peer:
            peer.settimeout(remaining())
            peer.connect((socket.VMADDR_CID_HOST, args.port))
            peer.settimeout(remaining())
            request = b"mitomein-hyperv-peer-v1\n" if args.signed_challenge is None else (
                b"mitomein-hyperv-signed-probe-v1\n" + args.signed_challenge.encode("ascii")
            )
            peer.sendall(request)
            peer.shutdown(socket.SHUT_WR)
            reply = bytearray()
            while True:
                peer.settimeout(remaining())
                part = peer.recv(64)
                if not part:
                    break
                reply.extend(part)
                if len(reply) > (4096 if args.signed_challenge is not None else 64):
                    raise ValueError("oversized host reply")
            if args.signed_challenge is not None:
                # Authentication belongs to guest-signed.mjs and the actual #130 verifier.
                json.loads(reply)
            elif reply != b"peer-running-observed\n":
                raise ValueError("host did not acknowledge a Running peer observation")
    except (OSError, ValueError) as error:
        print(f"NOT VERIFIED: {error}", file=sys.stderr)
        return 1
    if args.signed_challenge is not None:
        print(reply.decode("ascii"), end="")
    else:
        print("Host acknowledged its peer/Running observation; inspect host output for VM ID. Not attestation.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
