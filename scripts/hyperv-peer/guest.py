#!/usr/bin/env python3
"""Send one secret-free synthetic request to the local Hyper-V parent only."""

import argparse
import socket
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=50098)
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args()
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
            peer.sendall(b"mitomein-hyperv-peer-v1\n")
            peer.shutdown(socket.SHUT_WR)
            reply = bytearray()
            while True:
                peer.settimeout(remaining())
                part = peer.recv(64)
                if not part:
                    break
                reply.extend(part)
                if len(reply) > 64:
                    raise ValueError("oversized host reply")
            if reply != b"peer-running-observed\n":
                raise ValueError("host did not acknowledge a Running peer observation")
    except (OSError, ValueError) as error:
        print(f"NOT VERIFIED: {error}", file=sys.stderr)
        return 1
    print("Host acknowledged its peer/Running observation; inspect host output for VM ID. Not attestation.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
