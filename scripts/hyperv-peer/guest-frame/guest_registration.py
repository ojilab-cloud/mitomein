#!/usr/bin/env python3
"""Exchange one registration-only PoP for one UNVERIFIED host observation.

Reads the JSON printed by `mitomein guest-key registration-pop` from stdin and
connects once to the local Hyper-V parent. It holds no key and writes no file.
"""

import argparse
import base64
import json
import re
import socket
import sys
import time

REQUEST_HEADER = b"mitomein-hyperv-guest-registration-request-v1\n"
RESPONSE_HEADER = b"mitomein-hyperv-guest-registration-response-v1\n"
MAX_POP_PAYLOAD = 16384
POP_SIGNATURE = 4412
MAX_OBSERVATION = 4096
OBSERVATION_SIGNATURE = 64
MAX_INPUT = 32768


class ExchangeError(Exception):
    """Carries a fixed message only, never packet or host-supplied bytes."""


def encode_request(text):
    """Frame the CLI output without decoding or re-encoding the signed strings."""
    if len(text) > MAX_INPUT:
        raise ExchangeError("stdin is too large for a registration PoP")
    try:
        packet = json.loads(text)
    except (ValueError, RecursionError):
        raise ExchangeError("stdin is not a registration PoP") from None
    # The exact CLI output shape. uid and thumbprint are unsigned copies and are not sent.
    if not isinstance(packet, dict) or packet.keys() != {"payload", "signature", "uid", "thumbprint"}:
        raise ExchangeError("stdin is not a registration PoP")
    payload, signature = packet["payload"], packet["signature"]
    for value in (payload, signature):
        if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9_-]+", value) is None:
            raise ExchangeError("stdin is not a registration PoP")
    if len(payload) > MAX_POP_PAYLOAD or len(signature) != POP_SIGNATURE:
        raise ExchangeError("the registration PoP has an unsupported length")
    return (REQUEST_HEADER + len(payload).to_bytes(2, "big")
            + payload.encode("ascii") + signature.encode("ascii"))


def exchange(peer, address, request, seconds):
    """Connect and exchange once within one total budget.

    Progress never extends the budget. The returned bytes are only well framed:
    a guest has no trusted host key, so authenticity is for Broker to decide.
    """
    deadline = time.monotonic() + seconds

    def arm():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        peer.settimeout(left)

    def receive(length):
        data = bytearray()
        while len(data) < length:
            arm()
            part = peer.recv(length - len(data))
            if not part:
                raise ExchangeError("the host closed without a complete response; it gives no reason")
            data += part
        return bytes(data)

    try:
        arm()
        peer.connect(address)
        arm()
        peer.sendall(request)
        # The host processes nothing until it sees the end of the request.
        peer.shutdown(socket.SHUT_WR)
        if receive(len(RESPONSE_HEADER)) != RESPONSE_HEADER:
            raise ExchangeError("the host response is malformed")
        length = int.from_bytes(receive(2), "big")
        if not 1 <= length <= MAX_OBSERVATION:
            raise ExchangeError("the host response is malformed")
        payload, signature = receive(length), receive(OBSERVATION_SIGNATURE)
        arm()
        if peer.recv(1):
            raise ExchangeError("the host response is malformed")
        return payload, signature
    except TimeoutError:
        raise ExchangeError("the total deadline expired") from None
    except OSError:
        raise ExchangeError("the connection to the host failed") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True, help="port configured for the host service")
    parser.add_argument("--timeout", type=int, default=15, help="total seconds from connect to end of response")
    args = parser.parse_args()
    if not 49152 <= args.port <= 65535:
        parser.error("--port must be between 49152 and 65535")
    if not 1 <= args.timeout <= 120:
        parser.error("--timeout must be between 1 and 120 seconds")
    if not sys.platform.startswith("linux") or not hasattr(socket, "AF_VSOCK"):
        parser.error("Linux with Python AF_VSOCK support is required")
    try:
        # Read to the end before connecting: a failed CLI must not open a connection.
        request = encode_request(sys.stdin.buffer.read(MAX_INPUT + 1))
        with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as peer:
            payload, signature = exchange(peer, (socket.VMADDR_CID_HOST, args.port), request, args.timeout)
    except ExchangeError as error:
        print(f"NOT OBSERVED: {error}", file=sys.stderr)
        return 1
    except OSError:
        print("NOT OBSERVED: local input or socket setup failed", file=sys.stderr)
        return 1

    def text(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    # Encoding keeps host-controlled bytes from reaching the terminal or a parser raw.
    print(json.dumps({"unverifiedObservation": {"payload": text(payload), "signature": text(signature)}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
