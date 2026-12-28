#!/usr/bin/env python3
"""Offline check: real CLI -> real guest script -> local socket -> real C# host code.

AF_VSOCK is replaced by a Unix socket pair, so nothing leaves this process tree.
The C# host runs on Mono over its in-memory Winsock stand-in with a marker signer.
"""

import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest import mock
import uuid

sys.dont_write_bytecode = True
import guest_registration as guest  # noqa: E402

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PORT = 50123
VSOCK = (socket.AF_VSOCK, socket.SOCK_STREAM)
RealSocket = socket.socket


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def drain(peer):
    data = bytearray()
    while part := peer.recv(65536):
        data += part
    return bytes(data)


def run_guest(source, host, timeout=5, port=PORT, small_buffer=False):
    """Run the unmodified main() with only the socket constructor and connect replaced."""
    near, far = socket.socketpair()
    if small_buffer:
        near.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1)
    connected, failures = [], []

    class LocalSocket(RealSocket):
        def connect(self, address):
            connected.append(address)

    def open_socket(*kind):
        assert kind == VSOCK, kind
        return LocalSocket(socket.AF_UNIX, socket.SOCK_STREAM, fileno=near.detach())

    def serve():
        try:
            with far:
                far.settimeout(20)
                host(far)
        except (BrokenPipeError, ConnectionResetError):
            pass  # The guest is expected to hang up on bad responses.
        except BaseException as error:  # noqa: BLE001 - re-raised on the main thread
            failures.append(error)

    thread = threading.Thread(target=serve)
    out, err = io.StringIO(), io.StringIO()
    argv = ["guest_registration.py", "--port", str(port), "--timeout", str(timeout)]
    started = time.monotonic()
    thread.start()
    with mock.patch.object(guest.socket, "socket", open_socket), mock.patch.object(sys, "argv", argv), \
            mock.patch.object(sys, "stdin", SimpleNamespace(buffer=source)), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = guest.main()
    elapsed = time.monotonic() - started
    near.close()
    thread.join(30)
    assert not thread.is_alive()
    if failures:
        raise failures[0]
    return SimpleNamespace(status=status, out=out.getvalue(), err=err.getvalue(), connected=connected, elapsed=elapsed)


def refuse(label, result, message, connections=1):
    assert result.status == 1 and result.out == "", label
    assert result.err == f"NOT OBSERVED: {message}\n", (label, result.err)
    assert len(result.connected) == connections, (label, "must connect at most once")


def check_frames():
    pop = {"payload": "A" * 3000, "signature": "B" * 4412, "uid": 1000, "thumbprint": "unsent"}
    text = json.dumps(pop).encode()
    request = guest.REQUEST_HEADER + b"\x0b\xb8" + b"A" * 3000 + b"B" * 4412
    # Bytes that would act on a terminal or break JSON if printed unencoded.
    payload, signature = b'\x1b[2J"\n\xff', bytes(range(64))
    response = guest.RESPONSE_HEADER + b"\x00\x07" + payload + signature
    closed = "the host closed without a complete response; it gives no reason"
    malformed, expired = "the host response is malformed", "the total deadline expired"
    count = 0

    def host(reply, step=65536, hold=0.0, delay=0.0):
        def serve(peer):
            # drain() returns only after the guest half-closed its sending side.
            assert drain(peer) == request
            for start in range(0, len(reply), step):
                peer.sendall(reply[start:start + step])
                time.sleep(delay)
            time.sleep(hold)
        return serve

    def call(serve, source=text, **options):
        nonlocal count
        count += 1
        return run_guest(io.BytesIO(source), serve, **options)

    maximum = guest.RESPONSE_HEADER + b"\x10\x00" + b"z" * 4096 + signature
    for reply, step, body in ((response, 65536, payload), (response, 1, payload), (maximum, 1000, b"z" * 4096)):
        result = call(host(reply, step))
        assert (result.status, result.err, result.connected) == (0, "", [(2, PORT)])
        assert json.loads(result.out) == {"unverifiedObservation": {"payload": b64(body), "signature": b64(signature)}}
        assert result.out.isascii() and result.out.count("\n") == 1

    for length in (0, 1, 46, 47, 48, 49, 55, 56, len(response) - 1):
        refuse(f"truncated at {length}", call(host(response[:length])), closed)
    for label, reply in {
        "other version": response.replace(b"-v1", b"-v2"),
        "echoed request": request,
        "trial reply": b"peer-running-observed\n" + response,
        "zero length": guest.RESPONSE_HEADER + b"\x00\x00" + signature,
        "excess length": guest.RESPONSE_HEADER + b"\x10\x01" + b"z" * 4097 + signature,
        "trailing byte": response + b"\n",
        "second response": response + response,
    }.items():
        refuse(label, call(host(reply)), malformed)
    # A complete-looking response is unusable until the host ends the connection.
    for label, serve in {
        "no response": host(b"", hold=1.5), "no end": host(response, hold=1.5),
        "slow progress": host(response, step=1, delay=0.05),
        "stall after progress": host(response[:60], step=30, delay=0.6, hold=1.0),
    }.items():
        result = call(serve, timeout=1)
        refuse(label, result, expired)
        assert 0.9 < result.elapsed < 1.4, (label, result.elapsed)
    refuse("host never reads", call(lambda peer: time.sleep(1.5), timeout=1, small_buffer=True), expired)
    refuse("host hangs up early", call(lambda peer: peer.recv(1), small_buffer=True), "the connection to the host failed")

    def silent(peer):
        assert drain(peer) == b"", "invalid input must not be sent"

    invalid, length = "stdin is not a registration PoP", "the registration PoP has an unsupported length"
    for source, message in (
        (b"", invalid), (b"\xff", invalid), (b"[" * 32000, invalid), (b"[]", invalid), (text + text, invalid),
        *((json.dumps({k: v for k, v in pop.items() if k != name}).encode(), invalid) for name in pop),
        (json.dumps({**pop, "vm": "other"}).encode(), invalid),
        *((json.dumps({**pop, "payload": value}).encode(), invalid) for value in (None, "", "A=", "A\n", "é", "Ａ")),
        (json.dumps({**pop, "payload": "A" * 16385}).encode(), length),
        *((json.dumps({**pop, "signature": "B" * size}).encode(), length) for size in (4411, 4413)),
        (text + b" " * 32768, "stdin is too large for a registration PoP"),
    ):
        refuse(source[:40], call(silent, source), message, connections=0)
    return count


def check_interoperability(mono, temporary):
    def succeed(*command, **options):
        run = subprocess.run(command, capture_output=True, timeout=600, **options)
        assert run.returncode == 0, (run.stdout + run.stderr).decode(errors="replace")
        return run.stdout

    succeed("cargo", "build", "--locked", "--offline", "-p", "mitomein", cwd=ROOT)
    libraries, transport = mono / "usr/lib/mono/4.5", HERE.parent / "service-transport"
    runtime, fixture, stub = mono / "usr/bin/mono-sgen", temporary / "host.exe", temporary / "winsock.so"
    env = {"MONO_PATH": str(libraries), "MONO_CFG_DIR": str(mono / "etc"), "HOME": str(temporary), "LC_ALL": "C.UTF-8"}
    succeed("cc", "-std=c11", "-D_DEFAULT_SOURCE", "-fno-builtin", "-shared", "-fPIC", "-Wl,-Bsymbolic",
            "-o", stub, transport / "synthetic-winsock.c")
    succeed(runtime, libraries / "mcs.exe", "-langversion:5", "-unsafe", "-warn:4", "-warnaserror", "-r:System.Core.dll",
            f"-out:{fixture}", HERE.parent / "service-wire/GuestRegistrationObservation.cs",
            *(transport / name for name in ("GuestRegistrationExchange.cs", "HyperVRegistrationSocket.cs", "SyntheticTransport.cs")), env=env)
    Path(f"{fixture}.config").write_text(f'<configuration><dllmap dll="Ws2_32.dll" target="{stub}"/></configuration>')

    store = temporary / "store"
    store.mkdir(mode=0o700)
    cli_env = {"HOME": str(temporary / "unused-home")}

    def cli(action):
        return [ROOT / "target/debug/mitomein", "guest-key", action, "--store-dir", store]

    succeed(*cli("init"), env=cli_env)
    before = {path: path.read_bytes() for path in store.rglob("*") if path.is_file()}
    now, vm, parent = int(time.time()), str(uuid.uuid4()), str(uuid.uuid4())
    origin, challenge = "https://broker.invalid", b64(os.urandom(32))
    claim = json.dumps({"brokerOrigin": origin, "challenge": challenge, "issuedAt": now - 10, "expiresAt": now + 240,
                        "host": parent, "vm": vm, "workload": 'work"\\load'}).encode()
    seen = []

    def host(outcome, accepted):
        def serve(peer):
            request = drain(peer)
            assert request, "the guest sent no request"
            fields = {"vm": accepted, "family": 34, "request": request, "chunk": 7, "end": 0, "delay": 0, "sendChunk": 100,
                      "sendReset": 0, "port": PORT, "seconds": 30, "origin": origin, "host": parent, "now": now,
                      "inventory": "running", "signer": "marker", "stopAfter": 0}
            line = " ".join(f"{name}={base64.b64encode(value if isinstance(value, bytes) else str(value).encode()).decode()}"
                            for name, value in fields.items())
            reply = succeed(runtime, fixture, env=env, input=(line + "\n").encode()).decode().split()
            assert reply[0] == outcome, reply[0]
            seen.append(request)
            peer.sendall(base64.b64decode(reply[-1][1:]))
        return serve

    def pipeline(serve):
        with subprocess.Popen(cli("registration-pop"), env=cli_env, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
            process.stdin.write(claim)
            process.stdin.close()
            result = run_guest(process.stdout, serve, timeout=60)
        assert process.returncode == 0
        return result

    result = pipeline(host("Answered", vm))
    assert (result.status, result.err, result.connected) == (0, "", [(2, PORT)])
    observation = {name: base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
                   for name, value in json.loads(result.out)["unverifiedObservation"].items()}
    body = seen[0][len(guest.REQUEST_HEADER) + 2:].decode()
    digest = hashlib.sha256(json.dumps(["mitomein-hyperv-guest-pop-digest-v1", body[:-4412], body[-4412:]],
                                       separators=(",", ":")).encode()).hexdigest()
    assert json.loads(observation["payload"]) == [
        "mitomein-hyperv-guest-observation-v1", origin, parent, vm, challenge, digest, now, now + 240]
    # The marker shows that the host's signer output arrived intact; it is not a signature.
    assert observation["signature"] == hashlib.sha512(observation["payload"]).digest()

    refuse("host accepted another VM", pipeline(host("Refused:Target", str(uuid.uuid4()))),
           "the host closed without a complete response; it gives no reason")
    # A CLI that cannot sign prints nothing, and nothing may be sent in its place.
    failed = subprocess.run(cli("registration-pop"), env=cli_env, input=b"{}", capture_output=True)
    assert failed.returncode != 0
    refuse("CLI failure", run_guest(io.BytesIO(failed.stdout), lambda peer: drain(peer) == b"" or 1 / 0),
           "stdin is not a registration PoP", connections=0)
    assert {path: path.read_bytes() for path in store.rglob("*") if path.is_file()} == before
    assert not (temporary / "unused-home").exists()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mono-root", type=Path, required=True, help="extracted Mono 6.8 root")
    args = parser.parse_args()
    count = check_frames()
    with tempfile.TemporaryDirectory(prefix="mitomein-guest-frame-") as directory:
        check_interoperability(args.mono_root.resolve(), Path(directory))
    print(f"Guest frame: {count} synthetic frame cases; real CLI -> guest -> real C# answered once and refused once. "
          "Local sockets and marker signature only.")


if __name__ == "__main__":
    main()
