#!/usr/bin/env python3
"""Use real TCP sockets and daemon/module processes, without external services."""
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import time


def exact(sock, length):
    result = b""
    while len(result) < length:
        part = sock.recv(length - len(result))
        if not part:
            raise RuntimeError("unexpected disconnect")
        result += part
    return result


def request(sock, call, signature, body=b""):
    payload = struct.pack(">II", call, len(signature)) + signature + body
    sock.sendall(struct.pack(">I", len(payload)) + payload)
    return exact(sock, struct.unpack(">I", exact(sock, 4))[0])


def malformed(port, header):
    text = open(header, encoding="utf-8").read().split("/* The calls,")[1].split("GCK_RPC_CALL_MAX")[0]
    names = re.findall(r"GCK_RPC_CALL_(\w+)", text)
    calls = {name: index for index, name in enumerate(names)}
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(struct.pack("=Q", 0x1122334455667788))
        reply = request(sock, calls["C_OpenSession"], b"uu", struct.pack(">QQ", 1, 6))
        assert struct.unpack(">I", reply[:4])[0] == calls["C_OpenSession"]
        session = struct.unpack(">Q", reply[-8:])[0]
        # A GCM blob cannot be a byte, native pointers, or a truncated structure.
        for data in (b"\x00", b"\xff" * 24, b"\x01" + struct.pack(">I", 99)):
            body = struct.pack(">QQI", session, 0x1087, len(data)) + data
            reply = request(sock, calls["C_DigestInit"], b"uM", body)
            assert struct.unpack(">I", reply[:4])[0] == 0
            assert struct.unpack(">Q", reply[4:])[0] == 0x30  # CKR_DEVICE_ERROR
        # Valid empty parameters followed by unconsumed garbage must fail.
        body = struct.pack(">QQI", session, 0x250, 0) + b"x"
        reply = request(sock, calls["C_DigestInit"], b"uM", body)
        assert struct.unpack(">I", reply[:4])[0] == 0
        assert struct.unpack(">Q", reply[4:])[0] == 0x30
    # A bad frame must close only its connection, not assert/abort the daemon.
    for length in (0, 0xFFFFFFFF):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(struct.pack("=Q", 1234567) + struct.pack(">I", length))
            assert sock.recv(1) == b""


def main():
    daemon, module, client, proxy, header, build = sys.argv[1:]
    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        port = available.getsockname()[1]
    psk = os.path.join(build, f"test-{secrets.token_hex(8)}.psk")
    descriptor = os.open(psk, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w") as keyfile:
        keyfile.write(f"test:{secrets.token_hex(32)}\n")
    try:
        for transport, legacy in (("tcp", False), ("tcp", True), ("tls", False)):
            run_case(daemon, module, client, proxy, header, port, psk, transport, legacy)
    finally:
        os.unlink(psk)


def run_case(daemon, module, client, proxy, header, port, psk, transport, legacy):
        endpoint = f"{transport}://127.0.0.1:{port}"
        environment = dict(os.environ, PKCS11_PROXY_SOCKET=endpoint, PKCS11_DAEMON_SOCKET=endpoint)
        environment.pop("PKCS11_MOCK_LEGACY", None)
        environment["PKCS11_PROXY_TLS_PSK_FILE"] = psk
        if legacy:
            environment["PKCS11_MOCK_LEGACY"] = "1"
        process = subprocess.Popen([daemon, module, endpoint], env=environment)
        try:
            for attempt in range(100):
                if process.poll() is not None:
                    raise RuntimeError(f"daemon exited: {process.returncode}")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.02)
            else:
                raise RuntimeError("daemon did not become ready")
            subprocess.run([client, proxy] + (["legacy"] if legacy else []),
                           env=environment, check=True, timeout=30)
            if transport == "tcp" and not legacy:
                malformed(port, header)
            if transport == "tls":
                # Exercise separate TLS connection state under actual concurrency.
                clients = [subprocess.Popen([client, proxy], env=environment) for _ in range(4)]
                try:
                    for child in clients:
                        assert child.wait(timeout=30) == 0
                finally:
                    for child in clients:
                        if child.poll() is None:
                            child.kill()
                            child.wait()
            assert process.poll() is None
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == "__main__":
    main()
