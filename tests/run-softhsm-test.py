#!/usr/bin/env python3
"""Run against an explicitly supplied, preinitialized test token/module."""
import os
import socket
import subprocess
import sys
import time

module = os.environ.get("PKCS11_TEST_MODULE")
if not module:
    print("Set PKCS11_TEST_MODULE and SOFTHSM2_CONF to test a real initialized token.")
    sys.exit(77)
daemon, client, proxy = sys.argv[1:]
with socket.socket() as available:
    available.bind(("127.0.0.1", 0))
    port = available.getsockname()[1]
endpoint = f"tcp://127.0.0.1:{port}"
environment = dict(os.environ, PKCS11_PROXY_SOCKET=endpoint, PKCS11_DAEMON_SOCKET=endpoint)
process = subprocess.Popen([daemon, module, endpoint], env=environment)
try:
    for attempt in range(200):
        if process.poll() is not None:
            raise RuntimeError(f"daemon exited: {process.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                break
        except OSError:
            time.sleep(0.05)
    else:
        raise RuntimeError("daemon did not become ready")
    subprocess.run([client, proxy], env=environment, check=True, timeout=180)
finally:
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
