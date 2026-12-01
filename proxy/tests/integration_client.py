# SPDX-License-Identifier: BSD-3-Clause
import socket
import sys
import threading
import time

ports = [int(value) for value in sys.argv[1:]]
if not ports:
    raise SystemExit("ports required")

deadline = time.time() + 25
last_error = None
while time.time() < deadline:
    try:
        for port in ports:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                pass
        break
    except OSError as exc:
        last_error = exc
        time.sleep(0.25)
else:
    raise SystemExit(f"listeners not ready: {last_error}")

errors = []

def roundtrip(port: int, index: int) -> None:
    try:
        prefix = f"port={port};connection={index};".encode()
        payload = (prefix + bytes(range(256))) * 256
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.settimeout(10)
            sock.sendall(payload)
            received = bytearray()
            while len(received) < len(payload):
                chunk = sock.recv(min(65536, len(payload) - len(received)))
                if not chunk:
                    break
                received.extend(chunk)
        if bytes(received) != payload:
            raise RuntimeError(
                f"payload mismatch on port {port}: {len(received)}/{len(payload)}"
            )
    except Exception as exc:
        errors.append(f"port={port} connection={index}: {exc}")

threads = []
for port in ports:
    for index in range(6):
        thread = threading.Thread(target=roundtrip, args=(port, index))
        thread.start()
        threads.append(thread)

for thread in threads:
    thread.join()

if errors:
    raise SystemExit("\n".join(errors))
print(f"PASS {len(threads)} concurrent round trips across {len(ports)} mappings")
