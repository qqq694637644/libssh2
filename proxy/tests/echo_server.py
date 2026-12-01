# SPDX-License-Identifier: BSD-3-Clause
import argparse
import socket
import threading

def serve(port: int) -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen()
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()

def handle(conn: socket.socket) -> None:
    with conn:
        while True:
            data = conn.recv(65536)
            if not data:
                return
            conn.sendall(data)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", action="append", type=int, required=True)
    args = parser.parse_args()
    threads = []
    for port in args.port:
        thread = threading.Thread(target=serve, args=(port,), daemon=True)
        thread.start()
        threads.append(thread)
    for thread in threads:
        thread.join()
